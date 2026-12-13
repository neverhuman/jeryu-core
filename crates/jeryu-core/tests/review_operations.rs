//! The authenticated edge owns actor selection. These fixtures exercise Core's
//! authority, offer and audit checks using isolated test accounts.
use jeryu_core::{
    CreatePullRequestRequest, CreateRepositoryRequest, ForgeCore, RepoAccessLevel, ReviewOperation,
    SetBranchProtectionRequest, UserRole,
};

fn fixture() -> (tempfile::TempDir, ForgeCore) {
    let dir = tempfile::tempdir().unwrap();
    let core = ForgeCore::open_sqlite(dir.path().join("forge.sqlite")).unwrap();
    core.create_account("alice", "alice-password-1", UserRole::Admin)
        .unwrap();
    core.create_account("reviewer", "reviewer-password-1", UserRole::User)
        .unwrap();
    core.create_repository(
        "alice",
        CreateRepositoryRequest {
            name: "repo".into(),
            ..Default::default()
        },
    )
    .unwrap();
    core.grant_repo_access_checked("alice", "reviewer", "alice", "repo", RepoAccessLevel::Write)
        .unwrap();
    core.create_pull_request(
        "alice",
        "repo",
        "alice",
        CreatePullRequestRequest {
            title: "change".into(),
            head: "topic".into(),
            base: "main".into(),
            head_sha: Some("a".repeat(40)),
            base_sha: Some("b".repeat(40)),
            ..Default::default()
        },
    )
    .unwrap();
    (dir, core)
}

fn command(core: &ForgeCore) -> ReviewOperation {
    let offer = core.review_offer("alice", "repo", 1, "reviewer").unwrap();
    ReviewOperation {
        head_sha: offer.head_sha,
        subject_digest: offer.subject_digest,
        operation_id: "c".repeat(64),
        origin_turn_id: "turn-1".into(),
    }
}

fn approve(
    core: &ForgeCore,
    cmd: &ReviewOperation,
) -> jeryu_core::Result<jeryu_core::ReviewReceipt> {
    core.approve_operation("alice", "repo", 1, "reviewer", cmd.clone())
}

#[test]
fn lost_reply_replays_one_receipt_after_restart_and_current_grants_gate_lookup() {
    let (dir, core) = fixture();
    let cmd = command(&core);
    let first = std::thread::scope(|s| {
        let a = s.spawn(|| approve(&core, &cmd));
        let b = s.spawn(|| approve(&core, &cmd));
        let receipt = a.join().unwrap().unwrap();
        assert_eq!(b.join().unwrap().unwrap(), receipt);
        receipt
    });
    drop(core);
    let core = ForgeCore::open_sqlite(dir.path().join("forge.sqlite")).unwrap();
    assert_eq!(
        core.review_operation("reviewer", &cmd.operation_id)
            .unwrap(),
        first
    );
    assert!(core.review_operation("alice", &cmd.operation_id).is_err());
    assert_eq!(approve(&core, &cmd).unwrap(), first);
    let changed = ReviewOperation {
        origin_turn_id: "other".into(),
        ..cmd.clone()
    };
    assert!(approve(&core, &changed).is_err());
    assert_eq!(core.list_reviews("alice", "repo", 1).unwrap().len(), 1);
    core.revoke_repo_access("reviewer", "alice", "repo")
        .unwrap();
    assert!(
        core.review_operation("reviewer", &cmd.operation_id)
            .is_err()
    );
    assert!(approve(&core, &cmd).is_err());
}

#[test]
fn offer_rechecks_actor_policy_head_and_permission() {
    let (_dir, core) = fixture();
    assert!(core.review_offer("alice", "repo", 1, "alice").is_err());
    assert!(
        core.review_offer("alice", "repo", 1, "unregistered")
            .is_err()
    );
    let cmd = command(&core);
    core.set_branch_protection(
        "alice",
        "repo",
        "main",
        SetBranchProtectionRequest {
            required_approving_review_count: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(approve(&core, &cmd).is_err());
    let cmd = command(&core);
    core.refresh_pull_request_heads_for_ref("alice", "repo", "topic", &"f".repeat(40))
        .unwrap();
    assert!(approve(&core, &cmd).is_err());
    let current = command(&core);
    assert_ne!(cmd.head_sha, current.head_sha);
    let mixed = ReviewOperation {
        head_sha: current.head_sha.clone(),
        ..cmd
    };
    assert!(approve(&core, &mixed).is_err());
    core.revoke_repo_access("reviewer", "alice", "repo")
        .unwrap();
    assert!(approve(&core, &current).is_err());
    assert!(core.list_reviews("alice", "repo", 1).unwrap().is_empty());
}

#[test]
fn receipt_insert_failure_rolls_back_review_and_forged_audit_is_ignored() {
    let (dir, core) = fixture();
    let cmd = command(&core);
    core.append_audit_as(
        "reviewer",
        "pull.review_operation",
        &format!("pull.review_operation/{}", cmd.operation_id),
        "completed",
        serde_json::json!({}),
    )
    .unwrap();
    assert!(
        core.review_operation("reviewer", &cmd.operation_id)
            .is_err()
    );
    let db = dir.path().join("forge.sqlite");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_receipt BEFORE INSERT ON forge_audit_log
        WHEN NEW.action = 'pull.review_operation'
        BEGIN SELECT RAISE(ABORT,'denied'); END;",
        )
        .unwrap();
    assert!(matches!(
        approve(&core, &cmd),
        Err(jeryu_core::ForgeError::Storage(_))
    ));
    assert!(core.list_reviews("alice", "repo", 1).unwrap().is_empty());
    drop(core);
    let core = ForgeCore::open_sqlite(db).unwrap();
    assert!(core.list_reviews("alice", "repo", 1).unwrap().is_empty());
    assert!(
        core.review_operation("reviewer", &cmd.operation_id)
            .is_err()
    );
}

#[test]
fn another_reviewer_cannot_reuse_a_completed_operation_after_restart() {
    let (dir, core) = fixture();
    let cmd = command(&core);
    let first = approve(&core, &cmd).unwrap();
    drop(core);
    let core = ForgeCore::open_sqlite(dir.path().join("forge.sqlite")).unwrap();
    core.create_account("peer", "peer-password-1", UserRole::User)
        .unwrap();
    core.grant_repo_access_checked("alice", "peer", "alice", "repo", RepoAccessLevel::Write)
        .unwrap();
    let offer = core.review_offer("alice", "repo", 1, "peer").unwrap();
    let mut other = ReviewOperation {
        subject_digest: offer.subject_digest,
        ..cmd.clone()
    };
    assert!(core.review_operation("peer", &cmd.operation_id).is_err());
    assert!(matches!(
        core.approve_operation("alice", "repo", 1, "peer", other.clone()),
        Err(jeryu_core::ForgeError::Conflict(_))
    ));
    assert_eq!(core.list_reviews("alice", "repo", 1).unwrap().len(), 1);
    assert_eq!(approve(&core, &cmd).unwrap(), first);
    other.operation_id = "d".repeat(64);
    core.approve_operation("alice", "repo", 1, "peer", other)
        .unwrap();
    assert_eq!(core.list_reviews("alice", "repo", 1).unwrap().len(), 2);
}

#[test]
fn regrant_requires_a_new_offer_even_at_the_same_access_level() {
    let (dir, core) = fixture();
    let original = command(&core);
    core.revoke_repo_access("reviewer", "alice", "repo")
        .unwrap();
    core.grant_repo_access_checked("alice", "reviewer", "alice", "repo", RepoAccessLevel::Write)
        .unwrap();
    drop(core);
    let core = ForgeCore::open_sqlite(dir.path().join("forge.sqlite")).unwrap();
    assert!(matches!(
        approve(&core, &original),
        Err(jeryu_core::ForgeError::Conflict(_))
    ));
    assert!(core.list_reviews("alice", "repo", 1).unwrap().is_empty());
    let refreshed = command(&core);
    assert_ne!(original.subject_digest, refreshed.subject_digest);
    let first = approve(&core, &refreshed).unwrap();
    assert_eq!(approve(&core, &refreshed).unwrap(), first);
    assert_eq!(core.list_reviews("alice", "repo", 1).unwrap().len(), 1);
}
