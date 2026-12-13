use super::*;
use chrono::{Duration, Utc};
use jeryu_core::{
    DeploymentArtifact, DeploymentEvidence, DeploymentHealth, DeploymentObservation,
    RollbackEvidence, ShadowRollout,
};
use uuid::Uuid;

fn rollout(core: &ForgeCore, sha: &str, revision: u64) -> ShadowRollout {
    let deployment_id = deploy(core, sha, "staging");
    ShadowRollout {
        operation_id: Uuid::new_v4(),
        expected_revision: revision,
        deployment_id,
        provider: "shadow".into(),
        rollout_id: deployment_id.to_string(),
        artifact: DeploymentArtifact {
            sha: sha.into(),
            digest: sha[..1].repeat(64),
            provenance_digest: "b".repeat(64),
            evidence_digest: "c".repeat(64),
            policy_digest: "d".repeat(64),
        },
        rollback: None,
    }
}

fn sample(r: &ShadowRollout, age: i64) -> DeploymentObservation {
    DeploymentObservation {
        operation_id: r.operation_id,
        provider: r.provider.clone(),
        rollout_id: r.rollout_id.clone(),
        event_id: Uuid::new_v4(),
        observed_at: Utc::now() - Duration::seconds(age),
        digest: Some(r.artifact.digest.clone()),
        probe_ok: Some(true),
    }
}

fn view(core: &ForgeCore) -> DeploymentEvidence {
    core.deployment_evidence("alice", "jeryu", "staging")
        .unwrap()
}

fn accept(core: &ForgeCore, r: &ShadowRollout) -> jeryu_core::Result<u64> {
    core.record_shadow_rollout("alice", "jeryu", r.clone())
}

fn record(core: &ForgeCore, s: DeploymentObservation) -> jeryu_core::Result<u64> {
    core.record_deployment_observation("alice", "jeryu", s)
}

#[test]
fn deployment_evidence_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("forge.sqlite");
    let core = ForgeCore::open_sqlite(&db).unwrap();
    seed(&core);
    let a = rollout(&core, SHA_A, 0);
    assert_eq!(accept(&core, &a), Ok(1));
    let s = sample(&a, 15);
    assert_eq!(record(&core, s.clone()), Ok(2));
    core.create_repository(
        "alice",
        CreateRepositoryRequest {
            name: "other".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let before = view(&core);
    drop(core);
    let core = ForgeCore::open_sqlite(&db).unwrap();
    assert_eq!(view(&core), before);
    assert_eq!(accept(&core, &a), Ok(1));
    assert_eq!(record(&core, s.clone()), Ok(2));
    assert!(
        record(
            &core,
            DeploymentObservation {
                probe_ok: None,
                ..s.clone()
            }
        )
        .is_err()
    );
    assert_eq!(
        core.list_deployment_observations("alice", "jeryu", "staging", 1, 10)
            .unwrap(),
        vec![(2, s)]
    );
    assert_eq!(
        core.deployment_evidence("alice", "other", "staging")
            .unwrap()
            .revision,
        0
    );
    assert!(core.record_shadow_rollout("alice", "other", a).is_err());
    assert_eq!(view(&core).revision, 2);
}

#[test]
fn status_cannot_replace_fresh_consecutive_provider_probes() {
    let core = core_with_repo();
    let a = rollout(&core, SHA_A, 0);
    set_state(&core, a.deployment_id, DeploymentState::Success);
    assert_eq!(view(&core).health, DeploymentHealth::Unverified);
    accept(&core, &a).unwrap();
    for age in [250, 220, 190] {
        record(&core, sample(&a, age)).unwrap();
    }
    assert_eq!(view(&core).health, DeploymentHealth::Unverified);
    assert_eq!(view(&core).last_healthy.as_ref(), Some(&a));
    record(&core, sample(&a, 65)).unwrap();
    assert_eq!(view(&core).health, DeploymentHealth::Verifying);
    record(
        &core,
        DeploymentObservation {
            probe_ok: None,
            ..sample(&a, 45)
        },
    )
    .unwrap();
    assert_eq!(view(&core).health, DeploymentHealth::Unverified);
    record(&core, sample(&a, 30)).unwrap();
    record(&core, sample(&a, 20)).unwrap();
    assert_eq!(view(&core).health, DeploymentHealth::Verifying);
    assert!(record(&core, sample(&a, 40)).is_err());
    assert!(record(&core, sample(&a, -600)).is_err());
    record(
        &core,
        DeploymentObservation {
            digest: Some("f".repeat(64)),
            ..sample(&a, 10)
        },
    )
    .unwrap();
    assert_eq!(view(&core).health, DeploymentHealth::Unhealthy);
}

#[test]
fn rollback_requires_new_deployment_compatible_target_and_fresh_health() {
    let core = core_with_repo();
    let a = rollout(&core, SHA_A, 0);
    accept(&core, &a).unwrap();
    for age in [120, 90, 60] {
        record(&core, sample(&a, age)).unwrap();
    }
    assert_eq!(view(&core).health, DeploymentHealth::Healthy);
    let b = rollout(&core, SHA_B, 4);
    accept(&core, &b).unwrap();
    assert!(record(&core, sample(&a, 45)).is_err());
    record(
        &core,
        DeploymentObservation {
            probe_ok: Some(false),
            ..sample(&b, 40)
        },
    )
    .unwrap();
    assert_eq!(view(&core).health, DeploymentHealth::Unhealthy);
    assert_eq!(view(&core).rollback_target.as_ref(), Some(&a));
    let mut back = rollout(&core, SHA_A, 6);
    back.rollback = Some(RollbackEvidence {
        target_operation: a.operation_id,
        compatibility_digest: "f".repeat(64),
        compatible: false,
    });
    assert!(accept(&core, &back).is_err());
    back.rollback.as_mut().unwrap().compatible = true;
    assert_eq!(accept(&core, &back), Ok(7));
    assert_eq!(view(&core).health, DeploymentHealth::Unverified);
    assert_eq!(view(&core).observed.unwrap().operation_id, b.operation_id);
    assert_eq!(view(&core).desired.unwrap(), back);
}

#[test]
fn exactly_one_promoter_wins_a_revision() {
    let core = core_with_repo();
    let a = rollout(&core, SHA_A, 0);
    let b = rollout(&core, SHA_B, 0);
    std::thread::scope(|s| {
        let x = s.spawn(|| accept(&core, &a));
        let y = s.spawn(|| accept(&core, &b));
        assert_ne!(x.join().unwrap().is_ok(), y.join().unwrap().is_ok());
    });
    assert_eq!(view(&core).revision, 1);
}

#[test]
fn shadow_rejects_production_or_unbound_artifacts() {
    let core = core_with_repo();
    let mut a = rollout(&core, SHA_A, 0);
    a.artifact.sha = SHA_B.into();
    assert!(accept(&core, &a).is_err());
    a.artifact.sha = SHA_A.into();
    a.artifact.digest.clear();
    assert!(accept(&core, &a).is_err());
    a.artifact.digest = "a".repeat(64);
    a.deployment_id = deploy(&core, SHA_A, "production");
    assert!(accept(&core, &a).is_err());
    assert_eq!(view(&core).revision, 0);
}

#[test]
fn returning_to_a_healthy_build_requires_rollback_proof_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("forge.sqlite");
    let core = ForgeCore::open_sqlite(&db).unwrap();
    seed(&core);
    let a = rollout(&core, SHA_A, 0);
    accept(&core, &a).unwrap();
    for age in [120, 90, 60] {
        record(&core, sample(&a, age)).unwrap();
    }
    let b = rollout(&core, SHA_B, 4);
    accept(&core, &b).unwrap();
    record(
        &core,
        DeploymentObservation {
            probe_ok: Some(false),
            ..sample(&b, 30)
        },
    )
    .unwrap();
    drop(core);
    let core = ForgeCore::open_sqlite(db).unwrap();
    let mut back = rollout(&core, SHA_A, 6);
    assert!(matches!(accept(&core, &back), Err(ForgeError::Conflict(_))));
    assert_eq!(view(&core).revision, 6);
    back.rollback = Some(RollbackEvidence {
        target_operation: a.operation_id,
        compatibility_digest: "e".repeat(64),
        compatible: true,
    });
    assert_eq!(accept(&core, &back), Ok(7));
    assert_eq!(accept(&core, &back), Ok(7));
    // A retry of the current desired build is a redeployment, not a rollback.
    assert_eq!(accept(&core, &rollout(&core, SHA_A, 7)), Ok(8));
}

#[test]
fn an_older_healthy_artifact_cannot_skip_the_current_rollback_target() {
    let core = core_with_repo();
    let a = rollout(&core, SHA_A, 0);
    let b = rollout(&core, SHA_B, 4);
    let c = rollout(&core, SHA_C, 8);
    for (build, start) in [(&a, 240), (&b, 160), (&c, 80)] {
        accept(&core, build).unwrap();
        for age in [start, start - 30, start - 60] {
            record(&core, sample(build, age)).unwrap();
        }
    }
    assert_eq!(view(&core).rollback_target.as_ref(), Some(&b));
    let mut back = rollout(&core, SHA_A, 12);
    assert!(matches!(accept(&core, &back), Err(ForgeError::Conflict(_))));
    back.rollback = Some(RollbackEvidence {
        target_operation: a.operation_id,
        compatibility_digest: "e".repeat(64),
        compatible: true,
    });
    assert!(matches!(accept(&core, &back), Err(ForgeError::Conflict(_))));
    assert_eq!(view(&core).revision, 12);
}
