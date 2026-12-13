use rusqlite::Connection;

use super::{Result, storage_error};

const MIGRATION_0001: &str = include_str!("../../../../../db/migrations/0001_core_forge.sql");
const MIGRATION_0002: &str = include_str!("../../../../../db/migrations/0002_core_forge_aux.sql");
const MIGRATION_0003: &str =
    include_str!("../../../../../db/migrations/0003_core_forge_readmes.sql");
const MIGRATION_0004: &str =
    include_str!("../../../../../db/migrations/0004_core_forge_pull_request_source_repository.sql");
const MIGRATION_0004_BACKFILL: &str = r#"
UPDATE pull_requests
SET source_repository = (
  SELECT r.full_name
  FROM repositories r
  WHERE r.id = pull_requests.repo_id
)
WHERE source_repository = '';
"#;
const MIGRATION_0005: &str =
    include_str!("../../../../../db/migrations/0005_repository_family.sql");
// First-run seed only: known name-prefix groups whose rows carry no import
// provenance (created via the REST edge). Family is plain data afterwards,
// edited through the API.
const MIGRATION_0005_PREFIX_SEED: &str = r#"
UPDATE repositories SET family = 'jmcp-split'
WHERE family IS NULL AND (name = 'jmcp' OR name LIKE 'jmcp-%');
UPDATE repositories SET family = 'veox-split'
WHERE family IS NULL AND name LIKE 'veox-%';
"#;
const MIGRATION_0006: &str = include_str!("../../../../../db/migrations/0006_forge_audit_log.sql");

const MIGRATION_0007: &str = include_str!("../../../../../db/migrations/0007_jankurai_scores.sql");
const MIGRATION_0008: &str = include_str!("../../../../../db/migrations/0008_user_auth_access.sql");
const MIGRATION_0009: &str =
    include_str!("../../../../../db/migrations/0009_repository_transfers.sql");
const MIGRATION_0010: &str =
    include_str!("../../../../../db/migrations/0010_account_lifecycle.sql");
const MIGRATION_0011: &str = include_str!("../../../../../db/migrations/0011_review_head_sha.sql");
const MIGRATION_0012: &str = include_str!("../../../../../db/migrations/0012_deployments.sql");
const MIGRATION_0013: &str =
    include_str!("../../../../../db/migrations/0013_repository_pushed_at.sql");
const MIGRATION_0014: &str = include_str!(
    "../../../../../db/migrations/0014_repository_default_branch_protection_opt_out.sql"
);
const MIGRATION_0015: &str =
    include_str!("../../../../../db/migrations/0015_repository_alias_origin.sql");
const MIGRATION_0016: &str =
    include_str!("../../../../../db/migrations/0016_review_dismissal_target.sql");
const MIGRATION_0017: &str = include_str!("../../../../../db/migrations/0017_account_bots.sql");
const MIGRATION_0018: &str = include_str!("../../../../../db/migrations/0018_waitlist_signups.sql");
const MIGRATION_0019: &str =
    include_str!("../../../../../db/migrations/0019_provider_connections.sql");
const MIGRATION_0020: &str =
    include_str!("../../../../../db/migrations/0020_bot_access_tokens.sql");
const MIGRATION_0021: &str =
    include_str!("../../../../../db/migrations/0021_bot_kind_free_form.sql");
const MIGRATION_0022: &str =
    include_str!("../../../../../db/migrations/0022_provider_connection_rotation.sql");
const MIGRATION_0023: &str = include_str!("../../../../../db/migrations/0023_team_bots.sql");
const MIGRATION_0024: &str = include_str!("../../../../../db/migrations/0024_diff_identity.sql");
const MIGRATION_0025: &str =
    include_str!("../../../../../db/migrations/0025_password_recovery_tokens.sql");
const MIGRATION_0026: &str =
    include_str!("../../../../../db/migrations/0026_review_dismissal_authority.sql");
const MIGRATION_0027: &str =
    include_str!("../../../../../db/migrations/0027_check_run_creation_sequence.sql");
const MIGRATION_0028: &str =
    include_str!("../../../../../db/migrations/0028_deployment_evidence.sql");
/// The 0017 constraint 0021 removes. Its presence in `sqlite_master` is the
/// guard: 0017 re-runs `CREATE TABLE IF NOT EXISTS bots` on every open, so a
/// fresh database gets the old shape first and 0021 rebuilds it once.
const MIGRATION_0017_KIND_CHECK: &str = "CHECK (kind IN ('grok', 'muse'))";

pub(super) fn apply_migrations(conn: &Connection) -> Result<()> {
    apply_migrations_through_0020(conn)?;
    apply_migration_0021(conn)?;
    apply_migration_0022(conn)?;
    apply_migration_0023(conn)?;
    apply_migration_0024(conn)?;
    // 0025 is pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0025).map_err(storage_error)?;
    apply_migration_0026(conn)?;
    apply_migration_0027(conn)?;
    conn.execute_batch(MIGRATION_0028).map_err(storage_error)?;
    Ok(())
}

/// 0027 records each check run's immutable creation order. Guarded by the
/// column it adds; existing rows hold 0 and the loader numbers them.
fn apply_migration_0027(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "check_runs", "creation_sequence", MIGRATION_0027)
}

/// 0026 records the authority behind a cross-author dismissal. Guarded by the
/// column it adds; every existing row stays NULL.
fn apply_migration_0026(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "reviews", "dismissal_authority", MIGRATION_0026)
}

/// 0024 adds the recorded diff identity to pull requests and reviews, in one
/// transaction — SQLite rolls back DDL too, so the pair is applied whole or
/// not at all. Guarded by the second column it adds.
fn apply_migration_0024(conn: &Connection) -> Result<()> {
    if column_exists(conn, "reviews", "head_patch_ids_json")? {
        return Ok(());
    }
    let tx = conn.unchecked_transaction().map_err(storage_error)?;
    tx.execute_batch(MIGRATION_0024).map_err(storage_error)?;
    tx.commit().map_err(storage_error)
}

/// Rebuild `bots` for team bots, once: guarded by the `owner_kind` column the
/// rebuild adds. Foreign keys are off around the one transaction for the same
/// reason as 0021, and the bot child tables must not gain a violation.
fn apply_migration_0023(conn: &Connection) -> Result<()> {
    if column_exists(conn, "bots", "owner_kind")? {
        return Ok(());
    }
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(storage_error)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(storage_error)?;
    let rebuilt = rebuild_bots(conn, MIGRATION_0023, "0023");
    let restored = conn
        .execute_batch(if foreign_keys == 0 {
            "PRAGMA foreign_keys = OFF;"
        } else {
            "PRAGMA foreign_keys = ON;"
        })
        .map_err(storage_error);
    rebuilt.and(restored)
}

/// 0022 rebuilds `provider_connections` once, in one transaction: guarded by
/// the rotation column it adds.
fn apply_migration_0022(conn: &Connection) -> Result<()> {
    if column_exists(conn, "provider_connections", "rotation_secret_version")? {
        return Ok(());
    }
    let tx = conn.unchecked_transaction().map_err(storage_error)?;
    tx.execute_batch(MIGRATION_0022).map_err(storage_error)?;
    tx.commit().map_err(storage_error)
}

fn apply_migrations_through_0020(conn: &Connection) -> Result<()> {
    apply_migrations_through_0010(conn)?;
    apply_migration_0011(conn)?;
    // 0012 is pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0012).map_err(storage_error)?;
    apply_migration_0013(conn)?;
    apply_migration_0014(conn)?;
    apply_migration_0015(conn)?;
    apply_migration_0016(conn)?;
    // 0017 is pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0017).map_err(storage_error)?;
    // 0018 is pure CREATE TABLE IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0018).map_err(storage_error)?;
    // 0019 is pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0019).map_err(storage_error)?;
    // 0020 is pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0020).map_err(storage_error)?;
    Ok(())
}

/// Rebuild `bots` without the 0017 kind CHECK, once.
///
/// `DROP TABLE bots` with foreign keys on would delete every child row
/// through `ON DELETE CASCADE`, and `PRAGMA foreign_keys` cannot change inside
/// a transaction. So: foreign keys off, one transaction for the rebuild, a
/// `foreign_key_check` before commit, then the caller's setting back.
fn apply_migration_0021(conn: &Connection) -> Result<()> {
    let bots_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'bots'",
            [],
            |row| row.get(0),
        )
        .map_err(storage_error)?;
    if !bots_sql.is_some_and(|sql| sql.contains(MIGRATION_0017_KIND_CHECK)) {
        return Ok(());
    }
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(storage_error)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .map_err(storage_error)?;
    let rebuilt = rebuild_bots(conn, MIGRATION_0021, "0021");
    let restored = conn
        .execute_batch(if foreign_keys == 0 {
            "PRAGMA foreign_keys = OFF;"
        } else {
            "PRAGMA foreign_keys = ON;"
        })
        .map_err(storage_error);
    rebuilt.and(restored)
}

/// Child tables of `bots`. Their foreign keys are checked across the rebuild.
const BOT_CHILD_TABLES: &[&str] = &[
    "bot_keys",
    "bot_refresh_tokens",
    "bot_operations",
    "bot_activity",
    "bot_access_tokens",
];

fn rebuild_bots(conn: &Connection, script: &str, migration: &str) -> Result<()> {
    let tx = conn.unchecked_transaction().map_err(storage_error)?;
    // Compare against the state before: a pre-existing orphan is not this
    // migration's to repair, but the rebuild must not add one.
    let before = bot_child_fk_violations(&tx)?;
    tx.execute_batch(script).map_err(storage_error)?;
    let after = bot_child_fk_violations(&tx)?;
    if after > before {
        return Err(super::ForgeError::Storage(format!(
            "{migration} bots rebuild would leave {} child rows without their bot",
            after - before
        )));
    }
    tx.commit().map_err(storage_error)
}

fn bot_child_fk_violations(conn: &Connection) -> Result<i64> {
    let mut total = 0;
    for table in BOT_CHILD_TABLES {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_foreign_key_check(?1)",
                [table],
                |row| row.get(0),
            )
            .map_err(storage_error)?;
        total += count;
    }
    Ok(total)
}

fn apply_migrations_through_0010(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_0001).map_err(storage_error)?;
    conn.execute_batch(MIGRATION_0002).map_err(storage_error)?;
    conn.execute_batch(MIGRATION_0003).map_err(storage_error)?;
    apply_migration_0004(conn)?;
    apply_migration_0005(conn)?;
    // 0006-0007 are pure CREATE TABLE/INDEX IF NOT EXISTS: idempotent, no guard.
    conn.execute_batch(MIGRATION_0006).map_err(storage_error)?;
    conn.execute_batch(MIGRATION_0007).map_err(storage_error)?;
    apply_migration_0008(conn)?;
    conn.execute_batch(MIGRATION_0009).map_err(storage_error)?;
    apply_migration_0010(conn)?;
    Ok(())
}

fn apply_migration_0004(conn: &Connection) -> Result<()> {
    if !pull_request_source_repository_exists(conn)? {
        conn.execute_batch(MIGRATION_0004).map_err(storage_error)?;
        return Ok(());
    }

    conn.execute_batch(MIGRATION_0004_BACKFILL)
        .map_err(storage_error)?;
    Ok(())
}

fn pull_request_source_repository_exists(conn: &Connection) -> Result<bool> {
    column_exists(conn, "pull_requests", "source_repository")
}

fn apply_migration_0005(conn: &Connection) -> Result<()> {
    if column_exists(conn, "repositories", "family")? {
        return Ok(());
    }
    conn.execute_batch(MIGRATION_0005).map_err(storage_error)?;
    seed_repository_families(conn)?;
    conn.execute_batch(MIGRATION_0005_PREFIX_SEED)
        .map_err(storage_error)?;
    Ok(())
}

fn apply_migration_0008(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_0008).map_err(storage_error)?;
    if !column_exists(conn, "user_accounts", "must_change_password")? {
        conn.execute_batch(
            "ALTER TABLE user_accounts ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;",
        )
        .map_err(storage_error)?;
    }
    if !column_exists(conn, "web_sessions", "csrf_token")? {
        conn.execute_batch(
            "ALTER TABLE web_sessions ADD COLUMN csrf_token TEXT NOT NULL DEFAULT '';",
        )
        .map_err(storage_error)?;
    }
    Ok(())
}

fn apply_migration_0010(conn: &Connection) -> Result<()> {
    validate_canonical_account_logins(conn)?;
    add_column_if_missing(
        conn,
        "user_accounts",
        "display_name",
        "ALTER TABLE user_accounts ADD COLUMN display_name TEXT NOT NULL DEFAULT '';",
    )?;
    conn.execute(
        "UPDATE user_accounts SET display_name = login WHERE display_name = ''",
        [],
    )
    .map_err(storage_error)?;
    add_column_if_missing(
        conn,
        "user_accounts",
        "status",
        "ALTER TABLE user_accounts ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending_activation', 'pending_mfa', 'active', 'disabled', 'locked'));",
    )?;
    add_column_if_missing(
        conn,
        "user_accounts",
        "auth_epoch",
        "ALTER TABLE user_accounts ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0 CHECK (auth_epoch >= 0);",
    )?;
    add_column_if_missing(
        conn,
        "web_sessions",
        "auth_epoch",
        "ALTER TABLE web_sessions ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0 CHECK (auth_epoch >= 0);",
    )?;
    add_column_if_missing(
        conn,
        "personal_access_tokens",
        "auth_epoch",
        "ALTER TABLE personal_access_tokens ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0 CHECK (auth_epoch >= 0);",
    )?;
    conn.execute_batch(MIGRATION_0010).map_err(storage_error)?;
    Ok(())
}

fn apply_migration_0011(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "reviews", "head_sha", MIGRATION_0011)
}

fn apply_migration_0013(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "repositories", "pushed_at", MIGRATION_0013)
}

fn apply_migration_0014(conn: &Connection) -> Result<()> {
    add_column_if_missing(
        conn,
        "repositories",
        "default_branch_protection_opt_out",
        MIGRATION_0014,
    )
}

fn apply_migration_0015(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "repository_aliases", "origin", MIGRATION_0015)
}

fn apply_migration_0016(conn: &Connection) -> Result<()> {
    add_column_if_missing(conn, "reviews", "dismissed_review_id", MIGRATION_0016)
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    statement: &str,
) -> Result<()> {
    if !column_exists(conn, table, column)? {
        conn.execute_batch(statement).map_err(storage_error)?;
    }
    Ok(())
}

fn validate_canonical_account_logins(conn: &Connection) -> Result<()> {
    let mut stmt = conn
        .prepare("SELECT login FROM user_accounts ORDER BY login")
        .map_err(storage_error)?;
    let mut rows = stmt.query([]).map_err(storage_error)?;
    let mut seen = std::collections::BTreeMap::<String, String>::new();
    let mut logins = Vec::new();
    while let Some(row) = rows.next().map_err(storage_error)? {
        let login: String = row.get(0).map_err(storage_error)?;
        let folded = login.to_ascii_lowercase();
        if let Some(previous) = seen.insert(folded.clone(), login.clone()) {
            return Err(super::ForgeError::Storage(format!(
                "account login case-fold collision: {previous} and {login}"
            )));
        }
        logins.push((login, folded));
    }
    for (login, folded) in logins {
        let canonical = login == folded
            && !login.is_empty()
            && login.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            });
        if !canonical {
            return Err(super::ForgeError::Storage(format!(
                "account login is not canonical lowercase ASCII: {login}"
            )));
        }
    }
    Ok(())
}

/// First-run seed: derive a family from import provenance. Import stamps the
/// description as `imported from <path>`; a repository checked out under a
/// dedicated `*-split` grouping directory (the established repo-family
/// convention, e.g. `/home/ubuntu/veox-split/veox-nht`) belongs to the family
/// named after that directory. Direct home-dir imports stay standalone.
fn seed_repository_families(conn: &Connection) -> Result<()> {
    let mut updates: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, description FROM repositories WHERE family IS NULL")
            .map_err(storage_error)?;
        let mut rows = stmt.query([]).map_err(storage_error)?;
        while let Some(row) = rows.next().map_err(storage_error)? {
            let id: String = row.get(0).map_err(storage_error)?;
            let description: Option<String> = row.get(1).map_err(storage_error)?;
            if let Some(family) = family_from_import_provenance(description.as_deref()) {
                updates.push((id, family));
            }
        }
    }
    for (id, family) in updates {
        conn.execute(
            "UPDATE repositories SET family = ?1 WHERE id = ?2",
            rusqlite::params![family, id],
        )
        .map_err(storage_error)?;
    }
    Ok(())
}

fn family_from_import_provenance(description: Option<&str>) -> Option<String> {
    let path = description?.strip_prefix("imported from ")?.trim();
    let parent = std::path::Path::new(path).parent()?;
    let dir = parent.file_name()?.to_str()?;
    if dir.ends_with("-split") {
        Some(dir.to_string())
    } else {
        None
    }
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(storage_error)?;
    let mut rows = stmt.query([]).map_err(storage_error)?;
    while let Some(row) = rows.next().map_err(storage_error)? {
        let name: String = row.get(1).map_err(storage_error)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "migrations_upgrade_tests.rs"]
mod upgrade_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn pre_0005_connection() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute_batch(MIGRATION_0001).expect("0001");
        conn.execute_batch(MIGRATION_0002).expect("0002");
        conn.execute_batch(MIGRATION_0003).expect("0003");
        apply_migration_0004(&conn).expect("0004");
        conn
    }

    fn historical_review_connection() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        apply_migrations_through_0010(&conn).expect("migrate through 0010");
        assert!(!column_exists(&conn, "reviews", "head_sha").expect("inspect old shape"));
        conn.execute_batch(
            r#"
            INSERT INTO repositories (
              id, owner, name, full_name, private, default_branch, created_at, updated_at
            ) VALUES (
              '00000000-0000-0000-0000-000000000001', 'alice', 'demo', 'alice/demo', 1, 'main',
              '2026-08-26T00:00:00Z', '2026-08-26T00:00:00Z'
            );
            INSERT INTO issues (
              id, repo_id, number, title, state, author, created_at, updated_at
            ) VALUES (
              '00000000-0000-0000-0000-000000000002',
              '00000000-0000-0000-0000-000000000001',
              1, 'change', 'open', 'author',
              '2026-08-26T00:00:00Z', '2026-08-26T00:00:00Z'
            );
            INSERT INTO pull_requests (
              id, repo_id, number, issue_number, title, state, draft, author,
              head_json, base_json, mergeable, mergeable_state, merged,
              created_at, updated_at
            ) VALUES (
              '00000000-0000-0000-0000-000000000003',
              '00000000-0000-0000-0000-000000000001',
              1, 1, 'change', 'open', 0, 'author',
              '{"label":"feature","ref":"feature","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}',
              '{"label":"main","ref":"main","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}',
              0, 'blocked', 0, '2026-08-26T00:00:00Z', '2026-08-26T00:00:00Z'
            );
            INSERT INTO reviews (
              id, repo_id, pull_number, author, state, submitted_at
            ) VALUES (
              '00000000-0000-0000-0000-000000000004',
              '00000000-0000-0000-0000-000000000001',
              1, 'reviewer', 'APPROVED',
              '2026-08-26T00:00:00Z'
            );
            "#,
        )
        .expect("insert production-shape historical review");
        conn
    }

    #[test]
    fn migration_0011_preserves_historical_reviews_as_stale() {
        let conn = historical_review_connection();
        apply_migration_0011(&conn).expect("apply 0011");
        apply_migration_0011(&conn).expect("reapply 0011");
        let head_sha: Option<String> = conn
            .query_row(
                "SELECT head_sha FROM reviews WHERE id = '00000000-0000-0000-0000-000000000004'",
                [],
                |row| row.get(0),
            )
            .expect("read migrated review");
        assert_eq!(head_sha, None);
        // load_state reads the current schema; finish migrating first.
        apply_migrations(&conn).expect("migrate to current schema");
        let state = super::super::load_state(&conn).expect("load migrated production shape");
        let reviews = state
            .reviews
            .get(&("alice".to_string(), "demo".to_string(), 1))
            .expect("historical review retained");
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].head_sha, None);
        assert!(
            crate::effective_reviews_for_head(reviews, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .is_empty()
        );
    }

    #[test]
    fn migration_0013_adds_nullable_pushed_at() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        apply_migrations_through_0010(&conn).expect("migrate through 0010");
        apply_migration_0011(&conn).expect("0011");
        conn.execute_batch(MIGRATION_0012).expect("0012");
        assert!(!column_exists(&conn, "repositories", "pushed_at").expect("inspect old shape"));
        insert_repo(&conn, "00000000-0000-0000-0000-000000000001", "demo", None);

        apply_migration_0013(&conn).expect("apply 0013");
        apply_migration_0013(&conn).expect("reapply 0013");
        let pushed_at: Option<String> = conn
            .query_row(
                "SELECT pushed_at FROM repositories WHERE name = 'demo'",
                [],
                |row| row.get(0),
            )
            .expect("read migrated repo");
        assert_eq!(pushed_at, None);
    }

    #[test]
    fn migration_0014_adds_opt_out_defaulting_off() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        apply_migrations_through_0010(&conn).expect("migrate through 0010");
        apply_migration_0011(&conn).expect("0011");
        conn.execute_batch(MIGRATION_0012).expect("0012");
        apply_migration_0013(&conn).expect("0013");
        insert_repo(&conn, "00000000-0000-0000-0000-000000000001", "demo", None);

        apply_migration_0014(&conn).expect("apply 0014");
        apply_migration_0014(&conn).expect("reapply 0014");
        let opt_out: i64 = conn
            .query_row(
                "SELECT default_branch_protection_opt_out FROM repositories WHERE name = 'demo'",
                [],
                |row| row.get(0),
            )
            .expect("read migrated repo");
        assert_eq!(opt_out, 0);
    }

    #[test]
    fn migration_0015_adds_alias_origin_defaulting_to_transfer() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        apply_migrations_through_0010(&conn).expect("migrate through 0010");
        apply_migration_0011(&conn).expect("0011");
        conn.execute_batch(MIGRATION_0012).expect("0012");
        apply_migration_0013(&conn).expect("0013");
        apply_migration_0014(&conn).expect("0014");
        let repo_id = "00000000-0000-0000-0000-000000000001";
        let transaction_id = "00000000-0000-0000-0000-0000000000aa";
        insert_repo(&conn, repo_id, "demo", None);
        conn.execute(
            r#"
            INSERT INTO repository_transfer_journal (
              transaction_id, idempotency_key, request_fingerprint, repository_id,
              source_owner, source_name, destination_owner, destination_name,
              status, prepared_at
            ) VALUES (?2, 'k', 'f', ?1, 'old', 'demo', 'jeryu', 'demo', 'committed',
                      '2026-06-01T00:00:00Z')
            "#,
            rusqlite::params![repo_id, transaction_id],
        )
        .expect("insert journal");
        conn.execute(
            r#"
            INSERT INTO repository_aliases (
              old_owner, old_name, repository_id, canonical_owner, canonical_name,
              created_at, transaction_id
            ) VALUES ('old', 'demo', ?1, 'jeryu', 'demo', '2026-06-01T00:00:00Z', ?2)
            "#,
            rusqlite::params![repo_id, transaction_id],
        )
        .expect("insert alias");

        apply_migration_0015(&conn).expect("apply 0015");
        apply_migration_0015(&conn).expect("reapply 0015");
        let origin: String = conn
            .query_row("SELECT origin FROM repository_aliases", [], |row| {
                row.get(0)
            })
            .expect("read migrated alias");
        assert_eq!(origin, "transfer");
        assert!(
            conn.execute("UPDATE repository_aliases SET origin = 'other'", [])
                .is_err(),
            "origin is closed to transfer/rename"
        );
    }

    /// 0024 adds the recorded diff identity without inventing one: a head and
    /// a verdict written before it keep binding their exact sha.
    #[test]
    fn migration_0024_leaves_existing_rows_without_a_diff_identity() {
        let conn = historical_review_connection();
        apply_migrations(&conn).expect("apply through 0024");
        apply_migrations(&conn).expect("reapply idempotently");
        assert!(column_exists(&conn, "pull_requests", "head_patch_ids_json").unwrap());
        assert!(column_exists(&conn, "reviews", "head_patch_ids_json").unwrap());
        let pulls: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(head_patch_ids_json) FROM pull_requests",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let reviews: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(head_patch_ids_json) FROM reviews",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(pulls.0 > 0, "pull_requests fixture must contain rows");
        assert!(reviews.0 > 0, "reviews fixture must contain rows");
        assert_eq!(pulls.1, 0, "pull_requests identities remain NULL");
        assert_eq!(reviews.1, 0, "review identities remain NULL");
        let state = super::super::load_state(&conn).unwrap();
        let key = ("alice".to_string(), "demo".to_string(), 1);
        assert!(state.pulls[&key].head_patch_ids.is_empty());
        assert!(state.reviews[&key][0].head_patch_ids.is_empty());
    }

    /// 0026 adds the dismissal authority without inventing one: every
    /// existing row stays NULL, so no recorded dismissal changes meaning.
    #[test]
    fn migration_0026_leaves_existing_reviews_without_a_dismissal_authority() {
        let conn = historical_review_connection();
        apply_migrations(&conn).expect("apply through 0026");
        apply_migrations(&conn).expect("reapply idempotently");
        assert!(column_exists(&conn, "reviews", "dismissal_authority").unwrap());
        let reviews: (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(dismissal_authority) FROM reviews",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(reviews.0 > 0, "reviews fixture must contain rows");
        assert_eq!(reviews.1, 0, "dismissal authorities remain NULL");
        assert!(
            conn.execute("UPDATE reviews SET dismissal_authority = 'owner'", [])
                .is_err(),
            "dismissal_authority is closed to the recorded authorities"
        );
        let state = super::super::load_state(&conn).unwrap();
        let key = ("alice".to_string(), "demo".to_string(), 1);
        assert!(
            state.reviews[&key]
                .iter()
                .all(|review| review.dismissal_authority.is_none())
        );
    }

    #[test]
    fn migration_0027_numbers_existing_check_runs_in_insertion_order() {
        let conn = historical_review_connection();
        apply_migrations(&conn).expect("apply through 0027");
        apply_migrations(&conn).expect("reapply idempotently");
        assert!(column_exists(&conn, "check_runs", "creation_sequence").unwrap());
        for id in [
            "00000000-0000-0000-0000-0000000000a1",
            "00000000-0000-0000-0000-0000000000a2",
        ] {
            conn.execute(
                "INSERT INTO check_runs (id, repo_id, name, head_sha, status, started_at)
                 VALUES (?1, '00000000-0000-0000-0000-000000000001', 'p', 'abc', 'queued',
                         '2026-08-26T00:00:00Z')",
                [id],
            )
            .unwrap();
        }
        let stored: i64 = conn
            .query_row("SELECT MAX(creation_sequence) FROM check_runs", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(stored, 0, "existing rows keep 0 until loaded");
        let state = super::super::load_state(&conn).unwrap();
        let runs = &state.check_runs[&("alice".to_string(), "demo".to_string())];
        let order: Vec<(String, u64)> = runs
            .iter()
            .map(|run| (run.name.clone(), run.creation_sequence))
            .collect();
        assert_eq!(order, [("p".to_string(), 1), ("p".to_string(), 2)]);
    }

    #[test]
    fn migration_0016_preserves_unbound_dismissals() {
        let conn = historical_review_connection();
        apply_migration_0011(&conn).expect("apply predecessor");
        assert!(!column_exists(&conn, "reviews", "dismissed_review_id").unwrap());
        conn.execute_batch(
            r#"
            UPDATE reviews SET head_sha = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            INSERT INTO reviews (id, repo_id, pull_number, author, state, body, submitted_at, head_sha)
            SELECT '00000000-0000-0000-0000-000000000005', repo_id, pull_number,
                   author, 'DISMISSED', 'historical approval withdrawal', submitted_at, head_sha
            FROM reviews WHERE id = '00000000-0000-0000-0000-000000000004';
            INSERT INTO reviews (id, repo_id, pull_number, author, state, body, submitted_at, head_sha)
            SELECT '00000000-0000-0000-0000-000000000006', repo_id, pull_number,
                   'second-reviewer', 'CHANGES_REQUESTED', 'unresolved objection', submitted_at, head_sha
            FROM reviews WHERE id = '00000000-0000-0000-0000-000000000004';
            INSERT INTO reviews (id, repo_id, pull_number, author, state, body, submitted_at, head_sha)
            SELECT '00000000-0000-0000-0000-000000000007', repo_id, pull_number,
                   'second-reviewer', 'DISMISSED', 'unbound rejection withdrawal', submitted_at, head_sha
            FROM reviews WHERE id = '00000000-0000-0000-0000-000000000004';
            "#,
        ).expect("record historical target-less events");
        let preserved_fields = "SELECT json_group_array(json_array(id, author, state, body, head_sha, submitted_at)) FROM (SELECT * FROM reviews ORDER BY rowid)";
        let before: String = conn
            .query_row(preserved_fields, [], |row| row.get(0))
            .unwrap();
        apply_migrations(&conn).expect("apply 0012");
        apply_migrations(&conn).expect("reapply idempotently");
        let after: String = conn
            .query_row(preserved_fields, [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, after);
        let bound: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM reviews WHERE dismissed_review_id IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(bound, 0);
        let state = super::super::load_state(&conn).unwrap();
        let reviews = &state.reviews[&("alice".to_string(), "demo".to_string(), 1)];
        assert_eq!(reviews.len(), 4);
        assert!(
            reviews
                .iter()
                .all(|review| review.dismissed_review_id.is_none())
        );
        let effective =
            crate::effective_reviews_for_head(reviews, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].author, "second-reviewer");
        assert_eq!(effective[0].state, crate::ReviewState::ChangesRequested);
    }

    fn insert_repo(conn: &Connection, id: &str, name: &str, description: Option<&str>) {
        conn.execute(
            r#"
            INSERT INTO repositories (
              id, owner, name, full_name, private, description, default_branch,
              archived, disabled, created_at, updated_at
            ) VALUES (?1, 'jeryu', ?2, 'jeryu/' || ?2, 1, ?3, 'main', 0, 0,
                      '2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z')
            "#,
            rusqlite::params![id, name, description],
        )
        .expect("insert repo");
    }

    fn family_of(conn: &Connection, name: &str) -> Option<String> {
        conn.query_row(
            "SELECT family FROM repositories WHERE name = ?1",
            rusqlite::params![name],
            |row| row.get(0),
        )
        .expect("query family")
    }

    /// Upgrading a pre-0005 database adds the column and seeds families from
    /// `-split` import provenance and the known name-prefix groups, while
    /// direct home-dir imports stay standalone. Re-applying is a no-op that
    /// must not overwrite operator edits.
    #[test]
    fn sqlite_open_seeds_repository_families() {
        let conn = pre_0005_connection();
        insert_repo(
            &conn,
            "00000000-0000-0000-0000-000000000001",
            "veox-nht",
            Some("imported from /home/ubuntu/veox-split/veox-nht"),
        );
        insert_repo(
            &conn,
            "00000000-0000-0000-0000-000000000002",
            "jmcp-core",
            None,
        );
        insert_repo(
            &conn,
            "00000000-0000-0000-0000-000000000003",
            "jmcp",
            Some(""),
        );
        insert_repo(
            &conn,
            "00000000-0000-0000-0000-000000000004",
            "openQG",
            Some("imported from /home/ubuntu/openQG"),
        );

        apply_migration_0005(&conn).expect("0005");
        assert_eq!(family_of(&conn, "veox-nht").as_deref(), Some("veox-split"));
        assert_eq!(family_of(&conn, "jmcp-core").as_deref(), Some("jmcp-split"));
        assert_eq!(family_of(&conn, "jmcp").as_deref(), Some("jmcp-split"));
        assert_eq!(family_of(&conn, "openQG"), None);

        // Idempotent: a second apply leaves operator edits alone.
        conn.execute(
            "UPDATE repositories SET family = 'custom' WHERE name = 'openQG'",
            [],
        )
        .expect("operator edit");
        apply_migration_0005(&conn).expect("0005 reapply");
        assert_eq!(family_of(&conn, "openQG").as_deref(), Some("custom"));
    }
}
