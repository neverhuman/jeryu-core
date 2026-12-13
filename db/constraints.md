# SQLite Constraints And Rollback Notes

## 0001 Core Forge Tables

The initial migration creates durable rows for repositories, issues, pull
requests, reviews, check runs, branch protection, webhooks, webhook deliveries,
and per-repository counters.

Constraint policy:
- `repositories.full_name` and `(owner, name)` are unique.
- Issues and pull requests are unique per `(repo_id, number)`.
- Reviews, check runs, branch protection rules, webhooks, and deliveries carry
  foreign key references back to their repository.
- State fields use `CHECK` constraints for known wire values.
- Counters use `CHECK (issue_next > 0)` and `CHECK (pull_next > 0)`.

Rollback/backfill:
- Before applying a shape-changing migration, take a copy with SQLite
  `VACUUM INTO`.
- Backfills must run inside a transaction and record row counts in the migration
  report.
- Rollback for 0001 is dropping the empty schema before first production use; in
  a populated store, restore from the pre-migration copy instead of destructive
  down-SQL.
- Long-running backfills should acquire the application migration lock before
  writes and release it only after constraints validate.

## 0002 Core Forge Auxiliary Tables

The second migration adds auxiliary rows for users, organizations, teams,
labels, issue comments, review comments, commit statuses, CODEOWNERS contents,
and webhook names. These tables preserve the typed `ForgeCore` resources that
do not need first-class relational columns in 0001.

Constraint policy:
- Users and organizations are unique by login.
- Teams are unique per `(organization, slug)` and cascade with their
  organization.
- Labels, issue comments, review comments, commit statuses, CODEOWNERS, and
  webhook metadata cascade with their repository-owned parent rows.
- JSON payload columns must pass `json_valid`.

Rollback/backfill:
- 0002 is additive. A rollback before production use can drop these auxiliary
  tables after taking a `VACUUM INTO` copy.
- In a populated store, restore from the pre-migration database copy instead of
  deleting auxiliary rows in place.

## 0003 Core Forge README Rows

The third migration persists one canonical README markdown row per repository
so the local publish flow can round-trip README updates through the typed
`ForgeCore` boundary instead of mutating the tracked file directly.

Constraint policy:
- `repository_readmes.repo_id` is the primary key and cascades with the owning
  repository row.
- `repository_readmes.contents` stores the canonical markdown source text and
  must remain as raw UTF-8 text.
- Repositories without a stored README continue to synthesize the local
  fallback README at read time until a publish helper writes the managed block.

Rollback/backfill:
- 0003 is additive. Before applying it to a populated store, take a `VACUUM
  INTO` copy and keep that pre-migration database as the rollback target.
- No backfill is required because existing repositories keep their synthesized
  README until the first local publish writes a persisted row.
- If a rollback is needed after content has been published, restore the
  pre-migration database copy rather than deleting `repository_readmes` rows in
  place.

## 0004 Pull Request Source Repository

The fourth migration adds `pull_requests.source_repository` so pull requests
can record the originating repository full name for fork and trust checks.

Constraint policy:
- `source_repository` is stored as `TEXT NOT NULL` with a default empty string
  during the schema change, then backfilled to the owning repository full name.
- New PRs default the field to the base repository full name unless an
  explicit non-empty source repository is supplied.
- The SQLite open path must check `PRAGMA table_info(pull_requests)` before
  applying the `ALTER TABLE` migration so repeated opens stay idempotent.
- `source_repository` is provenance metadata only. Branch-protection
  enforcement still depends on reviews, checks, signed commits, history
  shape, and admin policy; provenance does not grant merge or ref-operation
  bypasses.

Rollback/backfill:
- Before applying 0004 to a populated store, take a `VACUUM INTO` copy and
  keep it as the rollback target.
- Backfill the existing rows to the repository full name in the same
  transaction; the open helper may repeat the empty-string backfill safely and
  should be able to reopen the same database without changing already
  backfilled rows.
- The migration file carries timeout-guard metadata for the lock-sensitive
  `ALTER TABLE` so audit evidence can prove the shape change is not expected to
  wait indefinitely on traffic.
- If a rollback is needed after the field has been populated, restore the
  pre-migration database copy rather than deleting source provenance in place.

## 0008 Public portal auth and repo grants

The eighth migration adds durable web account credentials, hashed sessions,
hashed personal access tokens, and per-repository grants.

- `user_accounts.login` references the profile `users.login` row and stores
  Argon2id PHC password hashes only.
- `user_accounts.must_change_password` marks bootstrap and admin-reset
  credentials as temporary until the user changes the password through the
  typed forge API. A self-service recovery clears it and, like every
  recovery, revokes every credential, as a password change does.
- `web_sessions.token_hash` and `personal_access_tokens.token_hash` are
  SHA-256 hashes of high-entropy bearer values; plaintext tokens are never
  stored.
- `web_sessions.csrf_token` is a per-session random value required by the HTTP
  edge for unsafe cookie-authenticated requests; legacy rows from an older 0008
  shape receive an empty value and cannot pass CSRF validation for unsafe
  requests.
- `repo_access_grants` keys access by `(login, repo_id)` and cascades with both
  the account and repository.
- Grant values are constrained to `read`, `write`, or `admin`; global
  administrator users are represented by `user_accounts.role = 'admin'`.
- The snapshot save threads every new table through `State`, `load_state`,
  `stage_state`, and `storage::snapshot::OWNED_TABLES` so account state
  survives unrelated forge mutations.

Rollback/backfill:
- Before applying 0008 to a populated store, take a `VACUUM INTO` copy and keep
  it as the rollback target.
- Reopening an existing 0008 store adds `must_change_password` and `csrf_token`
  with safe defaults when those columns are absent. No credential material is
  generated for existing profile-only users.
- Admin password reset revokes that user's sessions and personal access tokens
  in the typed forge state before persistence.
- Rollback drops the additive auth/grant tables only for pre-production use; in
  a populated store, restore the pre-migration database copy instead of
  deleting account rows in place.

## 0009 Repository transfer journals and aliases

The ninth migration adds durable two-phase repository-transfer journals and
read-only old-slug aliases. The application prepares a journal before moving
storage, then records exactly one terminal `committed` or `failed` result.

Constraint policy:
- `repository_transfer_journal.transaction_id` is the primary key and each
  `idempotency_key` is unique. Both identify one immutable transfer attempt.
- Every journal references `repositories.id` with `ON DELETE CASCADE`.
  `status` is closed to `prepared`, `committed`, or `failed`; `receipt_json`,
  when present, must be valid JSON.
- `repository_aliases` is keyed by the old `(owner, name)` slug, references
  both the immutable repository UUID and its transfer transaction, and rejects
  duplicate repository/old-slug triples.
- Preparation rejects a destination that collides with either a canonical
  repository slug or an existing alias. Commit rechecks the destination inside
  the same locked state transition before re-keying any repository-owned row.
- `repository_transfer_journal` and `repository_aliases` are threaded through
  `State`, `load_state`, `stage_state`, and `storage::snapshot::OWNED_TABLES`;
  unrelated snapshot saves must preserve both tables.
- A failed journal is terminal. Replaying the exact failure reason returns the
  original record unchanged; a different reason is a conflict and cannot
  replace the original completion timestamp or cause.

Rollback/backfill:
- The migration is additive and requires no backfill. Both tables start empty
  and are populated only by explicit transfer operations.
- Before applying 0009 to a populated store, take a `VACUUM INTO` copy while
  holding the application migration lock and retain it as the restoration
  target.
- The staged rollback is non-destructive: disable new transfer operations,
  retain both recovery tables, and roll forward after repair. If schema removal
  is unavoidable, restore the pre-migration copy instead of dropping live
  journals or aliases.

## 0010 Account lifecycle, invitations, and owner bootstrap

The tenth migration extends durable accounts with canonical identity and
credential epochs, and adds hash-only invitation, activation-challenge, and
permanent first-owner bootstrap state.

Constraint policy:
- Existing account logins are preflighted before any shape change. ASCII
  case-fold collisions and every non-canonical login fail the open; the
  migration never silently renames identities or rewrites foreign keys.
- `user_accounts.display_name` backfills from the canonical login.
  `user_accounts.status` is closed to `pending_activation`, `pending_mfa`,
  `active`, `disabled`, or `locked`, and existing accounts backfill to
  `active` for compatibility. `auth_epoch` is nonnegative and starts at zero.
- Sessions and personal access tokens persist the account epoch at issuance.
  Authentication requires both an active account and an exact epoch match.
- Invitation activation secrets and activation challenges are random 256-bit
  values stored only as 64-character SHA-256 hashes. Administrative listing
  models omit both hashes and plaintext values.
- Invitation expiry is at most 24 hours. A partial unique index permits only
  one unconsumed, unrevoked reservation per canonical login; the typed create
  path revokes expired reservations in the same state transaction before
  inserting a successor.
- Activation attempts are bounded, challenges are short-lived and single-use,
  and completion marks both the invitation and challenge consumed in the same
  state transaction that creates the `pending_mfa` account.
- `owner_bootstrap_state` has exactly one singleton row. Completion of the
  first bootstrap owner invitation changes it permanently to consumed; the
  typed API refuses later owner bootstrap invitations even if the first owner
  is disabled or removed from runtime access.
- `account_invitations`, `account_activation_challenges`, and
  `owner_bootstrap_state` are threaded through `State`, `load_state`,
  `stage_state`, and `storage::snapshot::OWNED_TABLES`; unrelated snapshot
  saves preserve them.

Rollback/backfill:
- Before applying 0010 to a populated store, hold the application migration
  lock and create a verified `VACUUM INTO` copy. Record the existing-account
  count, the canonical-login preflight result, and the copy hash in the
  migration receipt.
- The only data backfill sets existing display names to their login and applies
  the safe `active`/epoch-zero defaults to existing accounts and credentials.
  No invitation, activation secret, challenge, bootstrap credential, session,
  or PAT is generated by migration.
- If canonical-login preflight fails, leave the database unopened and resolve
  the collision through a separately reviewed identity-disposition procedure;
  do not edit login rows ad hoc during startup.
- Rollback is restore-only for a populated store. Stop writers, restore the
  verified pre-0010 copy, and verify its refs and metadata before restarting;
  do not drop invitation or bootstrap tables in place because that could
  re-enable consumed bootstrap authority or lose revocation evidence.

## 0011 Review exact-head binding

The eleventh migration adds nullable `reviews.head_sha` so review audit history
is distinct from current-head merge authority.

Constraint policy:
- Existing rows remain `NULL`; they are retained as audit history but are stale
  for every current pull-request head.
- Every newly created review captures the pull request's exact head while Core
  holds the state write lock. HTTP callers also supply that head as an
  optimistic-concurrency guard, and a moved head rejects the review.
- At most one explicit verdict per reviewer is effective at the current head.
  Comments preserve it; targeted dismissal semantics are specified under 0016.
  A later approval supersedes that reviewer's earlier changes
  request at the same head; another reviewer's current changes request remains a
  merge blocker.
- Head movement invalidates approvals and changes requests without deleting or
  rewriting any review row.

Rollback/backfill:
- Before applying 0011 to a populated store, hold the application migration lock
  and retain a verified `VACUUM INTO` copy.
- There is deliberately no backfill. Inferring historical review heads would
  turn unauditable guesses into merge authority.
- The additive column remains during an application rollback. If schema removal
  is unavoidable, restore the verified pre-0011 copy rather than rebuilding the
  live reviews table in place.

## 0028 Provider deployment evidence

The append-only deployment_evidence journal is scoped by repository UUID and
environment, with a contiguous revision per accepted shadow rollout or probe.
It follows the 0012 dedicated append path outside snapshot reconciliation.
There is no backfill from deployment statuses. Existing successes do not
establish provider health. Binary rollback retains the table. Keep a verified
pre-apply VACUUM INTO snapshot and recover forward if new evidence arrived.

## 0012 Deployments

`deployments` and `deployment_statuses` hold the deploy history in the GitHub
Deployments API shape.

Constraint policy:
- Append-only. The forge has no update or delete path for either table; a
  deployment's outcome changes only by appending a `deployment_statuses` row,
  and GitHub's `auto_inactive` appends an `inactive` row rather than editing.
- No foreign key to `repositories`. `SqliteStore::persist` deletes and
  reinserts `repositories` on every mutation, so an `ON DELETE CASCADE` would
  erase the whole history on any forge write. Rows carry the repository's stable
  id plus a denormalized owner/name, like `forge_audit_log` (0006).
- Neither table is State-owned, so no snapshot save touches them; writes go through
  `append_deployment` / `append_deployment_statuses` and reads are loaded on open.
- `sha` is a full 40-character lowercase hex id; `state` is one of GitHub's
  seven deployment states.

Rollback/backfill:
- No backfill; both tables start empty.
- `db/rollbacks/0012_deployments.sql` drops them. Deploy history is not
  re-derivable, so keep the pre-apply `.backup` snapshot.

Deployment read identity and transition invariants:
- Read and status-write scopes use immutable repository IDs. Recreating a deleted
  namespace never grants access to that prior repository’s retained history.
  Repository lookup and history access share the same state lock, so a concurrent
  namespace replacement cannot split identity validation from the operation.
- Existing deployment JSON is rebound to the stored SQL repo_id when loaded.
- A success and all its auto-inactive rows commit in one SQLite transaction before
  memory changes. Any failed row rolls the entire transition back.
- Current environment state requires an effective success. Historical successes
  remain available as rollback candidates after inactivation.

## 0013 Repository last push

The thirteenth migration adds nullable `repositories.pushed_at` (RFC 3339 UTC).

Constraint policy:
- Written only after a successful receive-pack or server-side ref update that
  moved at least one ref (`ForgeCore::record_repository_push`); rejected or
  no-op pushes leave it unchanged. The value never moves backwards.
- `NULL` means no push observed and no git history to backfill from.

Rollback/backfill:
- Existing rows start `NULL`; `ForgeCore::backfill_repository_pushed_at` fills
  them once from the newest committer date across refs. Rows that already
  carry a value are never overwritten.
- `db/rollbacks/0013_repository_pushed_at.sql` is non-destructive; the value is
  re-derivable from git.

## 0014 Repository default-branch protection opt-out

The fourteenth migration adds `repositories.default_branch_protection_opt_out`
(`INTEGER NOT NULL DEFAULT 0`, `0`/`1`).

Constraint policy:
- Default `0`: automatic PR-only protection of the default branch (on create
  and on every open) is unchanged.
- Set only by an active global admin through
  `ForgeCore::set_default_branch_protection_opt_out`, audited as
  `repository.default_branch_protection_opt_out`.
- Refused, and ignored if already set, for a repository whose branch
  protection requires any status context.
- `db/rollbacks/0014_repository_default_branch_protection_opt_out.sql` is
  non-destructive; an older application re-protects the default branch.

## 0015 Repository alias origin

The fifteenth migration adds `repository_aliases.origin`
(`TEXT NOT NULL DEFAULT 'transfer'`, closed to `transfer`/`rename`).

Constraint policy:
- `transfer` aliases come from the two-phase transfer journal; `rename`
  aliases come from `ForgeCore::rename_repository`, audited as
  `repository.renamed`. Every rename also writes a committed
  `repository_transfer_journal` row, so the alias foreign key to its
  transaction holds for both origins.
- An alias only answers for a slug that has no canonical repository: a
  repository created later at the old name takes precedence. Each rename
  retargets every alias of the moved repository, so a chain of renames resolves
  to the final name in one lookup; renaming onto one of its own old names
  drops that alias.
- `db/rollbacks/0015_repository_alias_origin.sql` is non-destructive; an older
  application keeps the redirects and reads every alias as `transfer`.

## 0016 Targeted review dismissal

The additive nullable `reviews.dismissed_review_id` stores the UUID of the
verdict removed by a new immutable `DISMISSED` event; its body stores the reason.
Existing rows remain unchanged with a NULL target. The application guards the
column addition with `PRAGMA table_info(reviews)` for repeated opens.

Core validates the same repository, PR, current head, actor authority and
effective explicit verdict while holding its state write guard. The actor is
the verdict's own author, or an administrator under the rules in
`docs/review-semantics.md`; 0026 records that authority on the row. It rejects blank reasons,
generic target-less dismissal submissions and author self approvals. The shared
PR selector excludes inherited self approvals from required-count and CODEOWNERS
qualification. A targeted dismissal clears only its named current verdict and
never restores an older one. A historical target-less dismissal suppresses a
preceding approval but cannot erase a rejection; a later explicit decision can
establish a new verdict. Headless events remain unbound history.

No self-referential foreign key is added: the snapshot save reconciles the
history in one pass. Core enforces the target's identity and scope;
UUID parsing fails on corrupt stored values. Existing repository/PR foreign keys
remain. SQLite provides no row-level security here: the owning service and its
filesystem boundary remain responsible for tenant and actor access. A raw actor
login and an implicitly created profile are not authenticated account custody.

Before applying the migration, stop writers, hold the migration lock and retain
a verified consistent `VACUUM INTO` copy. The column addition needs the schema
write lock; use the recorded bounded lock and statement timeouts. There is no
data backfill. Do not start an older writer against the migrated database: its
full-state rewrite erases target bindings. The rollback notice retains all audit
rows; after accepted mutations, recover forward. Full state rollback is available
only when it would lose no accepted mutation.

## 0017 Account bots

Adds `bots`, `bot_keys`, `bot_refresh_tokens`, `bot_operations`, and
`bot_activity`. A bot belongs to one account. Its reach is general, a
repository list, or one task, and Core rejects a reach that includes a
repository the account cannot already read. Enrollment secrets are Argon2id
PHC strings. Refresh tokens store only a SHA-256. A lost-response replay
keeps the successor token only as vault-sealed ciphertext in
`bot_operations.result_json`; a `bot.token.refresh` row that is not sealed is
dropped when the database opens. Activity rows have no secret
column. `(owner, slug)` is unique. `auth_epoch` copies the account epoch at
enrollment. Password change, disable, and lock leave it stale, revoke
enrollment keys, drop refresh tokens, and increase `credential_generation`.
Self-service recovery (`recover_password`) does the same as a password change
(`docs/adr/0001`).
The owner recovers a bot with key rotation, which copies the current epoch
and does not leave the previous key in the five-minute grace window.
`credential_generation` starts at 1 and also increases when a rotated refresh
token is reused or the bot is revoked, so previously issued access tokens
fail the next check. An expired refresh token does not increase it. A bot's
repository check uses explicit grants. Forge admin is not a grant. A public
repository still allows a read.

The tables are created with `IF NOT EXISTS` and start empty. No backfill.
Take a `VACUUM INTO` copy before applying the migration to a populated store.
`db/rollbacks/0017_account_bots.sql` does not drop the tables. Restore that
snapshot when no accepted bot row would be lost. After accepted bot mutations,
recover forward. An older writer that snapshots State without these tables
deletes the rows on its next save, so do not run that writer against a
migrated database.

## 0018 Waitlist signups

The eighteenth migration creates `waitlist_signups`. A row is a normalized
email, an optional display name, an optional note, a status, a source, a
request count, and the first and latest request times. It is not an account,
a session, or an invitation.

This expansion follows `0017` account bots, which is on main. It does not
depend on the bot tables.

Constraint policy:
- `email` is the primary key. It is stored trimmed and in ASCII lowercase, with
  one `@`, no spaces, and a dotted domain. Core rejects any other shape before
  insert.
- `name` is null or a trimmed value of at most 80 characters. `note` is null or
  a trimmed value of at most 280 characters. Blank input is stored as null.
  Control characters are rejected.
- `status` is `listed`, `invited`, or `declined`. A public join creates `listed`
  and does not change an existing status.
- `source` is `landing`.
- `request_count` starts at 1. A second join for the same email returns the
  stored row and does not write, so name, note, status, `created_at`,
  `last_requested_at`, and `request_count` stay as stored. It does not create
  a user.
- The table is threaded through `State`, `load_state`, `stage_state`, and
  `storage::snapshot::OWNED_TABLES`. An unrelated snapshot save keeps the rows.
  An older application that does not own the table leaves it untouched.

Rollback/backfill:
- There is no backfill. The table starts empty.
- Before applying 0018 to a populated store, stop writers, hold the migration
  lock, and keep a verified `VACUUM INTO` copy.
- `db/rollbacks/0018_waitlist_signups.sql` drops the table and deletes every
  stored address. Use that only before the rows are relied on. After signups
  exist, recover forward.

## 0019 Provider Connections

Connect-once credentials for managed agents (contracts connection-v1).

Constraint policy:
- One row per `(owner_id, provider, provider_account)`. `owner_id` starts with
  `user/` or `service/`; it has no foreign key because service accounts are
  not `user_accounts` rows.
- `provider` is `claude`, `codex`, or `grok`; `credential_kind` is
  `oauth_refresh` or `api_key`; `state` is `pending`, `connected`, or
  `disconnected`.
- A row holds a sealed secret exactly when it is `connected`. Disconnect drops
  the secret and bumps `connection_generation` in the same commit.
- `sealed_secret` is JSON of an AES-256-GCM envelope; plaintext secrets are
  never stored. `secret_version` counts refresh rotations within a generation.

Rollback/backfill:
- No backfill: the table starts empty.
- Rollback retains the table (see `db/rollbacks/0019_provider_connections.sql`).

## 0020 Bot Access Tokens

Scoped agent tokens: a long-lived bearer that acts as one account bot.

Constraint policy:
- `token_hash` is the SHA-256 of the token and the primary key; the token
  itself is never stored. `token_id` is the 12-character public id, unique.
- A row belongs to one bot (`bot_id`, cascade on delete). It is valid while
  `generation` equals the bot's `credential_generation`, it is not revoked and
  it has not expired. Suspending or revoking the bot, or an owner account
  event, bumps the generation and ends every token of that bot.
- `key_id` records the bot key that was live at issue, for audit only.
- `label` is optional and at most 80 characters.
- `last_used_at` is advisory: it is kept in memory and written with the next
  mutation.

Rollback/backfill:
- No backfill: the table starts empty.
- Rollback retains the table (see `db/rollbacks/0020_bot_access_tokens.sql`).

## 0021 Bot kind free form

Rebuilds `bots` without the 0017 `CHECK (kind IN ('grok', 'muse'))`. The kind
is a label and grants nothing; reach and the owner's grants decide access.

Constraint policy:
- `kind` now matches `^[a-z][a-z0-9-]{0,31}$`, enforced in Core
  (`BotKind::parse`) and by a `CHECK` using `length`, `GLOB '[a-z]*'` and
  `NOT GLOB '*[^a-z0-9-]*'`. `grok` and `muse` stay valid; `agent` is the
  default an enrollment gets when it names no kind.
- Every other column, the `(owner, slug)` uniqueness, the `owner` foreign key
  and `idx_bots_owner` are unchanged.
- `reach_json` may now also hold `{"mode":"owners","owners":[...]}`: 1 to 20
  distinct owner names. It is JSON, so no schema change is needed for it.

Rebuild and foreign keys:
- `bot_keys`, `bot_refresh_tokens`, `bot_operations`, `bot_activity` and
  `bot_access_tokens` reference `bots(id) ON DELETE CASCADE`. With foreign
  keys on, `DROP TABLE bots` would delete their rows. `apply_migration_0021`
  turns foreign keys off (it cannot change inside a transaction), runs the
  rebuild in one transaction, refuses to commit if the bot child tables gained
  a `foreign_key_check` violation, and restores the caller's setting.
- The guard is the 0017 `CHECK` text in `sqlite_master`: 0017 re-runs
  `CREATE TABLE IF NOT EXISTS bots` on every open, so a fresh database gets the
  old shape and 0021 rebuilds it once; afterwards both are no-ops.

Rollback/backfill:
- No backfill: rows are copied unchanged.
- Take a `VACUUM INTO` copy before applying to a populated store.
- `db/rollbacks/0021_bot_kind_free_form.sql` keeps the new table. Restoring
  the 0017 `CHECK` would reject any bot with another kind, and a rebuild that
  drops such bots would cascade into their keys and tokens. Restore the
  snapshot only when no bot with another kind was enrolled since; otherwise
  recover forward. An older application cannot load a bot with a kind it does
  not know, so do not run one against such a database.

## 0022 Provider Connection Rotation

A refresh's rotation marker and the `auth_required` state (contracts
connection-v1 §3). SQLite cannot change a CHECK in place, so 0022 rebuilds
`provider_connections` in one transaction with the same rows.

Constraint policy:
- `state` adds `auth_required`, which holds no secret: the sealed secret is
  still present exactly when the row is `connected`.
- `rotation_secret_version` and `rotation_started_at` are set together or
  not at all, and only on a `connected` row: the marker a refresh records
  before calling the provider and clears in the commit that ends it.

Rollback/backfill:
- No backfill: every row keeps its values with no rotation in flight.
- Rollback retains the rebuilt table (see
  `db/rollbacks/0022_provider_connection_rotation.sql`); a binary from before
  0022 cannot load an `auth_required` row, so recover forward.

## 0023 Team Bots

An organization may own a bot (records 0008 and 0009). `bots.owner` referenced
`user_accounts(login)`, and an organization is not an account, so 0023 rebuilds
`bots` without that foreign key.

Constraint policy:
- `owner_kind` is `user` or `organization`; every existing bot becomes `user`.
- `steward_team` is set exactly when `owner_kind = 'organization'` (a `CHECK`).
- `(owner, slug)` stays unique and `idx_bots_owner` is recreated. Core keeps
  account and organization logins apart, and neither is ever deleted, so the
  dropped cascade is never needed; a bot whose owner is missing never
  authenticates.
- `bot_repo_grants(bot_id, repo_id)` holds a team bot's own grants: `access`
  is `read` or `write` only, and both keys cascade from `bots` and
  `repositories`.
- `bot_access_tokens.issued_by` is `NULL` on every token issued before 0023.

Rebuild and foreign keys:
- The same as 0021: foreign keys off around one transaction, the bot child
  tables may not gain a `foreign_key_check` violation, and the caller's setting
  is restored. The guard is the `owner_kind` column.

Rollback/backfill:
- No backfill. Take a `VACUUM INTO` copy before applying to a populated store.
- `db/rollbacks/0023_team_bots.sql` keeps the new shape. A binary from before
  0023 cannot load a team bot and would delete grants and issuers on its next
  save; restore the snapshot only when none was created since, otherwise
  recover forward.

## 0025 Password Recovery Tokens

`password_recovery_tokens` holds the secrets of self-service password recovery.
`issue_password_recovery` mints one for an active account and the edge mails it
to the account's verified address. `recover_password` spends it, sets the new
password and revokes every session and API credential of the account
(`docs/adr/0001`).

Constraint policy:
- `token_id` is the 12-character id inside the `jrr_<id>.<secret>` value and
  the primary key. `secret_hash` is the SHA-256 of the whole value; the value
  itself is never stored.
- `auth_epoch` copies the account epoch at issue. A secret whose account epoch
  has moved since is refused.
- A secret is live while `consumed_at` is `NULL`, `expires_at` (one hour after
  issue) is in the future and `attempt_count` is below 5. Each wrong secret
  presented for a live id adds one to `attempt_count`.
- At most one secret per login is live: issuing a new one or spending one sets
  `consumed_at` on every other live secret of that login.
- Spent, expired and exhausted rows are deleted on every issue, every spend
  and every open, so the table holds at most one row per active account plus
  rows that died since the last of those. `consumed_at` is set only inside the
  transaction that then deletes the row, so a stored row normally has it
  `NULL`.
- Each issue (refused or not), spend and wrong secret writes its
  `forge_audit_log` row in the same transaction as the snapshot.
- `login` has no foreign key, like `account_invitations.canonical_login`.
  Accounts are never deleted, and a secret for an account that is not active
  is refused.

Rollback/backfill:
- No backfill; the table starts empty.
- `db/rollbacks/0025_password_recovery_tokens.sql` drops the table. That ends
  outstanding recovery links only; people ask for a new one.

## 0026 Review dismissal authority

The additive nullable `reviews.dismissal_authority` records the authority Core
verified when it wrote a dismissal of another reviewer's verdict. The only value
is `repository_admin` (a column CHECK); a reviewer's own dismissal and every
other row stay NULL. Existing rows are unchanged and there is no backfill. The
application guards the addition with `PRAGMA table_info(reviews)`.

Branch protection honors a `DISMISSED` row whose author differs from its
target's author only when this column records `repository_admin`, so a row from
an older or foreign writer against the same database withdraws nothing. It also
ignores any approval from an actor who holds such a dismissal on the PR. SQLite
still provides no row-level security: the column records what Core verified, it
does not authenticate the writer. The matching `pull.review_dismissal` receipts
live in `forge_audit_log`.

An older writer's full-state rewrite drops the column's values, which reinstates
the dismissed verdicts: stricter, never looser. `db/rollbacks/0026_review_dismissal_authority.sql`
drops the column with the same effect.

## 0027 Check run creation sequence

`check_runs.creation_sequence` is the immutable per-repository creation order of
a check run: assigned once under the state lock (highest existing + 1) and never
changed by completion. Gate verdicts and readers pick the newest run with
`CheckRun::newest` (sequence, then start time, then id), not by
`completed_at.or(started_at)`. Rows holding 0 (pre-0027 or from a writer that
drops the column) receive sequences after the stored maximum, in insertion order
among those unassigned rows. Existing nonzero ordinals are preserved on every
load and snapshot reconciliation; no SQL backfill.
`db/rollbacks/0027_check_run_creation_sequence.sql` drops the column.
