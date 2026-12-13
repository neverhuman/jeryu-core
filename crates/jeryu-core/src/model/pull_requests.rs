//! Pull requests, reviews, and merge results.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewOffer {
    pub head_sha: String,
    pub subject_digest: String,
    /// Unix seconds, exclusive.
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReviewOperation {
    pub head_sha: String,
    pub operation_id: String,
    pub subject_digest: String,
    pub origin_turn_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewReceipt {
    pub operation_id: String,
    pub subject_digest: String,
    pub status: String,
    pub review_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PullRequestState {
    Draft,
    #[default]
    Open,
    ReadyForReview,
    BlockedByPolicy,
    BlockedByChecks,
    Approved,
    Queued,
    SpeculativeMergeTesting,
    Mergeable,
    Merged,
    Closed,
}

/// A single commit on a pull request branch.
///
/// Carries the data branch-protection enforcement needs that is not derivable
/// from the head ref alone: signature verification status (for
/// `require_signed_commits`) and parent count (for `required_linear_history`,
/// where a parent count > 1 marks a merge commit).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullRequestCommit {
    pub sha: String,
    /// Whether the commit signature is verified (GitHub's `verification.verified`).
    #[serde(default)]
    pub verified: bool,
    /// Number of parents. `> 1` indicates a merge commit (non-linear history).
    #[serde(default = "default_commit_parents")]
    pub parents: u64,
}

pub fn default_commit_parents() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitBranchRef {
    pub label: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub sha: String,
}

impl GitBranchRef {
    pub fn new(label: impl Into<String>, sha: impl Into<String>) -> Self {
        let label = label.into();
        let ref_name = label
            .split_once(':')
            .map(|(_, branch)| branch.to_string())
            .unwrap_or_else(|| label.clone());
        Self {
            label,
            ref_name,
            sha: sha.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullRequest {
    pub id: Uuid,
    pub owner: String,
    pub repo: String,
    pub number: u64,
    pub issue_number: u64,
    pub title: String,
    pub body: Option<String>,
    pub state: PullRequestState,
    pub draft: bool,
    pub author: String,
    /// Repository full name that originated the pull request.
    #[serde(default)]
    pub source_repository: String,
    pub head: GitBranchRef,
    pub base: GitBranchRef,
    pub mergeable: bool,
    pub mergeable_state: String,
    pub merged: bool,
    pub merged_at: Option<DateTime<Utc>>,
    pub merge_commit_sha: Option<String>,
    /// Commits on the PR head, newest data first is not required. Used by
    /// `required_linear_history` and `require_signed_commits` enforcement.
    #[serde(default)]
    pub commits: Vec<PullRequestCommit>,
    /// Repository-relative paths changed by the PR. Used for CODEOWNERS
    /// owner-approval enforcement.
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Diff identity of the current head: git's per-commit patch ids for
    /// `base..head`, oldest first, as `jeryu_gitd::patch_ids` computes them.
    /// Core asks gitd to compute them from repository objects
    /// (`refresh_pull_request_heads_from_git`). Empty or unversioned means unknown —
    /// a head whose diff identity is unknown never carries another head's
    /// approval.
    #[serde(default)]
    pub head_patch_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CreatePullRequestRequest {
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    pub head: String,
    pub base: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    /// Optional repository full name that originated the pull request.
    #[serde(default)]
    pub source_repository: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub commits: Vec<PullRequestCommit>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    // No diff identity here: a pull request opens with an unknown one. Only
    // the forge records it, after computing it from git itself
    // (`ForgeCore::refresh_pull_request_heads_from_git`), so an
    // author can never declare the identity an approval is later compared to.
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct UpdatePullRequestRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub state: Option<PullRequestState>,
    #[serde(default)]
    pub draft: Option<bool>,
    #[serde(default)]
    pub commits: Option<Vec<PullRequestCommit>>,
    #[serde(default)]
    pub changed_files: Option<Vec<String>>,
}

/// A retarget of an open pull request onto another base branch
/// ([`crate::ForgeCore::retarget_pull_request`]).
///
/// Everything the merge gate reads relative to the base comes with the move,
/// computed by the caller from git for the new base: the merge base, the
/// commit range and the changed paths. A retarget never keeps the old base's
/// range, so signed-commit, linear-history and CODEOWNERS checks always
/// answer for the base the pull request now targets.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RetargetPullRequestRequest {
    /// The new base branch (a `refs/heads/` prefix is accepted and dropped).
    pub base: String,
    /// Merge base of the head with the new base branch: 40 or 64 hex digits.
    pub base_sha: String,
    /// The head the range was computed for; the retarget is refused if the
    /// pull request's head has moved on since.
    pub head_sha: String,
    /// Commits in `base_sha..head_sha`; at least one.
    pub commits: Vec<PullRequestCommit>,
    /// Paths changed in `base_sha..head_sha`; at least one, so the new
    /// base's CODEOWNERS rule always has paths to judge.
    #[serde(default)]
    pub changed_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReviewState {
    #[serde(rename = "APPROVED", alias = "APPROVE")]
    Approved,
    #[serde(rename = "CHANGES_REQUESTED", alias = "REQUEST_CHANGES")]
    ChangesRequested,
    #[serde(rename = "COMMENTED", alias = "COMMENT")]
    Commented,
    #[serde(rename = "DISMISSED", alias = "DISMISS")]
    Dismissed,
}

/// Why Core accepted a dismissal written by someone other than the verdict's
/// author. Recorded on the dismissal row at write time.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DismissalAuthority {
    /// An active repository administrator on a branch that opts in with
    /// `allow_merge_override` and does not enforce administrators.
    RepositoryAdmin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Review {
    pub id: Uuid,
    pub owner: String,
    pub repo: String,
    pub pull_number: u64,
    pub author: String,
    pub state: ReviewState,
    pub body: Option<String>,
    /// Exact pull-request head observed while this review was created.
    /// Historical rows migrated from the pre-0011 schema remain `None` and
    /// are audit history only; they never satisfy current-head protection.
    #[serde(default)]
    pub head_sha: Option<String>,
    /// Diff identity of the head this verdict was written against (the pull
    /// request's `head_patch_ids` at the time). Empty for rows written before
    /// pushers recorded it: such a verdict binds its exact head only.
    #[serde(default)]
    pub head_patch_ids: Vec<String>,
    /// The explicit verdict removed by this dismissal event. Historical
    /// target-less dismissals remain unbound audit evidence.
    #[serde(default)]
    pub dismissed_review_id: Option<Uuid>,
    /// The authority Core verified when it wrote a dismissal of *another*
    /// reviewer's verdict. `None` on every other row, including a reviewer's
    /// own dismissal. Branch protection honors a cross-author dismissal only
    /// when this records [`DismissalAuthority::RepositoryAdmin`], so a row
    /// written by an older or foreign writer withdraws nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissal_authority: Option<DismissalAuthority>,
    pub submitted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewComment {
    pub id: Uuid,
    pub review_id: Uuid,
    pub owner: String,
    pub repo: String,
    pub pull_number: u64,
    pub path: String,
    pub line: Option<u64>,
    pub author: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ReviewCommentInput {
    pub path: String,
    #[serde(default)]
    pub line: Option<u64>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateReviewRequest {
    #[serde(default)]
    pub body: Option<String>,
    pub event: ReviewState,
    #[serde(default)]
    pub comments: Vec<ReviewCommentInput>,
    /// Optional optimistic-concurrency guard checked while Core holds the
    /// state write lock. HTTP callers set this from their exact-head request.
    #[serde(default)]
    pub expected_head_sha: Option<String>,
}

/// Dismiss a current verdict as its author or a repository administrator.
/// The original verdict remains in the audit history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DismissReviewRequest {
    pub review_id: Uuid,
    pub expected_head_sha: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergePullRequestRequest {
    #[serde(default)]
    pub commit_title: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default = "default_merge_method")]
    pub merge_method: String,
}

impl Default for MergePullRequestRequest {
    fn default() -> Self {
        Self {
            commit_title: None,
            commit_message: None,
            sha: None,
            merge_method: default_merge_method(),
        }
    }
}

pub fn default_merge_method() -> String {
    "merge".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeResult {
    pub sha: String,
    pub merged: bool,
    pub message: String,
}
