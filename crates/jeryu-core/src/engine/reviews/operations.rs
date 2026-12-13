//! The edge authenticates the account and enforces credential scopes.
//! Core binds approval to current repository authority, PR, policy and exact
//! head under the review write lock. The receipt commits with that review.
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{ForgeCore, ReviewBinding};
use crate::core::{AuditEntry, State, auth};
use crate::errors::{ForgeError, Result};
use crate::model::*;

type Key = (String, String, u64);
const ACTION: &str = "pull.review_operation";
const OFFER_SECONDS: i64 = 300;

#[derive(Serialize, Deserialize)]
struct Accepted {
    key: Key,
    repository_id: Uuid,
    command: ReviewOperation,
    review_id: Uuid,
}

fn receipt(command: &ReviewOperation, review_id: Uuid) -> ReviewReceipt {
    ReviewReceipt {
        operation_id: command.operation_id.clone(),
        subject_digest: command.subject_digest.clone(),
        status: "succeeded".into(),
        review_id,
    }
}

pub(super) fn missing_store() -> ForgeError {
    ForgeError::Storage("review operation requires durable storage".into())
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn subject(actor: &str, operation_id: &str) -> Result<String> {
    auth::require_login(actor)?;
    if !valid_hex(operation_id, 64) {
        return Err(ForgeError::Validation("invalid review operation id".into()));
    }
    // One durable operation ID names exactly one effect across all reviewers.
    // The actor stays in the receipt and is checked before exposing its contents.
    Ok(format!("{ACTION}/{operation_id}"))
}

// A deterministic UUIDv8 makes the audit primary key a second replay fence.
// Generic audit appends generate random UUIDv4 rows and cannot mint receipts.
fn audit_id(subject: &str) -> String {
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&Sha256::digest(subject.as_bytes())[..16]);
    bytes[6] = (bytes[6] & 15) | 0x80;
    bytes[8] = (bytes[8] & 63) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

fn authority<'a>(
    state: &'a State,
    key: &Key,
    actor: &str,
) -> Result<(&'a Repository, RepoAccessLevel, u64)> {
    auth::require_login(actor)?;
    let repository = state
        .repos
        .get(&(key.0.clone(), key.1.clone()))
        .ok_or_else(|| ForgeError::NotFound("repository".into()))?;
    let account = state
        .accounts
        .get(actor)
        .filter(|a| !a.must_change_password)
        .ok_or_else(|| ForgeError::Forbidden("active reviewer account required".into()))?;
    let access = auth::repo_access_for_locked(state, actor, &key.0, &key.1)
        .filter(|a| a.allows_write())
        .ok_or_else(|| ForgeError::Forbidden("repository write permission required".into()))?;
    Ok((repository, access, account.auth_epoch))
}

fn offer(state: &State, key: &Key, actor: &str, now: i64) -> Result<ReviewOffer> {
    let (repository, access, epoch) = authority(state, key, actor)?;
    let pr = state
        .pulls
        .get(key)
        .ok_or_else(|| ForgeError::NotFound("pull request".into()))?;
    if repository.archived
        || repository.disabled
        || pr.merged
        || pr.draft
        || matches!(
            pr.state,
            PullRequestState::Merged | PullRequestState::Closed | PullRequestState::Draft
        )
        || pr.author.eq_ignore_ascii_case(actor)
        || !valid_hex(&pr.head.sha, 40)
        || !valid_hex(&pr.base.sha, 40)
    {
        return Err(ForgeError::Forbidden(
            "pull request unavailable for approval".into(),
        ));
    }
    let protection =
        state
            .branch_protections
            .get(&(key.0.clone(), key.1.clone(), pr.base.ref_name.clone()));
    let owners = state.codeowners.get(&(key.0.clone(), key.1.clone()));
    let reviews = state
        .reviews
        .get(key)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if reviews.iter().any(|review| {
        review.author.eq_ignore_ascii_case(actor)
            && super::is_cross_author_dismissal(reviews, review)
    }) {
        return Err(ForgeError::Forbidden(
            "dismissal actor cannot approve".into(),
        ));
    }
    // A bounded time bucket avoids keeping a second mutable offer registry.
    let expires_at = (now.div_euclid(OFFER_SECONDS) + 1) * OFFER_SECONDS;
    // Revoking and reissuing the same access level leaves the account epoch
    // unchanged. Bind the specific persisted grant, including its issue time.
    let grant = state
        .repo_grants
        .get(&(actor.to_owned(), key.0.clone(), key.1.clone()));
    let policy = (
        pr.id,
        &pr.head,
        &pr.base,
        &pr.source_repository,
        &pr.author,
        protection,
        owners,
        access,
        grant,
        epoch,
        reviews.last().map(|r| r.id),
        expires_at,
    );
    let encoded = serde_json::to_vec(&(
        "jeryu.review/v1",
        repository.id,
        &key.0,
        &key.1,
        key.2,
        &pr.head.sha,
        &pr.base.sha,
        actor,
        policy,
    ))
    .map_err(|e| ForgeError::Storage(e.to_string()))?;
    Ok(ReviewOffer {
        head_sha: pr.head.sha.clone(),
        subject_digest: format!("sha256:{}", hex::encode(Sha256::digest(encoded))),
        expires_at,
    })
}

pub(super) fn audit_entry(
    state: &State,
    key: &Key,
    actor: &str,
    command: &ReviewOperation,
    review_id: Uuid,
) -> Result<AuditEntry> {
    let subject = subject(actor, &command.operation_id)?;
    let detail = Accepted {
        key: key.clone(),
        repository_id: authority(state, key, actor)?.0.id,
        command: command.clone(),
        review_id,
    };
    Ok(AuditEntry {
        id: audit_id(&subject),
        occurred_at: Utc::now().to_rfc3339(),
        actor: actor.into(),
        action: ACTION.into(),
        subject,
        phase: "completed".into(),
        detail: serde_json::to_value(detail).map_err(|e| ForgeError::Storage(e.to_string()))?,
    })
}

impl ForgeCore {
    pub fn review_offer(
        &self,
        owner: &str,
        repo: &str,
        pr: u64,
        actor: &str,
    ) -> Result<ReviewOffer> {
        self.storage.as_ref().ok_or_else(missing_store)?;
        offer(
            &self.state.read(),
            &(owner.into(), repo.into(), pr),
            actor,
            Utc::now().timestamp(),
        )
    }

    /// Actor is supplied by the authenticated edge, never read from the command.
    pub fn approve_operation(
        &self,
        owner: &str,
        repo: &str,
        pr: u64,
        actor: &str,
        command: ReviewOperation,
    ) -> Result<ReviewReceipt> {
        let request = CreateReviewRequest {
            event: ReviewState::Approved,
            body: None,
            comments: Vec::new(),
            expected_head_sha: Some(command.head_sha.clone()),
        };
        let review = self.record_review(
            owner,
            repo,
            pr,
            actor,
            request,
            ReviewBinding::Approval(&command),
        )?;
        Ok(receipt(&command, review.id))
    }

    /// Lookup returns only a durable success for this reviewer. Absence does
    /// not establish that a request still in flight was rejected.
    pub fn review_operation(&self, actor: &str, id: &str) -> Result<ReviewReceipt> {
        let state = self.state.read();
        let (accepted, review) = self
            .accepted(&state, actor, id)?
            .ok_or_else(|| ForgeError::NotFound("review operation".into()))?;
        Ok(receipt(&accepted.command, review.id))
    }

    fn accepted<'a>(
        &self,
        state: &'a State,
        actor: &str,
        id: &str,
    ) -> Result<Option<(Accepted, &'a Review)>> {
        let subject = subject(actor, id)?;
        let expected = audit_id(&subject);
        let store = self.storage.as_ref().ok_or_else(missing_store)?;
        let Some(entry) = store
            .list_audit(&subject)?
            .into_iter()
            .find(|e| e.id == expected)
        else {
            return Ok(None);
        };
        if entry.actor != actor {
            return Err(ForgeError::Conflict("review operation id reused".into()));
        }
        let accepted: Accepted =
            serde_json::from_value(entry.detail).map_err(|e| ForgeError::Storage(e.to_string()))?;
        let repository = authority(state, &accepted.key, actor)?.0;
        if entry.action != ACTION
            || entry.phase != "completed"
            || accepted.command.operation_id != id
            || accepted.repository_id != repository.id
        {
            return Err(ForgeError::Conflict(
                "review receipt binding changed".into(),
            ));
        }
        let review = state
            .reviews
            .get(&accepted.key)
            .and_then(|rows| {
                rows.iter().find(|r| {
                    r.id == accepted.review_id
                        && r.author == actor
                        && r.state == ReviewState::Approved
                        && r.head_sha.as_deref() == Some(accepted.command.head_sha.as_str())
                })
            })
            .ok_or_else(|| {
                ForgeError::Conflict("approval receipt has no matching review".into())
            })?;
        Ok(Some((accepted, review)))
    }

    pub(super) fn check_operation(
        &self,
        state: &State,
        key: &Key,
        actor: &str,
        command: &ReviewOperation,
    ) -> Result<Option<Review>> {
        if command.origin_turn_id.trim().is_empty()
            || command.origin_turn_id.len() > 128
            || command.origin_turn_id.chars().any(char::is_control)
        {
            return Err(ForgeError::Validation("invalid origin turn".into()));
        }
        if let Some((saved, review)) = self.accepted(state, actor, &command.operation_id)? {
            if saved.key != *key || saved.command != *command {
                return Err(ForgeError::Conflict("review operation id reused".into()));
            }
            return Ok(Some(review.clone()));
        }
        let current = offer(state, key, actor, Utc::now().timestamp())?;
        if current.subject_digest != command.subject_digest || current.head_sha != command.head_sha
        {
            return Err(ForgeError::Conflict(
                "review offer expired or changed".into(),
            ));
        }
        Ok(None)
    }
}
