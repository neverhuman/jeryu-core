//! Shadow-only staging adapter. Provider authentication belongs at ingress.
//! A GitHub status can never satisfy the independent health predicate.
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ForgeCore, State, find_deployment, find_repository_id};
use crate::errors::{ForgeError, Result};
use crate::model::*;

const MAX_GAP: Duration = Duration::seconds(90);
const HEALTH_WINDOW: Duration = Duration::seconds(60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::core) enum JournalEvent {
    Accepted(ShadowRollout),
    Observed(DeploymentObservation),
}

#[derive(Debug, Clone, Default)]
pub(in crate::core) struct Journal {
    events: Vec<JournalEvent>,
    keys: HashMap<Uuid, usize>,
    desired: Option<ShadowRollout>,
    observed: Option<DeploymentObservation>,
    health: DeploymentHealth,
    last_healthy: Option<ShadowRollout>,
    healthy_digests: HashSet<String>,
    previous: Option<ShadowRollout>,
    streak: Option<(DateTime<Utc>, u64)>,
}

impl ForgeCore {
    /// Register an already recorded staging deployment. A lost reply can
    /// safely be recovered by replaying the exact request, even after restart.
    pub fn record_shadow_rollout(
        &self,
        owner: &str,
        repo: &str,
        rollout: ShadowRollout,
    ) -> Result<u64> {
        self.record_evidence(owner, repo, JournalEvent::Accepted(rollout))
    }

    /// Return the immutable revision assigned to this provider event.
    pub fn record_deployment_observation(
        &self,
        owner: &str,
        repo: &str,
        sample: DeploymentObservation,
    ) -> Result<u64> {
        if sample.observed_at > Utc::now() {
            return Err(ForgeError::Validation(
                "provider timestamp is in the future".into(),
            ));
        }
        self.record_evidence(owner, repo, JournalEvent::Observed(sample))
    }

    fn record_evidence(&self, owner: &str, repo: &str, event: JournalEvent) -> Result<u64> {
        let mut state = self.state.write();
        let id = find_repository_id(&state, owner, repo)?;
        let environment = "staging";
        if let JournalEvent::Accepted(rollout) = &event {
            rollout.check_binding(&state, id, environment)?;
        }
        let journal = state
            .deployment_evidence
            .entry((id, environment.to_owned()))
            .or_default();
        if let Some(&index) = journal.keys.get(&event.key()) {
            if journal.events[index] == event {
                return Ok(index as u64 + 1);
            }
            return Err(conflict("event identity reused with different content"));
        }
        journal.validate(&event)?;
        // Enforce admission on new writes only. Older journal entries and
        // exact retries retain their original immutable revisions.
        if let JournalEvent::Accepted(next) = &event
            && next.rollback.is_none()
            && journal.healthy_digests.contains(&next.artifact.digest)
            && journal
                .desired
                .as_ref()
                .is_some_and(|current| current.artifact.digest != next.artifact.digest)
        {
            return Err(conflict(
                "returning to a healthy build requires rollback proof",
            ));
        }
        let revision = journal.events.len() as u64 + 1;
        if let Some(store) = &self.storage {
            store.append_deployment_evidence(id, environment, revision, &event)?;
        }
        journal.apply(event);
        Ok(revision)
    }

    pub fn deployment_evidence(
        &self,
        owner: &str,
        repo: &str,
        environment: &str,
    ) -> Result<DeploymentEvidence> {
        let state = self.state.read();
        let id = find_repository_id(&state, owner, repo)?;
        let empty = Journal::default();
        let journal = state
            .deployment_evidence
            .get(&(id, environment.to_owned()))
            .unwrap_or(&empty);
        Ok(journal.view(id, environment, Utc::now()))
    }

    /// Page in ascending revision order. Accepted rollouts also occupy revisions.
    pub fn list_deployment_observations(
        &self,
        owner: &str,
        repo: &str,
        environment: &str,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, DeploymentObservation)>> {
        let state = self.state.read();
        let id = find_repository_id(&state, owner, repo)?;
        let Some(journal) = state.deployment_evidence.get(&(id, environment.to_owned())) else {
            return Ok(Vec::new());
        };
        Ok(journal
            .events
            .iter()
            .enumerate()
            .skip(usize::try_from(after).unwrap_or(usize::MAX))
            .filter_map(|(i, event)| match event {
                JournalEvent::Observed(sample) => Some((i as u64 + 1, sample.clone())),
                JournalEvent::Accepted(_) => None,
            })
            .take(limit.min(100))
            .collect())
    }
}

impl JournalEvent {
    fn key(&self) -> Uuid {
        match self {
            Self::Accepted(rollout) => rollout.operation_id,
            Self::Observed(sample) => sample.event_id,
        }
    }

    pub(in crate::core) fn restore(
        self,
        state: &mut State,
        id: Uuid,
        environment: String,
        revision: u64,
    ) -> Result<()> {
        if let Self::Accepted(rollout) = &self {
            rollout.check_binding(state, id, &environment)?;
        }
        let journal = state
            .deployment_evidence
            .entry((id, environment))
            .or_default();
        if revision != journal.events.len() as u64 + 1 || journal.keys.contains_key(&self.key()) {
            return Err(ForgeError::Storage(
                "deployment evidence discontinuity".into(),
            ));
        }
        journal.validate(&self)?;
        journal.apply(self);
        Ok(())
    }
}

fn conflict(reason: &str) -> ForgeError {
    ForgeError::Conflict(reason.to_owned())
}

fn digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(ForgeError::Validation("expected lower-case SHA-256".into()));
    }
    Ok(())
}

impl ShadowRollout {
    fn check_binding(&self, state: &State, id: Uuid, environment: &str) -> Result<()> {
        let d = find_deployment(state, id, self.deployment_id)?;
        if environment != "staging" || d.environment != environment || d.production_environment {
            return Err(ForgeError::Forbidden(
                "only shadow staging is enabled".into(),
            ));
        }
        if self.artifact.sha != d.sha {
            return Err(conflict("artifact commit differs from deployment"));
        }
        for name in [&self.provider, &self.rollout_id] {
            if name.len() > 128
                || name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(ForgeError::Validation("invalid provider identity".into()));
            }
        }
        digest(&self.artifact.digest)?;
        digest(&self.artifact.provenance_digest)?;
        digest(&self.artifact.evidence_digest)?;
        digest(&self.artifact.policy_digest)
    }
}

impl Journal {
    fn rollback_target(&self) -> Option<&ShadowRollout> {
        let healthy = self.last_healthy.as_ref()?;
        if self.desired.as_ref()?.artifact.digest == healthy.artifact.digest {
            self.previous.as_ref()
        } else {
            Some(healthy)
        }
    }

    fn validate(&self, event: &JournalEvent) -> Result<()> {
        if event.key().is_nil() {
            return Err(ForgeError::Validation(
                "missing deployment event identity".into(),
            ));
        }
        match event {
            JournalEvent::Accepted(next) => {
                if next.expected_revision != self.events.len() as u64 {
                    return Err(conflict("environment revision changed"));
                }
                if self
                    .desired
                    .as_ref()
                    .is_some_and(|d| d.deployment_id >= next.deployment_id)
                    || self.events.iter().any(|e| {
                        matches!(e, JournalEvent::Accepted(d)
                      if d.provider == next.provider && d.rollout_id == next.rollout_id)
                    })
                {
                    return Err(conflict(
                        "deployment or provider rollout already superseded or bound",
                    ));
                }
                if let Some(proof) = &next.rollback {
                    digest(&proof.compatibility_digest)?;
                    if !proof.compatible
                        || self.rollback_target().is_none_or(|target| {
                            target.operation_id != proof.target_operation
                                || target.artifact != next.artifact
                        })
                    {
                        return Err(conflict("rollback lacks compatible verified target"));
                    }
                }
            }
            JournalEvent::Observed(sample) => {
                if self.desired.as_ref().is_none_or(|d| {
                    d.operation_id != sample.operation_id
                        || d.provider != sample.provider
                        || d.rollout_id != sample.rollout_id
                }) {
                    return Err(conflict("unbound or superseded provider rollout"));
                }
                if self
                    .observed
                    .as_ref()
                    .is_some_and(|last| last.observed_at >= sample.observed_at)
                {
                    return Err(conflict("out-of-order provider evidence"));
                }
                if let Some(value) = &sample.digest {
                    digest(value)?;
                }
            }
        }
        Ok(())
    }

    fn apply(&mut self, event: JournalEvent) {
        match &event {
            JournalEvent::Accepted(rollout) => {
                self.desired = Some(rollout.clone());
                self.health = DeploymentHealth::Unverified;
                self.streak = None;
            }
            JournalEvent::Observed(sample) => {
                self.health = self.assess(sample);
                self.observed = Some(sample.clone());
                if self.health == DeploymentHealth::Healthy {
                    if let Some(digest) = &sample.digest {
                        self.healthy_digests.insert(digest.clone());
                    }
                    if self.last_healthy.as_ref().map(|d| &d.artifact.digest)
                        != sample.digest.as_ref()
                    {
                        self.previous = self.last_healthy.take();
                    }
                    self.last_healthy.clone_from(&self.desired);
                }
            }
        }
        self.keys.insert(event.key(), self.events.len());
        self.events.push(event);
    }

    fn assess(&mut self, sample: &DeploymentObservation) -> DeploymentHealth {
        let prior = self.streak.take();
        let (Some(digest), Some(ok)) = (&sample.digest, sample.probe_ok) else {
            return DeploymentHealth::Unverified;
        };
        if !ok
            || self
                .desired
                .as_ref()
                .is_none_or(|d| d.artifact.digest != *digest)
        {
            return DeploymentHealth::Unhealthy;
        }
        let (first, count) = prior
            .filter(|_| {
                self.observed
                    .as_ref()
                    .is_some_and(|last| sample.observed_at - last.observed_at <= MAX_GAP)
            })
            .unwrap_or((sample.observed_at, 0));
        self.streak = Some((first, count + 1));
        if count >= 2 && sample.observed_at - first >= HEALTH_WINDOW {
            DeploymentHealth::Healthy
        } else {
            DeploymentHealth::Verifying
        }
    }

    fn view(&self, id: Uuid, environment: &str, now: DateTime<Utc>) -> DeploymentEvidence {
        let fresh = self
            .observed
            .as_ref()
            .is_some_and(|s| s.observed_at <= now && now - s.observed_at <= MAX_GAP);
        DeploymentEvidence {
            repository_id: id,
            environment: environment.to_owned(),
            revision: self.events.len() as u64,
            desired: self.desired.clone(),
            observed: self.observed.clone(),
            health: if fresh {
                self.health
            } else {
                DeploymentHealth::Unverified
            },
            last_healthy: self.last_healthy.clone(),
            rollback_target: self.rollback_target().cloned(),
        }
    }
}
