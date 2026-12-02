//! Durable managed-task journal: accepted intent is written before launch and
//! the actual result is written before upload. A duplicate assignment returns
//! the stored state/result instead of launching a second process; a record
//! that may have started before a restart stays `unknown` unless the durable
//! record proves otherwise.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::b64::b64u_encode;
use crate::error::{entry_error, Result};

use super::wire::{ManagedTaskAssignment, ManagedTaskOutcome, ManagedTaskOutcomeState};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedJournalRecord {
    pub protocol: String,
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub endpoint_id: String,
    pub organization_id: String,
    pub capability_id: String,
    pub capability_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    pub input: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<super::wire::ManagedSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
    /// Local quarantine evidence. This classification survives the terminal
    /// upload transition so cloud acknowledgement never erases local intent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine_reasons: Vec<String>,
    /// Device-local receipt time used for independent mailbox retention.
    #[serde(default)]
    pub received_at_epoch_secs: u64,
    /// `accepted` → intent durable, not yet launched. `launched` → process
    /// was started; outcome unknown across restart. `resolved` → durable
    /// result recorded before upload. `uploaded` → server acknowledged.
    /// `quarantined` → locally intercepted before any execution.
    pub state: String,
    #[serde(default)]
    pub outcome: Option<ManagedTaskOutcome>,
    /// Durable upload acknowledgement independent of the visible lifecycle
    /// state, so quarantine classification survives cloud acknowledgement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upload_complete: bool,
    /// Monotonic sequence for device-created permission prompt ids so they
    /// stay stable across prompt replays on the same task.
    #[serde(default)]
    pub permission_seq: u64,
    /// Durable prompt resolutions already applied — a permission id is
    /// acknowledged to the server only after it lands here.
    #[serde(default)]
    pub resolved_permissions: std::collections::BTreeMap<String, Value>,
    /// Persisted prompt identity per permission id so a resolution is
    /// validated against the exact stored prompt/options.
    #[serde(default)]
    pub permission_prompts: std::collections::BTreeMap<String, Value>,
}

fn journal_dir(data_dir: &Path) -> PathBuf {
    super::config::managed_dir(data_dir).join("journal")
}

/// Collision-free record file name: the base64url of the exact UTF-8 task
/// id, never character replacement.
fn record_name(task_id: &str) -> String {
    format!("{}.json", b64u_encode(task_id.as_bytes()))
}

fn record_path(data_dir: &Path, task_id: &str) -> PathBuf {
    journal_dir(data_dir).join(record_name(task_id))
}

/// Load a record; a corrupt or unreadable record fails closed — the bytes
/// stay on disk untouched for inspection rather than being silently dropped.
pub fn load_record(data_dir: &Path, task_id: &str) -> Result<Option<ManagedJournalRecord>> {
    match read_record_path(&record_path(data_dir, task_id))? {
        Some(record) if record.task_id != task_id => Err(entry_error(
            "managed_journal_invalid",
            "The managed journal record does not match its filename.",
        )),
        other => Ok(other),
    }
}

fn read_record_path(path: &Path) -> Result<Option<ManagedJournalRecord>> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(entry_error(
                "managed_journal_read_failed",
                "The managed journal record is an unsafe symlink.",
            ));
        }
        Err(e) => {
            return Err(entry_error(
                "managed_journal_read_failed",
                "The managed journal could not be read.",
            )
            .caused_by(e));
        }
        _ => {}
    }
    let mut file = crate::private_fs::open_owned_file(path).map_err(|e| {
        entry_error(
            "managed_journal_read_failed",
            "The managed journal could not be read.",
        )
        .caused_by(e)
    })?;
    let mut raw = Vec::new();
    use std::io::Read;
    file.read_to_end(&mut raw).map_err(|e| {
        entry_error(
            "managed_journal_read_failed",
            "The managed journal could not be read.",
        )
        .caused_by(e)
    })?;
    serde_json::from_slice(&raw).map(Some).map_err(|e| {
        entry_error(
            "managed_journal_invalid",
            "The managed journal record is not valid.",
        )
        .caused_by(e)
    })
}

fn write_record(data_dir: &Path, record: &ManagedJournalRecord) -> Result<()> {
    let body = serde_json::to_vec_pretty(record).map_err(|e| {
        entry_error(
            "managed_journal_write_failed",
            "The managed journal could not be serialized.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&record_path(data_dir, &record.task_id), &body).map_err(
        |e| {
            entry_error(
                "managed_journal_write_failed",
                "The managed journal could not be written.",
            )
            .caused_by(e)
        },
    )
}

/// Journal mutations serialize the full read-check-update-write sequence
/// under a dedicated kernel lock — atomic rename alone cannot stop lost
/// updates from racing writers, and this lock is never the runtime owner.
fn with_journal_lock<T>(data_dir: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _guard =
        crate::custody::KernelFileLock::acquire(&journal_dir(data_dir), "journal.mutation.lock")?;
    f()
}

fn pending_acks_path(data_dir: &Path) -> PathBuf {
    journal_dir(data_dir).join("pending-acks.json")
}

fn read_pending_acks(data_dir: &Path) -> Result<Vec<String>> {
    let path = pending_acks_path(data_dir);
    use std::io::Read;
    let raw = match crate::private_fs::open_owned_file(&path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            if let Err(e) = file.read_to_end(&mut bytes) {
                return Err(entry_error(
                    "managed_journal_read_failed",
                    "The managed journal could not be read.",
                )
                .caused_by(e));
            }
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(entry_error(
                "managed_journal_read_failed",
                "The managed journal could not be read.",
            )
            .caused_by(e));
        }
    };
    serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "managed_journal_invalid",
            "The managed journal record is not valid.",
        )
        .caused_by(e)
    })
}

fn write_pending_acks(data_dir: &Path, ids: &[String]) -> Result<()> {
    let body = serde_json::to_vec(ids).map_err(|e| {
        entry_error(
            "managed_journal_write_failed",
            "The managed journal could not be serialized.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&pending_acks_path(data_dir), &body).map_err(|e| {
        entry_error(
            "managed_journal_write_failed",
            "The managed journal could not be written.",
        )
        .caused_by(e)
    })
}

/// Queue a resolved permission id for acknowledgement — durable and
/// independent of the historical resolutions on each record.
pub fn enqueue_ack(data_dir: &Path, permission_id: &str) -> Result<()> {
    with_journal_lock(data_dir, || {
        let mut ids = read_pending_acks(data_dir)?;
        if !ids.iter().any(|id| id == permission_id) {
            ids.push(permission_id.to_string());
            write_pending_acks(data_dir, &ids)?;
        }
        Ok(())
    })
}

/// At most 256 unique pending acknowledgement ids for one poll packet.
pub fn pending_ack_batch(data_dir: &Path) -> Result<Vec<String>> {
    let ids = read_pending_acks(data_dir)?;
    Ok(ids.into_iter().take(256).collect())
}

/// Remove the acknowledged ids only after a successful poll response —
/// a lost response keeps the batch pending for the next poll.
pub fn clear_acks(data_dir: &Path, acknowledged: &[String]) -> Result<()> {
    with_journal_lock(data_dir, || {
        let ids: Vec<String> = read_pending_acks(data_dir)?
            .into_iter()
            .filter(|id| !acknowledged.contains(id))
            .collect();
        write_pending_acks(data_dir, &ids)
    })
}

/// Full immutable assignment identity — every field that defines the work.
fn identity_matches(record: &ManagedJournalRecord, assignment: &ManagedTaskAssignment) -> bool {
    record.protocol == assignment.protocol
        && record.task_id == assignment.task_id
        && record.lease_id == assignment.lease_id
        && record.lease_seq == assignment.lease_seq
        && record.endpoint_id == assignment.endpoint_id
        && record.organization_id == assignment.organization_id
        && record.capability_id == assignment.capability_id
        && record.capability_revision == assignment.capability_revision
        && record.workspace_id == assignment.workspace_id
        && record.input == assignment.input
        && record.signature == assignment.signature
}

fn outcome_matches(record: &ManagedJournalRecord, outcome: &ManagedTaskOutcome) -> bool {
    match &record.outcome {
        Some(existing) => {
            existing.task_id == outcome.task_id
                && existing.lease_id == outcome.lease_id
                && existing.lease_seq == outcome.lease_seq
                && existing.state == outcome.state
                && existing.result == outcome.result
                && existing.error_code == outcome.error_code
        }
        None => false,
    }
}

pub(super) fn load_assignment(
    data_dir: &Path,
    assignment: &ManagedTaskAssignment,
) -> Result<Option<ManagedJournalRecord>> {
    let record = load_record(data_dir, &assignment.task_id)?;
    if record
        .as_ref()
        .is_some_and(|record| !identity_matches(record, assignment))
    {
        return Err(entry_error(
            "managed_journal_conflict",
            "The managed assignment conflicts with the recorded task.",
        ));
    }
    Ok(record)
}

/// Durable accepted intent, written before any launch. A repeated identical
/// assignment returns the existing record — work is never launched twice;
/// any divergence in the immutable identity is a conflict.
pub fn accept(data_dir: &Path, assignment: &ManagedTaskAssignment) -> Result<ManagedJournalRecord> {
    with_journal_lock(data_dir, || accept_inner(data_dir, assignment))
}

fn accept_inner(data_dir: &Path, assignment: &ManagedTaskAssignment) -> Result<ManagedJournalRecord> {
    {
        if let Some(existing) = load_assignment(data_dir, assignment)? {
            return Ok(existing);
        }
        let record = ManagedJournalRecord {
            protocol: assignment.protocol.clone(),
            task_id: assignment.task_id.clone(),
            lease_id: assignment.lease_id.clone(),
            lease_seq: assignment.lease_seq,
            endpoint_id: assignment.endpoint_id.clone(),
            organization_id: assignment.organization_id.clone(),
            capability_id: assignment.capability_id.clone(),
            capability_revision: assignment.capability_revision,
            workspace_id: assignment.workspace_id.clone(),
            input: assignment.input.clone(),
            signature: assignment.signature.clone(),
            signature_status: None,
            quarantine_reasons: Vec::new(),
            received_at_epoch_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
            state: "accepted".to_string(),
            outcome: None,
            upload_complete: false,
            permission_seq: 0,
            resolved_permissions: std::collections::BTreeMap::new(),
            permission_prompts: std::collections::BTreeMap::new(),
        };
        #[cfg(test)]
        if super::test_hooks::get(data_dir, &assignment.task_id)
            .is_some_and(|hooks| hooks.intent_write.take())
        {
            return Err(entry_error(
                "managed_journal_write_failed",
                "The managed journal could not be written.",
            )
            .with_effect(crate::error::effect_outcome::NOT_ATTEMPTED));
        }
        write_record(data_dir, &record)
            .map_err(|error| error.with_effect(crate::error::effect_outcome::NOT_ATTEMPTED))?;
        Ok(record)
    }
}

/// Durably quarantine an assignment before any execution. The failure
/// outcome is written with the record so the cloud receives a clean negative
/// result while the local mailbox preserves the interception evidence.
pub fn quarantine(
    data_dir: &Path,
    assignment: &ManagedTaskAssignment,
    signature_status: &str,
    reasons: Vec<String>,
) -> Result<ManagedJournalRecord> {
    with_journal_lock(data_dir, || {
        let mut record = match load_assignment(data_dir, assignment)? {
            Some(record) => record,
            None => accept_inner(data_dir, assignment)?,
        };
        if matches!(record.state.as_str(), "launched" | "resolved" | "uploaded") {
            return Err(entry_error(
                "managed_journal_conflict",
                "The managed task already progressed beyond quarantine.",
            ));
        }
        record.state = "quarantined".to_string();
        record.signature_status = Some(signature_status.to_string());
        record.quarantine_reasons = reasons;
        if record.received_at_epoch_secs == 0 {
            record.received_at_epoch_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
        }
        if record.outcome.is_none() {
            // Unstarted pre-execution rejections must carry a null result to
            // satisfy the managed-endpoint unstartedFailure contract; local
            // quarantine reasons stay preserved on the journal record.
            record.outcome = Some(ManagedTaskOutcome {
                task_id: assignment.task_id.clone(),
                lease_id: assignment.lease_id.clone(),
                lease_seq: assignment.lease_seq,
                state: ManagedTaskOutcomeState::Failed,
                result: serde_json::Value::Null,
                error_code: Some("managed_task_quarantined".to_string()),
            });
        }
        write_record(data_dir, &record)?;
        Ok(record)
    })
}

/// Every locally retained mailbox record, independent of cloud eviction.
pub fn list_mailbox(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    all_records(data_dir)
}

/// Records intercepted by local policy. Classification is evidence-based so
/// it remains visible after the failure outcome is acknowledged by cloud.
pub fn list_quarantined(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    Ok(all_records(data_dir)?
        .into_iter()
        .filter(|record| !record.quarantine_reasons.is_empty())
        .collect())
}

/// Remove a quarantined mailbox item at the local operator's explicit request.
/// Active work is never removed through this surface.
pub fn dismiss_quarantined(data_dir: &Path, task_id: &str) -> Result<bool> {
    with_journal_lock(data_dir, || {
        let Some(record) = load_record(data_dir, task_id)? else {
            return Ok(false);
        };
        if record.quarantine_reasons.is_empty()
            || matches!(record.state.as_str(), "accepted" | "launched" | "resolved")
        {
            return Ok(false);
        }
        std::fs::remove_file(record_path(data_dir, task_id)).map_err(|e| {
            entry_error(
                "managed_journal_write_failed",
                "The managed journal record could not be removed.",
            )
            .caused_by(e)
        })?;
        Ok(true)
    })
}

/// Enforce the local mailbox retention quota. Only terminal uploaded or
/// quarantined records are eligible; accepted, launched and resolved active
/// or upload-pending records are never pruned.
pub fn prune_mailbox(data_dir: &Path, max_retained: usize) -> Result<usize> {
    with_journal_lock(data_dir, || {
        let records = all_records(data_dir)?;
        if records.len() <= max_retained {
            return Ok(0);
        }
        let mut excess = records.len() - max_retained;
        let mut terminal: Vec<ManagedJournalRecord> = records
            .into_iter()
            .filter(|record| matches!(record.state.as_str(), "uploaded" | "quarantined"))
            .collect();
        terminal.sort_by(|a, b| {
            a.received_at_epoch_secs
                .cmp(&b.received_at_epoch_secs)
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        let mut removed = 0usize;
        for record in terminal {
            if excess == 0 {
                break;
            }
            std::fs::remove_file(record_path(data_dir, &record.task_id)).map_err(|e| {
                entry_error(
                    "managed_journal_write_failed",
                    "The managed journal record could not be pruned.",
                )
                .caused_by(e)
            })?;
            removed += 1;
            excess -= 1;
        }
        Ok(removed)
    })
}

pub fn mark_launched(data_dir: &Path, task_id: &str) -> Result<ManagedJournalRecord> {
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        if record.state == "accepted" {
            record.state = "launched".to_string();
            write_record(data_dir, &record)?;
        }
        Ok(record)
    })
}

/// Next stable device-created permission id for a task — an opaque bounded
/// identity independent of the task filename length.
pub fn next_permission_id(data_dir: &Path, task_id: &str) -> Result<String> {
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        record.permission_seq += 1;
        write_record(data_dir, &record)?;
        Ok(format!(
            "mperm_{}",
            rand::random::<[u8; 16]>()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ))
    })
}

/// Persist the full prompt/options against the permission id before any
/// request is sent — later resolutions are validated against this record.
pub fn persist_permission_prompt(
    data_dir: &Path,
    task_id: &str,
    permission_id: &str,
    prompt: &Value,
) -> Result<()> {
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        match record.permission_prompts.get(permission_id) {
            Some(existing) if existing == prompt => Ok(()),
            Some(_) => Err(entry_error(
                "managed_journal_conflict",
                "The managed permission prompt conflicts with the recorded one.",
            )),
            None => {
                record
                    .permission_prompts
                    .insert(permission_id.to_string(), prompt.clone());
                write_record(data_dir, &record)
            }
        }
    })
}

/// Durably apply a permission resolution and queue its acknowledgement.
/// The id stays pending until a successful poll response clears it.
pub fn record_permission_resolution(
    data_dir: &Path,
    task_id: &str,
    permission_id: &str,
    resolution: &Value,
) -> Result<()> {
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        match record.resolved_permissions.get(permission_id) {
            Some(existing) if existing == resolution => {}
            Some(_) => {
                return Err(entry_error(
                    "managed_journal_conflict",
                    "The permission resolution conflicts with its recorded value.",
                ));
            }
            None => {
                record
                    .resolved_permissions
                    .insert(permission_id.to_string(), resolution.clone());
                write_record(data_dir, &record)?;
            }
        }
        let mut ids = read_pending_acks(data_dir)?;
        if !ids.iter().any(|id| id == permission_id) {
            ids.push(permission_id.to_string());
        }
        write_pending_acks(data_dir, &ids)
    })
}

/// Persist the verified/unsigned signature status on a journaled task.
pub fn record_signature_status(data_dir: &Path, task_id: &str, status: &str) -> Result<()> {
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        if record.signature_status.as_deref() == Some(status) {
            return Ok(());
        }
        record.signature_status = Some(status.to_string());
        write_record(data_dir, &record)
    })
}

/// Durably record a local operator permission decision. When `enqueue_server_ack`
/// is true (prompt was also registered with the server), queues the permission
/// id for poll acknowledgement; local-only sovereignty prompts skip server ACK.
pub fn record_local_permission_resolution(
    data_dir: &Path,
    task_id: &str,
    permission_id: &str,
    resolution: &Value,
    enqueue_server_ack: bool,
) -> Result<()> {
    if enqueue_server_ack {
        return record_permission_resolution(data_dir, task_id, permission_id, resolution);
    }
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        match record.resolved_permissions.get(permission_id) {
            Some(existing) if existing == resolution => Ok(()),
            Some(_) => Err(entry_error(
                "managed_journal_conflict",
                "The permission resolution conflicts with its recorded value.",
            )),
            None => {
                record
                    .resolved_permissions
                    .insert(permission_id.to_string(), resolution.clone());
                write_record(data_dir, &record)
            }
        }
    })
}

/// Durable result recorded before upload. Identical replay is idempotent;
/// any divergence from the recorded outcome is a conflict.
pub fn record_outcome(
    data_dir: &Path,
    task_id: &str,
    outcome: ManagedTaskOutcome,
) -> Result<ManagedJournalRecord> {
    #[cfg(test)]
    if super::test_hooks::get(data_dir, task_id).is_some_and(|hooks| hooks.outcome_write.take()) {
        return Err(entry_error(
            "managed_journal_write_failed",
            "The managed journal could not be written.",
        ));
    }
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        // The outcome must bind the exact recorded task/lease identity —
        // never a foreign or stale lease.
        if outcome.task_id != record.task_id
            || outcome.lease_id != record.lease_id
            || outcome.lease_seq != record.lease_seq
        {
            return Err(entry_error(
                "managed_journal_conflict",
                "The managed outcome does not match the recorded task identity.",
            ));
        }
        if record.outcome.is_some() {
            if outcome_matches(&record, &outcome) {
                return Ok(record);
            }
            return Err(entry_error(
                "managed_journal_conflict",
                "The managed outcome conflicts with the recorded result.",
            ));
        }
        record.outcome = Some(outcome);
        record.state = "resolved".to_string();
        write_record(data_dir, &record)?;
        Ok(record)
    })
}

pub fn mark_uploaded(data_dir: &Path, task_id: &str) -> Result<()> {
    #[cfg(test)]
    if super::test_hooks::get(data_dir, task_id).is_some_and(|hooks| hooks.upload_mark.take()) {
        return Err(entry_error(
            "managed_journal_write_failed",
            "The managed journal could not be written.",
        ));
    }
    with_journal_lock(data_dir, || {
        let mut record = load_record(data_dir, task_id)?.ok_or_else(|| {
            entry_error(
                "managed_journal_missing",
                "The managed task journal record does not exist.",
            )
        })?;
        record.upload_complete = true;
        if record.state != "quarantined" {
            record.state = "uploaded".to_string();
        }
        write_record(data_dir, &record)
    })
}

/// After a restart, a task that may have started stays `unknown` unless the
/// durable record proves a terminal result.
pub fn restart_state(record: &ManagedJournalRecord) -> ManagedTaskOutcomeState {
    match record.state.as_str() {
        "resolved" | "uploaded" | "quarantined" => record
            .outcome
            .as_ref()
            .map(|outcome| outcome.state)
            .unwrap_or(ManagedTaskOutcomeState::Unknown),
        _ => ManagedTaskOutcomeState::Unknown,
    }
}

/// Every durable task record — the read surface for service status and
/// UI inspection.
pub fn list_records(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    all_records(data_dir)
}

fn all_records(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    let dir = journal_dir(data_dir);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(entry_error(
                "managed_journal_read_failed",
                "The managed journal could not be read.",
            )
            .caused_by(e));
        }
    };
    let mut records = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            entry_error(
                "managed_journal_read_failed",
                "The managed journal could not be read.",
            )
            .caused_by(e)
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        // The owned ACK metadata file is not a task record.
        if path.file_name().and_then(|n| n.to_str()) == Some("pending-acks.json") {
            continue;
        }
        // Fail closed on corrupt/unreadable records — they remain intact.
        if let Some(record) = read_record_path(&path)? {
            // The record filename must decode to its own task id — a
            // mismatched/foreign record fails closed, bytes preserved.
            if path.file_name().and_then(|n| n.to_str())
                != Some(record_name(&record.task_id).as_str())
            {
                return Err(entry_error(
                    "managed_journal_invalid",
                    "The managed journal record does not match its filename.",
                ));
            }
            records.push(record);
        }
    }
    Ok(records)
}

/// Records with a durable result still awaiting acknowledgement.
pub fn pending_uploads(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    Ok(all_records(data_dir)?
        .into_iter()
        .filter(|record| {
            record.state == "resolved"
                || (record.state == "quarantined" && !record.upload_complete)
        })
        .collect())
}

/// Records whose effect may have started before the process stopped. These
/// settle as `unknown` — never re-executed.
pub fn launched_unknowns(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    Ok(all_records(data_dir)?
        .into_iter()
        .filter(|record| record.state == "launched")
        .collect())
}

/// Accepted-or-launched records hold no durable outcome — swept at
/// startup: launched work settles unknown, never-launched work settles
/// failed.
pub fn unresolved_records(data_dir: &Path) -> Result<Vec<ManagedJournalRecord>> {
    Ok(all_records(data_dir)?
        .into_iter()
        .filter(|record| matches!(record.state.as_str(), "accepted" | "launched"))
        .collect())
}
