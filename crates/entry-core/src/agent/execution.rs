//! Neutral managed-execution contract shared by the A4AA/AwP executor bridge
//! and the managed endpoint runtime. These types were extracted out of the
//! retired personal-peer application modules; the serde shape of the
//! permission records is unchanged so A4AA event translation keeps working.

use std::path::PathBuf;
use std::rc::Rc;

use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::Result;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentExecutionSummary {
    pub id: String,
    pub display_name: String,
    pub description: Option<String>,
    pub enabled: bool,
    /// How the capability was found on this device — `cli`, `desktop`,
    /// `cli+desktop`, `configured`, or absent when no detection evidence applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected: Option<String>,
    /// Callable A4AA lane — `acp`, `rpc`, `cli`, or `serve`; absent when no
    /// lane is callable on this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionOption {
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionToolCall {
    pub tool_call_id: String,
    pub title: String,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub status: Option<String>,
    pub content: Vec<ExecutionPermissionContent>,
    pub raw_input: Option<Value>,
    pub locations: Vec<ExecutionPermissionLocation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionContent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionLocation {
    pub path: String,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPermissionPrompt {
    pub session_id: String,
    pub tool_call: ExecutionPermissionToolCall,
    pub options: Vec<ExecutionPermissionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExecutionPermissionResolution {
    Cancelled,
    Selected { option_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionProgressKind {
    State,
    Message,
    Tool,
    Plan,
    Session,
}

/// Controlled execution and anti-injection policy passed into an Agent turn.
#[derive(Debug, Clone, Default)]
pub struct AgentExecutionSecurity {
    pub sandbox_plan: Option<crate::sandbox::SandboxPlan>,
    pub prompt_envelope: bool,
}

/// Callback surface the managed runtime hands to every execution. A4AA owns
/// prompt composition and process supervision; these hooks only connect its
/// events to the durable managed task channel.
pub struct ExecutionHandlers {
    pub before_prompt: Box<dyn Fn() -> LocalBoxFuture<'static, Result<()>>>,
    pub on_progress:
        Box<dyn Fn(ExecutionProgressKind, String) -> LocalBoxFuture<'static, Result<()>>>,
    pub request_permission: Box<
        dyn Fn(
            ExecutionPermissionPrompt,
        ) -> LocalBoxFuture<'static, Result<ExecutionPermissionResolution>>,
    >,
    pub security: AgentExecutionSecurity,
}

#[derive(Debug)]
pub struct ExecutionResult {
    pub stop_reason: String,
    pub text: String,
    /// `session.close` evidence: a `cancelled` stop reason only counts as
    /// actual termination when cleanup completed.
    pub cleanup_complete: bool,
    /// Resumable native session ID reported by the underlying agent runtime,
    /// when available.
    pub session_id: Option<String>,
}

/// One running local execution. `result` is a one-shot channel awaited by the
/// executor; `cancel` stays callable while running.
pub struct Execution {
    pub cancel: Rc<dyn Fn() -> LocalBoxFuture<'static, ()>>,
    pub result: oneshot::Receiver<Result<ExecutionResult>>,
}

pub trait AgentExecutor {
    fn summary(&self) -> AgentExecutionSummary;
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        operation_id: &str,
        prompt: &str,
        model: Option<String>,
        effort: Option<String>,
        // Real device directory the turn runs in — the resolved managed
        // workspace overrides the profile's configured cwd when present.
        cwd: Option<PathBuf>,
        resume: Option<String>,
        handlers: ExecutionHandlers,
    ) -> Execution;
}

pub trait AgentDirectory {
    fn list(&self) -> LocalBoxFuture<'_, Result<Vec<AgentExecutionSummary>>>;
    fn get(&self, agent_id: &str) -> Option<Rc<dyn AgentExecutor>>;
}
