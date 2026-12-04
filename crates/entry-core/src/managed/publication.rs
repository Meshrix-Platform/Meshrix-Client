//! Opt-in post-task publication for workspace-unbound repository tasks.
//!
//! The locally configured executable is trusted with the publication credential.
//! It receives fixed configured arguments (no shell interpolation) and repository
//! metadata in the `MESHRIX_PUBLICATION_*` environment variables below. Treat
//! that metadata and the scratch repository as untrusted input in the publisher.
//! Only the child's environment carries the selected credential.
//!
//! Stdout must contain exactly one JSON object: `status` is `published` or
//! `failed`, with optional camelCase `commitSha`, `prNumber`, `prUrl`,
//! `errorCode`, and `detail`. Only exit zero with a valid `published` object
//! counts as publication. Structured fields are sent upstream, so the publisher
//! must not put secrets or local diagnostics in them. Stderr is discarded.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::custody::{select_custody_adapter, CustodyOptions, CustodyPreference};

use super::config::{PublicationBridgeSettings, DEFAULT_PUBLICATION_CREDENTIAL_ENV};

const PROTECTED_BRANCHES: &[&str] = &["main", "master", "release", "stable"];
const MAX_REPLY_BYTES: u64 = 16 * 1024;
const REPO_DIR_ENV: &str = "MESHRIX_PUBLICATION_REPO_DIR";
const BRANCH_ENV: &str = "MESHRIX_PUBLICATION_BRANCH";
const COMMIT_SHA_ENV: &str = "MESHRIX_PUBLICATION_COMMIT_SHA";
const BASE_BRANCH_ENV: &str = "MESHRIX_PUBLICATION_BASE_BRANCH";
const BASE_SHA_ENV: &str = "MESHRIX_PUBLICATION_BASE_SHA";
const REPO_ENV_KEYS: &[&str] = &[
    REPO_DIR_ENV,
    BRANCH_ENV,
    COMMIT_SHA_ENV,
    BASE_BRANCH_ENV,
    BASE_SHA_ENV,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScratchRepoState {
    pub repo_dir: PathBuf,
    pub commit_sha: String,
    pub branch: String,
    pub default_branch: Option<String>,
    pub base_sha: Option<String>,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationOutcome {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn is_protected_branch(branch: &str) -> bool {
    PROTECTED_BRANCHES.contains(&branch)
}

fn git_trim(repo: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(["--no-optional-locks", "-c", "core.fsmonitor=false", "-C"])
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_hex40(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_default_branch(repo: &Path) -> Option<String> {
    if let Some(sym) = git_trim(
        repo,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    ) {
        if let Some(name) = sym.strip_prefix("refs/remotes/origin/") {
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    for candidate in ["main", "master", "stable"] {
        if git_trim(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/remotes/origin/{candidate}^{{commit}}"),
            ],
        )
        .is_some()
        {
            return Some(candidate.to_owned());
        }
    }
    None
}

/// Inspect a workspace-unbound task's scratch work directory for a single Git
/// repository and capture its HEAD commit, branch, base commit, and cleanliness.
/// Never touches host checkouts or credentials; returns `None` if absent or ambiguous.
pub fn inspect_scratch_repo(work_dir: &Path) -> Option<ScratchRepoState> {
    let repo_dir = if work_dir.join(".git").exists() {
        work_dir.to_path_buf()
    } else {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(work_dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join(".git").exists() {
                found.push(path);
            }
        }
        if found.len() != 1 {
            return None;
        }
        found.pop()?
    };

    let sha = git_trim(&repo_dir, &["rev-parse", "HEAD"])?;
    if !is_hex40(&sha) {
        return None;
    }
    let commit_sha = sha.to_ascii_lowercase();
    let branch = git_trim(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|s| !s.is_empty() && s != "HEAD")
        .unwrap_or_default();
    let dirty = git_trim(
        &repo_dir,
        &["status", "--porcelain", "--untracked-files=normal"],
    )
    .map(|s| !s.is_empty())
    .unwrap_or(true);
    let default_branch = resolve_default_branch(&repo_dir);
    let base_sha = default_branch.as_deref().and_then(|def| {
        let remote_ref = format!("refs/remotes/origin/{def}");
        let base = git_trim(&repo_dir, &["merge-base", &remote_ref, &commit_sha])?;
        if !is_hex40(&base) {
            return None;
        }
        let base = base.to_ascii_lowercase();
        (base != commit_sha).then_some(base)
    });

    Some(ScratchRepoState {
        repo_dir,
        commit_sha,
        branch,
        default_branch,
        base_sha,
        dirty,
    })
}

fn failed(repo: &ScratchRepoState, code: &str, detail: impl Into<String>) -> PublicationOutcome {
    PublicationOutcome {
        status: "failed".to_owned(),
        base_branch: repo.default_branch.clone(),
        base_sha: repo.base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        branch: repo.branch.clone(),
        pr_number: None,
        pr_url: None,
        error_code: Some(code.to_owned()),
        detail: Some(detail.into()),
    }
}

fn skipped(repo: &ScratchRepoState, detail: impl Into<String>) -> PublicationOutcome {
    PublicationOutcome {
        status: "skipped".to_owned(),
        base_branch: repo.default_branch.clone(),
        base_sha: repo.base_sha.clone(),
        commit_sha: repo.commit_sha.clone(),
        branch: repo.branch.clone(),
        pr_number: None,
        pr_url: None,
        error_code: None,
        detail: Some(detail.into()),
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn validate_settings(settings: &PublicationBridgeSettings) -> Result<(), &'static str> {
    if !settings
        .command
        .as_deref()
        .is_some_and(|command| Path::new(command).is_absolute() && !command.contains('\0'))
    {
        return Err("enabled publication requires an absolute command path without NUL");
    }
    let reserved = |name: &str| REPO_ENV_KEYS.iter().any(|k| name.eq_ignore_ascii_case(k));
    let credential_env = settings.credential_env();
    if !valid_env_name(credential_env) || reserved(credential_env) {
        return Err("publication credentialEnv must be a valid, nonreserved variable name");
    }
    if settings.env.keys().any(|k| {
        !valid_env_name(k)
            || reserved(k)
            || k.eq_ignore_ascii_case(credential_env)
            || k.eq_ignore_ascii_case(DEFAULT_PUBLICATION_CREDENTIAL_ENV)
    }) || settings
        .args
        .iter()
        .chain(settings.env.values())
        .any(|v| v.contains('\0'))
    {
        return Err("publication args and env must be valid and not override reserved variables");
    }
    if settings
        .credential_custody_ref
        .as_deref()
        .is_some_and(|reference| reference.trim().is_empty() || reference.contains('\0'))
    {
        return Err("publication credentialCustodyRef must be nonblank and without NUL");
    }
    if settings.timeout_secs == Some(0) {
        return Err("publication timeoutSecs must be positive when specified");
    }
    Ok(())
}

async fn load_publication_credential(reference: String) -> Option<String> {
    tokio::task::spawn_blocking(move || {
        let adapter = select_custody_adapter(CustodyOptions {
            preference: CustodyPreference::Os,
            file: None,
        })
        .ok()?;
        let credential = String::from_utf8(adapter.load_secret(reference.trim()).ok()??).ok()?;
        (!credential.trim().is_empty() && !credential.contains('\0')).then_some(credential)
    })
    .await
    .ok()
    .flatten()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublisherReply {
    status: String,
    commit_sha: Option<String>,
    pr_number: Option<u64>,
    pr_url: Option<String>,
    error_code: Option<String>,
    detail: Option<String>,
}

fn decode_reply(
    repo: &ScratchRepoState,
    success: bool,
    stdout: &[u8],
    credential: Option<&str>,
    device_credential: Option<&str>,
) -> PublicationOutcome {
    let invalid = || {
        failed(
            repo,
            "publication_invalid_result",
            "publisher returned an invalid result",
        )
    };
    let command_failed = || {
        failed(
            repo,
            "publication_command_failed",
            "publisher did not exit successfully",
        )
    };
    let Ok(reply) = serde_json::from_slice::<PublisherReply>(stdout) else {
        return if success { invalid() } else { command_failed() };
    };
    let contains_credential = |value: &str| {
        [credential, device_credential]
            .into_iter()
            .flatten()
            .any(|secret| !secret.is_empty() && value.contains(secret))
    };
    if reply
        .commit_sha
        .as_deref()
        .is_some_and(|sha| !sha.eq_ignore_ascii_case(&repo.commit_sha))
    {
        return invalid();
    }
    let detail = reply.detail.filter(|value| !contains_credential(value));
    match reply.status.as_str() {
        "published" if success => {
            if reply.pr_number == Some(0)
                || reply.pr_url.as_deref().is_some_and(|value| {
                    contains_credential(value)
                        || !url::Url::parse(value).is_ok_and(|url| {
                            url.scheme() == "https"
                                && url.host().is_some()
                                && url.username().is_empty()
                                && url.password().is_none()
                                && url.query().is_none()
                                && url.fragment().is_none()
                        })
                })
            {
                return invalid();
            }
            PublicationOutcome {
                status: reply.status,
                base_branch: repo.default_branch.clone(),
                base_sha: repo.base_sha.clone(),
                commit_sha: repo.commit_sha.clone(),
                branch: repo.branch.clone(),
                pr_number: reply.pr_number,
                pr_url: reply.pr_url,
                error_code: None,
                detail,
            }
        }
        "failed" => {
            let mut outcome = command_failed();
            if let Some(code) = reply.error_code.filter(|value| {
                !contains_credential(value)
                    && !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }) {
                outcome.error_code = Some(code);
            }
            if detail.is_some() {
                outcome.detail = detail;
            }
            outcome
        }
        _ if !success => command_failed(),
        _ => invalid(),
    }
}

/// Run the operator's publisher once, only for eligible local commits.
pub async fn publish_scratch_repo(
    settings: &PublicationBridgeSettings,
    repo: &ScratchRepoState,
    device_credential: Option<&str>,
) -> PublicationOutcome {
    let (Some(base_sha), Some(base_branch)) = (&repo.base_sha, &repo.default_branch) else {
        return skipped(repo, "no local commits ahead of origin base branch");
    };
    if repo.branch.is_empty() {
        return failed(repo, "publication_detached_head", "HEAD is detached");
    }
    if is_protected_branch(&repo.branch) || &repo.branch == base_branch {
        return failed(
            repo,
            "publication_protected_branch",
            "refusing publication from protected branch",
        );
    }
    if repo.dirty {
        return failed(
            repo,
            "publication_dirty_tree",
            "scratch repository has uncommitted changes",
        );
    }
    if !settings.enabled {
        return skipped(repo, "local publication is disabled");
    }
    if let Err(reason) = validate_settings(settings) {
        return failed(repo, "publication_config_invalid", reason);
    }
    let Some(executable) = settings.command.as_deref() else {
        return failed(
            repo,
            "publication_config_invalid",
            "no publisher configured",
        );
    };
    let custody_credential = if let Some(reference) = &settings.credential_custody_ref {
        let Some(credential) = load_publication_credential(reference.clone()).await else {
            return failed(
                repo,
                "publication_credential_unavailable",
                "publication credential unavailable from OS custody",
            );
        };
        Some(credential)
    } else {
        None
    };
    let credential = custody_credential
        .as_deref()
        .or(device_credential)
        .filter(|value| !value.trim().is_empty());
    let mut command = tokio::process::Command::new(executable);
    command
        .args(&settings.args)
        .envs(&settings.env)
        .env(REPO_DIR_ENV, &repo.repo_dir)
        .env(BRANCH_ENV, &repo.branch)
        .env(COMMIT_SHA_ENV, &repo.commit_sha)
        .env(BASE_BRANCH_ENV, base_branch)
        .env(BASE_SHA_ENV, base_sha)
        .env_remove(DEFAULT_PUBLICATION_CREDENTIAL_ENV)
        .env_remove(settings.credential_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(credential) = credential {
        command.env(settings.credential_env(), credential);
    }
    let run = async {
        let mut child = command.spawn()?;
        let mut stdout = Vec::new();
        child
            .stdout
            .take()
            .expect("publisher stdout was piped")
            .take(MAX_REPLY_BYTES + 1)
            .read_to_end(&mut stdout)
            .await?;
        if stdout.len() as u64 > MAX_REPLY_BYTES {
            return Ok(None); // Stop the child instead of buffering unbounded output.
        }
        let status = child.wait().await?;
        Ok::<_, std::io::Error>(Some((status.success(), stdout)))
    };
    let output = if let Some(seconds) = settings.timeout_secs {
        match tokio::time::timeout(Duration::from_secs(seconds), run).await {
            Ok(output) => output,
            Err(_) => {
                return failed(
                    repo,
                    "publication_timed_out",
                    "publisher exceeded its configured deadline",
                )
            }
        }
    } else {
        run.await
    };
    match output {
        Ok(Some((success, stdout))) => {
            decode_reply(repo, success, &stdout, credential, device_credential)
        }
        Ok(None) => failed(
            repo,
            "publication_invalid_result",
            "publisher result exceeded the size limit",
        ),
        Err(_) => failed(
            repo,
            "publication_command_failed",
            "could not run publisher or read its result",
        ),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn run_git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    fn make_scratch_repo(branch: &str, add_commit: bool) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        run_git(&repo, &["init", "-q", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "dev@example.com"]);
        run_git(&repo, &["config", "user.name", "dev"]);
        run_git(&repo, &["config", "commit.gpgsign", "false"]);
        fs::write(repo.join("README.md"), "base\n").unwrap();
        run_git(&repo, &["add", "README.md"]);
        run_git(&repo, &["commit", "-qm", "base"]);
        let base = git_trim(&repo, &["rev-parse", "HEAD"]).unwrap();
        run_git(&repo, &["update-ref", "refs/remotes/origin/main", &base]);
        run_git(
            &repo,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
        if branch != "main" {
            run_git(&repo, &["checkout", "-qb", branch]);
        }
        if add_commit {
            fs::write(repo.join("README.md"), "updated\n").unwrap();
            run_git(&repo, &["commit", "-qam", "work"]);
        }
        (tmp, repo)
    }

    fn stub_publisher(dir: &Path, body: &str) -> PublicationBridgeSettings {
        let path = dir.join("publisher stub");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        PublicationBridgeSettings {
            enabled: true,
            command: Some(path.to_str().unwrap().to_owned()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn publisher_receives_metadata_fixed_args_and_configured_credential() {
        let (tmp, repo) = make_scratch_repo("feature/bridge-test", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(state.branch, "feature/bridge-test");
        assert_eq!(state.default_branch.as_deref(), Some("main"));
        assert!(state.base_sha.is_some());
        assert!(!state.dirty);
        assert_eq!(state.repo_dir, repo);
        let mut settings = stub_publisher(
            tmp.path(),
            r#"
test "$#" = 1 && test "$1" = "a literal \$argument" || exit 1
test "$PUBLISHER_MODE" = "test" && test "$PUBLISHER_CREDENTIAL" = "fixture only" || exit 2
test -z "${MESHRIX_DEVICE_CREDENTIAL+x}" || exit 3
test -d "$MESHRIX_PUBLICATION_REPO_DIR/.git" || exit 4
test "$MESHRIX_PUBLICATION_BRANCH" = feature/bridge-test || exit 5
test "$MESHRIX_PUBLICATION_BASE_BRANCH" = main || exit 6
test "$MESHRIX_PUBLICATION_BASE_SHA" = "$(git -C "$MESHRIX_PUBLICATION_REPO_DIR" rev-parse main)" || exit 7
printf '{"status":"published","commitSha":"%s","prNumber":77,"prUrl":"https://example.org/project/pulls/77"}\n' "$MESHRIX_PUBLICATION_COMMIT_SHA"
"#,
        );
        settings.args.push("a literal $argument".into());
        settings.env.insert("PUBLISHER_MODE".into(), "test".into());
        settings.credential_env = Some("PUBLISHER_CREDENTIAL".into());
        let outcome = publish_scratch_repo(&settings, &state, Some("fixture only")).await;
        assert_eq!(outcome.status, "published", "{outcome:?}");
        assert_eq!(outcome.commit_sha, state.commit_sha);
        assert_eq!(outcome.pr_number, Some(77));
        assert_eq!(
            outcome.pr_url.as_deref(),
            Some("https://example.org/project/pulls/77")
        );
    }

    #[tokio::test]
    async fn skips_unpublishable_scratch_repositories_without_launching_command() {
        let (tmp, _) = make_scratch_repo("main", false);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert!(state.base_sha.is_none());
        let settings = PublicationBridgeSettings::default();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None).await.status,
            "skipped"
        );

        let (tmp, repo) = make_scratch_repo("feature/dirty", true);
        fs::write(repo.join("untracked.txt"), "x").unwrap();
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None)
                .await
                .error_code
                .as_deref(),
            Some("publication_dirty_tree")
        );

        let (tmp, _) = make_scratch_repo("main", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        assert_eq!(
            publish_scratch_repo(&settings, &state, None)
                .await
                .error_code
                .as_deref(),
            Some("publication_protected_branch")
        );
    }

    #[tokio::test]
    async fn publisher_fails_closed_without_exposing_credentials() {
        let (tmp, _) = make_scratch_repo("feature/work", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        for (script, expected) in [
            ("printf 'not json'", "publication_invalid_result"),
            (
                r#"echo '{"status":"published"}'; exit 1"#,
                "publication_command_failed",
            ),
            (
                r#"echo '{"status":"published","commitSha":"wrong"}'"#,
                "publication_invalid_result",
            ),
            (
                r#"printf '{"status":"failed","errorCode":"publisher_refused","detail":"%s"}' "$MESHRIX_DEVICE_CREDENTIAL"; exit 1"#,
                "publisher_refused",
            ),
        ] {
            let settings = stub_publisher(tmp.path(), script);
            let outcome = publish_scratch_repo(&settings, &state, Some("fixture-secret")).await;
            assert_eq!(outcome.status, "failed", "{outcome:?}");
            assert_eq!(outcome.error_code.as_deref(), Some(expected));
            assert!(!serde_json::to_string(&outcome)
                .unwrap()
                .contains("fixture-secret"));
        }
    }

    #[tokio::test]
    async fn optional_deadline_applies_to_the_publisher() {
        let (tmp, _) = make_scratch_repo("feature/work", true);
        let state = inspect_scratch_repo(tmp.path()).unwrap();
        let mut settings = stub_publisher(tmp.path(), "exec sleep 60");
        settings.timeout_secs = Some(1);
        let outcome = publish_scratch_repo(&settings, &state, None).await;
        assert_eq!(outcome.error_code.as_deref(), Some("publication_timed_out"));
    }

    #[test]
    fn config_requires_an_explicit_command_and_reserves_metadata_and_credential_env() {
        let mut settings: PublicationBridgeSettings = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "credentialEnv": "CUSTOM_CREDENTIAL",
            "args": ["--publish"],
            "env": {},
            "timeoutSecs": 60,
        }))
        .unwrap();
        assert!(validate_settings(&settings).is_err());
        settings.command = Some(
            std::env::current_exe()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
        );
        assert!(validate_settings(&settings).is_ok());
        for name in [
            COMMIT_SHA_ENV,
            "CUSTOM_CREDENTIAL",
            DEFAULT_PUBLICATION_CREDENTIAL_ENV,
        ] {
            settings.env.insert(name.into(), "test".into());
            assert!(validate_settings(&settings).is_err());
            settings.env.clear();
        }
    }
}
