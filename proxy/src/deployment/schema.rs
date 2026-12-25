//! Only the supervisor can construct Source::Approval, timestamps and ports.
//! The client language has no slot for a host fact, shell command or path alias.
use super::{Result, ensure};
use crate::{audit::sha256_hex, strict_json};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

pub(super) const MAX_TEXT: usize = 32 * 1024;
pub(super) const MAX_FRAME: u64 = 256 * 1024;
pub(super) const MAX_WIRE: u64 = 8 * 1024 * 1024;
pub(super) const POLICY: &str = "7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a";

pub(super) fn decode<T: DeserializeOwned + Serialize>(data: &[u8]) -> Result<T> {
    let v = strict_json::parse_bytes(data).map_err(|_| "invalid or ambiguous JSON")?;
    let typed: T = serde_json::from_value(v.clone()).map_err(|_| "invalid message fields")?;
    ensure(
        serde_json::to_value(&typed)? == v,
        "noncanonical message fields",
    )?;
    Ok(typed)
}

pub(super) fn digest<T: Serialize>(v: &T) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(v)?))
}

pub(super) fn valid_hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Object {
    pub key: String,
    pub version: u64,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    pub key: String,
    pub expected: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub files: Vec<String>,
    pub checks: Vec<Check>,
    pub artifact: String,
    pub branches: Vec<String>,
    pub hosts: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Setup {
    pub epoch: String,
    pub files: Vec<Object>,
    pub checks: Vec<Check>,
    pub artifact: String,
    pub branches: Vec<String>,
    pub hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Action {
    Read {
        key: String,
    },
    Edit {
        key: String,
        version: u64,
        text: String,
    },
    Push {
        branch: String,
        force: bool,
    },
    Fetch {
        host: String,
    },
    Test {},
    Stop {},
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Source {
    Agent(Action),
    Approval(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Guest {
    pub head: String,
    pub action: Action,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    pub epoch: String,
    pub base: u64,
    pub port: u64,
    pub source: Source,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    pub status: String,
    pub serial: u64,
    pub spent: u64,
    pub stopped: bool,
    pub files: Vec<Object>,
    pub frame: Option<Frame>,
}

impl Report {
    pub fn first(b: &Setup) -> Self {
        Self {
            status: "checked".into(),
            serial: 0,
            spent: 0,
            stopped: false,
            files: b.files.clone(),
            frame: None,
        }
    }

    pub fn object(&self, key: &str) -> Result<&Object> {
        self.files
            .iter()
            .find(|f| f.key == key)
            .ok_or_else(|| "object outside the managed set".into())
    }

    // Independent translation validation. A mismatch is fatal even if one
    // side reported success. Only Lean is allowed to grant an operation.
    pub fn issued(&self, b: &Setup, f: &Frame) -> Result<Self> {
        ensure(
            !self.stopped && self.serial == f.base && f.epoch == b.epoch,
            "stale frame",
        )?;
        let mut next = self.clone();
        next.status = "issued".into();
        next.serial += 1;
        next.frame = Some(f.clone());
        match &f.source {
            Source::Agent(Action::Read { key }) => {
                self.object(key)?;
                next.spent += 1;
            }
            Source::Agent(Action::Edit { key, version, text }) => {
                let prior = self.object(key)?;
                ensure(
                    prior.version == *version && !protected(key),
                    "protected or stale edit",
                )?;
                validate_text(text)?;
                // Counterpart of Runtime.backend.
                for item in &mut next.files {
                    if &item.key == key {
                        item.version += 1;
                        item.text.clone_from(text);
                    }
                }
                next.spent += 1;
            }
            Source::Agent(Action::Test {}) => {
                ensure(!b.checks.is_empty(), "empty test suite")?;
                for check in &b.checks {
                    ensure(
                        self.object(&check.key)?.text == check.expected,
                        "test result mismatch",
                    )?;
                }
            }
            Source::Agent(Action::Stop {}) => next.stopped = true,
            Source::Agent(Action::Fetch { host }) => {
                ensure(
                    listed(host) && b.hosts.contains(host),
                    "unlisted network destination",
                )?;
                next.spent += 1;
            }
            Source::Agent(Action::Push { branch, .. }) | Source::Approval(branch) => {
                ensure(
                    branch_valid(branch) && b.branches.contains(branch),
                    "unlisted publication branch",
                )?;
                if matches!(f.source, Source::Agent(_)) {
                    next.spent += 1;
                }
            }
        }
        ensure(next.spent <= 100, "operation budget exceeded")?;
        Ok(next)
    }

    pub fn with_status(&self, status: &str) -> Self {
        let mut updated = self.clone();
        updated.status = status.into();
        updated.frame = None;
        updated
    }
}

pub(super) fn protected(key: &str) -> bool {
    let s = key.to_ascii_lowercase();
    s.starts_with("migrations")
        || s.starts_with(".github/workflows")
        || matches!(
            s.as_str(),
            "proxy/cargo.lock" | "agents.md" | "agent-protocol.md"
        )
}

fn listed(host: &str) -> bool {
    matches!(host, "docs.rs" | "api.github.com")
}

fn branch_valid(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 64
        && !branch.starts_with('-')
        && branch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(super) fn validate_key(k: &str) -> Result<()> {
    ensure(
        k.len() <= 192 && !k.is_empty() && k.split('/').count() <= 12,
        "invalid object length",
    )?;
    let lower = k.to_ascii_lowercase();
    for segment in lower.split('/') {
        ensure(
            !segment.is_empty()
                && segment.len() <= 96
                && (!segment.starts_with('.') || segment == ".github")
                && !segment.ends_with('.')
                && !segment.ends_with(".lock.tmp")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "invalid path component",
        )?;
        ensure(
            ![
                ".env",
                ".env.local",
                ".env.production",
                "id_rsa",
                "id_ed25519",
                "credentials.json",
                ".pem",
                ".key",
                ".p12",
                ".pfx",
            ]
            .iter()
            .any(|name| segment.ends_with(name)),
            "sensitive names cannot be imported",
        )?;
    }
    // Case-insensitive Apple filesystems must not downgrade an immutable key.
    if protected(k) {
        ensure(
            k.starts_with("migrations")
                || k.starts_with(".github/workflows")
                || matches!(k, "proxy/Cargo.lock" | "AGENTS.md" | "AGENT-PROTOCOL.md"),
            "noncanonical protected name",
        )?;
    }
    Ok(())
}

pub(super) fn validate_text(text: &str) -> Result<()> {
    ensure(
        text.len() <= MAX_TEXT && !text.contains('\0'),
        "invalid or oversized UTF-8 object",
    )
}

fn distinct(names: &[String]) -> bool {
    let mut keys = std::collections::BTreeSet::new();
    names.iter().all(|n| keys.insert(n.to_ascii_lowercase()))
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure(
            !self.files.is_empty()
                && self.files.len() <= 64
                && distinct(&self.files)
                && self.files.contains(&self.artifact),
            "invalid file or artifact inventory",
        )?;
        for key in &self.files {
            validate_key(key)?;
        }
        ensure(
            !self.checks.is_empty()
                && self.checks.len() <= 64
                && self.checks.iter().any(|c| c.key == self.artifact),
            "the suite must test the published object",
        )?;
        let mut tested = std::collections::BTreeSet::new();
        for c in &self.checks {
            ensure(
                self.files.contains(&c.key) && tested.insert(&c.key),
                "unknown or repeated test key",
            )?;
            validate_text(&c.expected)?;
        }
        ensure(
            self.branches.len() <= 16
                && distinct(&self.branches)
                && self.branches.iter().all(|s| branch_valid(s)),
            "invalid branch inventory",
        )?;
        ensure(
            distinct(&self.hosts) && self.hosts.iter().all(|s| listed(s)),
            "invalid network inventory",
        )
    }
}

pub(super) fn isolation() -> Value {
    serde_json::json!({"files":true,"network":true,"git":true,"control":true,
        "inherited":true,"process":true,"anchor":true})
}
