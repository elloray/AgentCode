//! The trust root is an independently retained digest, never a value found
//! next to the files being measured. The external launcher measures *before*
//! exec. Image::bind repeats the check against the actual running processes.
use super::{Result, ensure, files, schema::*};
use crate::{audit::sha256_hex, engine::Image};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const INVENTORY: &[&str] = &[
    "agents-lean",
    "agent-guard-kernel",
    "agent-guard-worker",
    "inputs.json",
    "checks/test_l1.py",
    "proofs/sources.json",
    "proofs/roots.txt",
    "proofs/theorems.json",
    "proofs/inventory.json",
    "proofs/proofs.ndjson",
    "proofs/runtime.ndjson",
    "proofs/runtime.json",
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    os_build: String,
    arch: String,
    policy: String,
    program: String,
    python: PathBuf,
    python_sha256: String,
    git: PathBuf,
    git_sha256: String,
    curl_sha256: String,
    files: BTreeMap<String, String>,
}

pub(super) struct Release {
    pub root: PathBuf,
    pub pin: String,
    pub git: PathBuf,
    pub python: PathBuf,
    kernel: String,
    worker: String,
    proxy: String,
    pub proofs: String,
    pub runtime: String,
    pub approved: Value,
    observed: Value,
}

impl Release {
    pub fn load(pin: &str) -> Result<Self> {
        ensure(valid_hash(pin), "required independent build pin")?;
        for (k, _) in std::env::vars_os() {
            let k = k.to_string_lossy();
            ensure(
                !["DYLD_", "LD_", "JSC_", "AGENT_GUARD_"]
                    .iter()
                    .any(|p| k.starts_with(p)),
                "runtime overrides are disabled for L1",
            )?;
        }
        let current = std::env::current_exe()?.canonicalize()?;
        let root = current
            .parent()
            .ok_or("missing release directory")?
            .to_owned();
        ensure(
            current == root.join("agents-lean"),
            "run the measured distribution",
        )?;
        let raw = files::read(&root.join("manifest.json"), MAX_FRAME)?;
        ensure(sha256_hex(&raw) == pin, "unexpected deployment manifest")?;
        let m: Manifest = decode(&raw)?;
        ensure(
            m.schema == "agents-lean/l1-1"
                && m.policy == POLICY
                && sha256_hex(include_bytes!("../../../AGENT-PROTOCOL.md")) == POLICY,
            "unsupported release or policy",
        )?;
        ensure(m.arch == std::env::consts::ARCH, "architecture mismatch")?;
        let os = Command::new("/usr/bin/sw_vers")
            .env_clear()
            .current_dir("/")
            .arg("-buildVersion")
            .output()?;
        let platform = String::from_utf8(os.stdout)?;
        ensure(
            os.status.success() && platform.trim() == m.os_build,
            "OS build differs from measurement",
        )?;
        ensure(
            m.files.len() == INVENTORY.len(),
            "unexpected release inventory",
        )?;
        let mut measured = BTreeMap::new();
        for &name in INVENTORY {
            let expected = m.files.get(name).ok_or("incomplete release")?;
            let actual = sha256_hex(&files::read(&root.join(name), 256 * 1024 * 1024)?);
            ensure(&actual == expected, "changed executable or proof bundle")?;
            measured.insert(name, actual);
        }
        let python = sha256_hex(&files::read(&m.python, 128 * 1024 * 1024)?);
        let git = sha256_hex(&files::read(&m.git, 128 * 1024 * 1024)?);
        let curl = sha256_hex(&files::read(Path::new("/usr/bin/curl"), 32 * 1024 * 1024)?);
        let program = sha256_hex(include_bytes!("ledger/program.rs"));
        ensure(
            m.git.is_absolute()
                && m.python.is_absolute()
                && python == m.python_sha256
                && measured["checks/test_l1.py"]
                    == sha256_hex(include_bytes!("../../../scripts/l1_suite.py"))
                && m.git.file_name().is_some_and(|x| x == "git")
                && git == m.git_sha256
                && curl == m.curl_sha256
                && program == m.program,
            "backend tool measurement mismatch",
        )?;
        let this = Image::open(&current)?.bind(std::process::id())?;
        ensure(
            this.proxy_sha256 == m.files["agents-lean"],
            "unmeasured supervisor",
        )?;
        Ok(Self {
            approved: json!({"build":pin,"policy":m.policy,"program":m.program,"git":m.git_sha256,
                "python":m.python_sha256,"suite":m.files["checks/test_l1.py"],
                "curl":m.curl_sha256,"kernel":m.files["agent-guard-kernel"],"supervisor":m.files["agents-lean"],
                "worker":m.files["agent-guard-worker"],"proofs":m.files["proofs/proofs.ndjson"],
                "platform":format!("{}/{}",m.os_build,m.arch)}),
            observed: json!({"build":sha256_hex(&raw),"policy":sha256_hex(include_bytes!("../../../AGENT-PROTOCOL.md")),
                "program":program,"supervisor":this.proxy_sha256,"git":git,"curl":curl,
                "python":python,"suite":measured["checks/test_l1.py"],
                "proofs":measured["proofs/proofs.ndjson"],
                "platform":format!("{}/{}",platform.trim(),std::env::consts::ARCH)}),
            root,
            pin: pin.into(),
            git: m.git,
            python: m.python,
            proxy: m.files["agents-lean"].clone(),
            kernel: m.files["agent-guard-kernel"].clone(),
            worker: m.files["agent-guard-worker"].clone(),
            proofs: m.files["proofs/proofs.ndjson"].clone(),
            runtime: m.files["proofs/runtime.ndjson"].clone(),
        })
    }

    pub fn image(&self, worker: bool) -> Result<Image> {
        let name = if worker {
            "agent-guard-worker"
        } else {
            "agent-guard-kernel"
        };
        let image = Image::open(&self.root.join(name))?;
        let expected = if worker { &self.worker } else { &self.kernel };
        ensure(
            image.digest() == expected,
            "executable changed before spawn",
        )?;
        Ok(image)
    }

    pub fn measurements(&self, worker: u32, kernel: u32) -> Result<Value> {
        let mut values = self.observed.clone();
        values["worker"] = self.running(&self.image(true)?, worker, true)?.into();
        values["kernel"] = self.running(&self.image(false)?, kernel, false)?.into();
        Ok(values)
    }

    pub fn running(&self, image: &Image, pid: u32, worker: bool) -> Result<String> {
        let observed = image.bind(pid)?;
        let expected = if worker { &self.worker } else { &self.kernel };
        ensure(
            observed.proxy_sha256 == self.proxy && &observed.kernel_sha256 == expected,
            "running program mismatch",
        )?;
        Ok(observed.kernel_sha256)
    }
}
