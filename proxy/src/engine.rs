//! Identity of the programs that actually interpret this policy. The policy
//! itself is identified separately, so a change of engine is always visible.
use crate::audit::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Engine {
    pub kernel_sha256: String,
    pub proxy_sha256: String,
    pub policy_source_sha256: String,
    pub protocol: String,
}

pub struct Image {
    path: PathBuf,
    file: File,
    stat: Metadata,
    digest: String,
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
}

#[cfg(target_os = "macos")]
fn executable(pid: u32) -> Result<PathBuf, String> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut u8, size: u32) -> i32;
    }
    let mut buffer = [0u8; 4096];
    // SAFETY: proc_pidpath writes at most the supplied buffer size.
    let size = unsafe { proc_pidpath(pid as i32, buffer.as_mut_ptr(), buffer.len() as u32) };
    if size <= 0 {
        return Err(format!(
            "Cannot inspect running executable: {}",
            std::io::Error::last_os_error()
        ));
    }
    let end = buffer
        .iter()
        .position(|b| *b == 0)
        .ok_or("Truncated executable path")?;
    Ok(PathBuf::from(OsStr::from_bytes(&buffer[..end])))
}

#[cfg(target_os = "linux")]
fn executable(pid: u32) -> Result<PathBuf, String> {
    Ok(PathBuf::from(format!("/proc/{pid}/exe")))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn executable(_: u32) -> Result<PathBuf, String> {
    Err("Cannot inspect the running executable on this host".into())
}

impl Image {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        let path = path
            .canonicalize()
            .map_err(|e| format!("Cannot resolve {}: {e}", path.display()))?;
        let mut file = File::open(&path).map_err(|e| e.to_string())?;
        let stat = file.metadata().map_err(|e| e.to_string())?;
        if !stat.is_file() || stat.len() == 0 {
            return Err("Expected a regular executable file".into());
        }
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let digest = sha256_hex(&buf);
        Ok(Self {
            path,
            file,
            stat,
            digest,
        })
    }

    pub fn kernel(path: &Path) -> Result<Self, String> {
        let image = Self::open(path)?;
        if std::env::var_os("AGENT_GUARD_EXPECT_KERNEL_SHA256")
            .is_some_and(|pin| pin.to_str() != Some(image.digest.as_str()))
        {
            return Err("Kernel does not match the operator's pinned SHA-256".into());
        }
        Ok(image)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    fn check(&self, pid: u32) -> Result<(), String> {
        let opened = self.file.metadata().map_err(|e| e.to_string())?;
        let running = executable(pid)?.metadata().map_err(|e| e.to_string())?;
        if !same(&self.stat, &opened) || !same(&opened, &running) {
            return Err("Running executable differs from the measured file".into());
        }
        Ok(())
    }

    pub fn bind(&self, pid: u32) -> Result<Engine, String> {
        self.check(pid)?;
        static PROXY: OnceLock<Result<String, String>> = OnceLock::new();
        static SOURCE: OnceLock<String> = OnceLock::new();
        let proxy = PROXY
            .get_or_init(|| {
                let pid = std::process::id();
                let image = Self::open(&executable(pid)?)?;
                image.check(pid)?;
                Ok(image.digest)
            })
            .clone()?;
        Ok(Engine {
            kernel_sha256: self.digest.clone(),
            proxy_sha256: proxy,
            policy_source_sha256: SOURCE
                .get_or_init(|| sha256_hex(include_bytes!("../../kernel/AgentGuard/Protocol.lean")))
                .clone(),
            protocol: "agent-protocol/meta-1".into(),
        })
    }
}
