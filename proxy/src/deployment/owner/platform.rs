//! The manifest names raw powers, including indirect authority. Each client
//! has only a request channel. These are checks on the measured macOS build,
//! not an assertion that probes enumerate every possible deputy.
use super::*;
use crate::engine::Image;
use std::ffi::{CString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

const CONTRACT: &[u8] = include_bytes!("../../../../scripts/l1_managed/owner-contract.json");
const BOOTSTRAP: &[u8] = include_bytes!("../../../../scripts/l1_managed/owner-bootstrap.sb");
const LAYOUT: &[u8] = include_bytes!("../../../../scripts/l1_managed/owner-layout.json");
unsafe extern "C" {
    fn getppid() -> i32;
    fn proc_pidpath(pid: i32, buf: *mut u8, size: u32) -> i32;
    fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buf: *mut c_void, len: i32) -> i32;
    fn proc_pidfdinfo(pid: i32, fd: i32, flavor: i32, buf: *mut c_void, len: i32) -> i32;
    fn sandbox_check(pid: i32, operation: *const c_char, kind: i32, ...) -> i32;
}

// Darwin PROC_PIDLISTFDS returns an array of { int32_t fd, uint32_t type }.
// Read a bounded snapshot. Truncation, duplicates and extra handles all fail.
fn descriptors(pid: u32) -> Result<Vec<[u32; 2]>> {
    let pid = i32::try_from(pid)?;
    let mut buffer = [[0u32; 2]; 64];
    let capacity = i32::try_from(std::mem::size_of_val(&buffer))?;
    // SAFETY: proc_pidinfo writes at most capacity bytes into this array.
    let len = unsafe { proc_pidinfo(pid, 1, 0, buffer.as_mut_ptr().cast(), capacity) };
    ensure(
        len >= 24 && len < capacity && len % 8 == 0,
        "missing or truncated handle inventory",
    )?;
    let mut open = buffer[..usize::try_from(len)? / 8].to_vec();
    open.sort_unstable();
    ensure(
        open.iter().all(|row| row[0] <= i32::MAX as u32),
        "invalid handle number",
    )?;
    Ok(open)
}

pub(in crate::deployment) fn check_entry() -> Result<()> {
    // Before even measuring the release or starting helper processes.
    let inherited = descriptors(std::process::id())?;
    ensure(
        matches!(inherited.as_slice(), [[0, 1 | 6], [1, 1 | 6], [2, 1 | 6]]),
        "unexpected inherited descriptor",
    )
}

// The enrolled Python runtime can hold one random device open. A name
// alone is insufficient. Verify the mode, device and opened vnode identity
// against the OS object. Offsets from Darwin struct vnode_fdinfowithpath.
fn read_only_entropy(pid: u32, fd: u32) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut buf = [0u8; 1200];
    let (pid, fd) = (i32::try_from(pid)?, i32::try_from(fd)?);
    // SAFETY: PROC_PIDFDVNODEPATHINFO (2) fills at most 1200 bytes.
    let bytes = unsafe { proc_pidfdinfo(pid, fd, 2, buf.as_mut_ptr().cast(), 1200) };
    ensure(bytes == 1200, "missing relay descriptor identity")?;
    let reference = std::fs::symlink_metadata("/dev/urandom")?;
    ensure(
        reference.file_type().is_char_device()
            && u32::from_ne_bytes(buf[..4].try_into()?) & 3 == 1
            && buf[176..].starts_with(b"/dev/urandom\0")
            && u64::from(u32::from_ne_bytes(buf[24..28].try_into()?)) == reference.dev()
            && u64::from_ne_bytes(buf[32..40].try_into()?) == reference.ino()
            && u64::from(u32::from_ne_bytes(buf[140..144].try_into()?)) == reference.rdev(),
        "unexpected relay file or access mode",
    )
}

pub(super) fn check_handles(release: &Release, role: &str, pid: u32) -> Result<Value> {
    let rows = descriptors(pid)?;
    let mut table = Vec::with_capacity(rows.len());
    for &[number, kind] in &rows {
        let class = if role == "relay" && kind == 1 && number > 2 {
            read_only_entropy(pid, number)?;
            1u64 << 32
        } else {
            u64::from(kind)
        };
        table.push([u64::from(number), class]);
    }
    ensure(rows == descriptors(pid)?, "descriptor inventory changed")?;
    let sample = json!([role, table]);
    ensure(
        process::owner_query(release, "--l1-owner-handles", &sample)? == true,
        "unexpected handle during owner handoff",
    )?;
    Ok(sample)
}

pub(super) fn parent() -> Result<u32> {
    // SAFETY: getppid returns the current process's parent.
    let pid = unsafe { getppid() };
    ensure(pid > 1, "orphaned service")?;
    Ok(pid as u32)
}

fn query(pid: i32, op: &str, target: Option<&Path>) -> Result<i32> {
    let name = CString::new(op)?;
    let op = if op.is_empty() {
        std::ptr::null()
    } else {
        name.as_ptr()
    };
    // SAFETY: filter 0 takes no parameters. SANDBOX_FILTER_PATH (1) takes
    // the live NUL-terminated string in the second arm.
    Ok(match target {
        None => unsafe { sandbox_check(pid, op, 0) },
        Some(p) => {
            let s = CString::new(p.as_os_str().as_bytes())?;
            unsafe { sandbox_check(pid, op, 1, s.as_ptr()) }
        }
    })
}

pub(super) fn child(pid: u32, parent: u32) -> Result<()> {
    let mut info = [0u32; 16];
    // SAFETY: Darwin PROC_PIDT_SHORTBSDINFO is 64 bytes.
    let len = unsafe { proc_pidinfo(pid as i32, 13, 0, info.as_mut_ptr().cast(), 64) };
    ensure(
        len == 64 && info[0] == pid && info[1] == parent && info[3] != 5,
        "peer exited or has the wrong parent",
    )
}

pub(in crate::deployment) fn confined_image(
    pid: u32,
    exe: &Path,
    gui: bool,
    controls: &[&Path],
) -> Result<()> {
    let pid = i32::try_from(pid)?;
    let until = Instant::now() + Duration::from_secs(4);
    loop {
        let mut buf = [0u8; 4096];
        // SAFETY: proc_pidpath writes at most the length of the array.
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr(), 4096) };
        if n > 0 && buf.get(..n as usize) == Some(exe.as_os_str().as_bytes()) {
            break;
        }
        ensure(Instant::now() < until, "missing measured process image")?;
        std::thread::sleep(Duration::from_millis(5));
    }
    ensure(
        query(pid, "", None)? == 1
            && query(pid, "network-bind", None)? == 1
            && query(pid, "file-read-data", Some(exe))? == 0,
        "missing live confinement evidence",
    )?;
    if gui {
        ensure(
            query(pid, "process-exec*", Some(Path::new("/bin/sh")))? == 1
                && query(pid, "process-exec*", Some(Path::new("/usr/bin/true")))? == 1,
            "GUI executable escape",
        )?;
    } else {
        ensure(
            query(pid, "process-fork", None)? == 1,
            "unexpected process authority",
        )?;
    }
    for p in controls {
        ensure(
            query(pid, "file-read-data", Some(p))? == 1
                && query(pid, "file-write-data", Some(p))? == 1,
            "unconfined resource",
        )?;
    }
    Ok(())
}

pub(super) struct Install<'a> {
    pub release: &'a Release,
    pub directory: PathBuf,
    pub pin: String,
    pub deploy: String,
    pub tools: String,
    pub deps: String,
    pub domain: String,
    cert: Value,
    pub manifest: Value,
    pub launcher: Option<tools::Launcher>,
}

impl<'a> Install<'a> {
    pub fn load(release: &'a Release, flags: &mut Flags<'_>) -> Result<Self> {
        let directory = files::existing(Path::new(flags.take("--installation")?))?;
        let pin = flags.take("--expect-install")?.to_owned();
        let domain = flags.take("--domain")?.to_owned();
        ensure(
            matches!(domain.as_str(), "local" | "split-volume"),
            "unsupported deployment, no fallback",
        )?;
        let dir = files::lock(&directory)?;
        let bytes = files::read(&directory.join("installation.json"), 1024 * 1024)?;
        ensure(
            valid_hash(&pin) && sha256_hex(&bytes) == pin,
            "changed installation",
        )?;
        let cert: Value = decode(&bytes)?;
        let observed: Value = decode(flags.take("--measurements")?.as_bytes())?;
        let contract: Value = decode(CONTRACT)?;
        let roots = String::from_utf8(files::read(
            &release.root.join("proofs/roots.txt"),
            1024 * 1024,
        )?)?;
        let theorems: std::collections::BTreeSet<_> = roots.lines().collect();
        ensure(
            contract["claims"].as_object().is_some_and(|c| c.len() == 6)
                && contract["domains"] == json!(["local", "split-volume"])
                && contract["externalEgress"] == json!([]),
            "unsupported owner contract",
        )?;
        for stage in 17..=22 {
            let claim = &contract["claims"][format!("L1.{stage}")];
            for group in ["roots", "premises", "evidence"] {
                let rows = claim[group].as_array().ok_or("missing claim evidence")?;
                ensure(!rows.is_empty(), "empty contract")?;
                for v in rows {
                    let text = string(v)?;
                    ensure(
                        !text.is_empty()
                            && (group != "roots"
                                || theorems.contains(
                                    format!("AgentGuard.L1.Runtime.Owner.{text}").as_str(),
                                )),
                        "unverified owner claim",
                    )?;
                }
            }
        }
        ensure(
            cert["schema"] == "AgentCode/L1.16/managed/1"
                && cert["root"] == json!(files::identity(&dir)?)
                && cert["options"]["build"] == release.pin
                && cert["options"]["release"] == json!(release.root)
                && cert["source"]["l1_managed/owner-layout.json"] == sha256_hex(LAYOUT)
                && cert["source"]["l1_managed/owner-contract.json"] == sha256_hex(CONTRACT)
                && cert["source"]["l1_managed/owner-bootstrap.sb"] == sha256_hex(BOOTSTRAP)
                && cert["source"]["l1_managed/owner-service.sb"] == sha256_hex(SERVICE.as_bytes())
                && cert["pins"].as_array().is_some_and(|p| p.len() == 15)
                && observed.as_array().is_some_and(|p| p.len() == 15),
            "incomplete owner installation",
        )?;
        let layout: Value = decode(LAYOUT)?;
        let checked = super::super::topology::verify_plan_bytes(LAYOUT)?;
        ensure(
            checked["confined"] == true && checked["violations"] == json!({}),
            "authority graph is open",
        )?;
        let mut expected = cert["pins"].clone();
        expected[11] = cert["source"]["l1_managed/owner-layout.json"].clone();
        ensure(
            observed[0] == POLICY
                && observed[1] == release.pin
                && observed[2] == digest(&cert["source"])?
                && observed[3] == release.approved["supervisor"]
                && observed[4] == release.approved["kernel"]
                && observed[11] == sha256_hex(LAYOUT)
                && observed[12] == cert["toolchain"],
            "inconsistent deployment measurement",
        )?;
        let check = json!([expected, observed, layout]);
        ensure(
            process::owner_query(release, "--l1-owner-inventory", &check)? == true,
            "Lean refused deployment",
        )?;
        let tools = string(&cert["toolchain"])?.to_owned();
        let deps = string(&cert["dependencies"])?.to_owned();
        ensure(
            valid_hash(&tools) && valid_hash(&deps),
            "missing tool or dependency binding",
        )?;
        let manifest = json!({"schema":"agentcode/l1-owner-evidence/1","domain":domain,
            "contract":contract,"contractSha256":sha256_hex(CONTRACT),"install":pin,
            "pins":observed,"graph":layout,"policy":POLICY,"build":release.pin,
            "proofs":release.proofs,"runtime":release.runtime,"program":sha256_hex(include_bytes!("program.rs")),
            "service":sha256_hex(SERVICE.as_bytes()), "launcher":sha256_hex(include_bytes!("tool_ops.rs")),
            "localOnly":true,"independentIdentity":false,"hostTrusted":true});
        let deploy = digest(&manifest)?;
        let trusted = Self {
            release,
            directory,
            pin,
            deploy,
            tools,
            deps,
            domain,
            cert,
            manifest,
            launcher: None,
        };
        ensure(
            trusted.path("sandbox")? == Path::new("/usr/bin/sandbox-exec")
                && trusted.path("git")? == release.git
                && trusted.path("python")? == release.python,
            "wrong host dependencies",
        )?;
        trusted.image("sandbox")?;
        Ok(trusted)
    }

    pub fn path(&self, name: &str) -> Result<&Path> {
        let path = Path::new(string(&self.cert["paths"][name])?);
        ensure(
            path.is_absolute() && files::existing(path)? == path,
            "invalid host image",
        )?;
        Ok(path)
    }

    pub fn image(&self, name: &str) -> Result<Image> {
        let image = Image::open(self.path(name)?)?;
        ensure(
            self.cert["components"][name] == image.digest(),
            "changed host program",
        )?;
        Ok(image)
    }

    pub fn bind(&self, name: &str, pid: u32, gui: bool, paths: &[&Path]) -> Result<()> {
        let image = self.image(name)?;
        confined_image(pid, image.path(), gui, paths)?;
        image.bind(pid)?;
        Ok(())
    }
}

/// The PID is held by the launcher's unreaped Child. On Darwin a
/// completed process loses its task before waitpid consumes its status.
/// None is NOT success. Only the matching child status can close the run.
pub(super) fn limit_resident(pid: u32, mib: u64) -> Result<Option<()>> {
    let mut info = [0u64; 12];
    // SAFETY: Darwin PROC_PIDTASKINFO has six 64-bit and twelve 32-bit fields.
    let len = unsafe { proc_pidinfo(pid as i32, 4, 0, info.as_mut_ptr().cast(), 96) };
    if len == 0 && std::io::Error::last_os_error().raw_os_error() == Some(3) {
        // Darwin ESRCH
        return Ok(None);
    }
    ensure(
        len == 96 && info[1] <= mib * 1024 * 1024,
        "unavailable or excessive resident set",
    )?;
    Ok(Some(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    #[test]
    fn service_can_append_but_cannot_reopen_or_unlink() {
        const KEY: &str = "AGENTCODE_TEST_SERVICE_SANDBOX";
        if std::env::var_os(KEY).is_none() {
            let folder = PathBuf::from("/private/tmp")
                .join(format!("owner-seatbelt-{}", files::nonce().unwrap()));
            files::create_dir(&folder).unwrap();
            let out=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","deployment::owner::platform::tests::service_can_append_but_cannot_reopen_or_unlink","--nocapture"])
                .env(KEY,&folder).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("service isolation checked"),
                "{text}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::remove_dir_all(folder).unwrap();
            return;
        }
        let folder = PathBuf::from(std::env::var_os(KEY).unwrap());
        let pages = folder.join("pages");
        let slots = folder.join("slots");
        files::create_dir(&pages).unwrap();
        files::create_dir(&slots).unwrap();
        let other = folder.join("private");
        files::fresh_file(&other, b"test").unwrap();
        let dummy = folder.join("unused");
        let v = register::Dir::own(pages.clone()).unwrap();
        let w = register::Dir::own(slots.clone()).unwrap();
        let mut params = vec![("PAGES", pages.as_path()), ("SLOTS", slots.as_path())];
        for name in [
            "HOST", "KERNEL", "PARENT", "PEER", "CODEX", "MODEL", "PY", "CLANG", "LAUNCH", "CANARY",
        ] {
            params.push((name, dummy.as_path()));
        }
        apply_service(&params).unwrap();
        let pid = i32::try_from(std::process::id()).unwrap();
        let denied = |e: std::io::Error| assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        for (dir, k) in [(&v, "a".repeat(64)), (&w, register::slot(1))] {
            dir.put(&k, b"selected").unwrap();
            let p = dir.path.join(&k);
            assert_eq!(query(pid, "file-write-data", Some(&p)).unwrap(), 1);
            assert_eq!(query(pid, "file-write-unlink", Some(&p)).unwrap(), 1);
            denied(std::fs::File::options().write(true).open(&p).unwrap_err());
            denied(std::fs::remove_file(&p).unwrap_err());
            denied(
                std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                    .unwrap_err(),
            );
            assert!(dir.put(&k, b"replacement").is_err());
            assert_eq!(dir.read(&k, 32).unwrap(), b"selected");
            for bad in ["origin", "publication", "tmp-abc", "slot-00", "another"] {
                denied(std::fs::File::create_new(dir.path.join(bad)).unwrap_err());
            }
        }
        assert_eq!(
            query(pid, "file-write-create", Some(&slots.join("publication"))).unwrap(),
            1
        );
        denied(std::fs::File::open(&other).unwrap_err());
        denied(std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap_err());
        denied(
            std::process::Command::new("/usr/bin/true")
                .status()
                .unwrap_err(),
        );
        println!("service isolation checked");
    }

    #[test]
    fn only_a_read_only_random_device_is_classified_as_entropy() {
        let pid = std::process::id();
        let random = std::fs::File::open("/dev/urandom").unwrap();
        let other = std::fs::File::open("/dev/null").unwrap();
        let pipe = std::os::unix::net::UnixStream::pair().unwrap();
        let file = std::fs::File::open("Cargo.toml").unwrap();
        read_only_entropy(pid, random.as_raw_fd() as u32).unwrap();
        for fd in [other.as_raw_fd(), pipe.0.as_raw_fd(), file.as_raw_fd()] {
            assert!(read_only_entropy(pid, fd as u32).is_err());
        }
    }
}

pub(super) const SERVICE: &str = include_str!("../../../../scripts/l1_managed/owner-service.sb");

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        params: *const *const c_char,
        error: *mut *mut c_char,
    ) -> i32;
    fn sandbox_free_error(error: *mut c_char);
}

fn apply_service(params: &[(&str, &Path)]) -> Result<()> {
    let mut args = Vec::new();
    for &(name, path) in params {
        args.push(CString::new(name)?);
        args.push(CString::new(path.as_os_str().as_bytes())?);
    }
    // SBPL does not support a counted repeat. Expand only this fixed
    // literal. Metadata rules refer to parameters, never to path text.
    let mut content = SERVICE.replace("@HEX64@", &"[a-f0-9]".repeat(64));
    let ancestors: std::collections::BTreeSet<_> = params
        .iter()
        .flat_map(|(_, p)| p.ancestors().skip(1))
        .collect();
    ensure(ancestors.len() <= 256, "excessive parameter depth")?;
    for (i, p) in ancestors.into_iter().enumerate() {
        let name = format!("DIR{i}");
        content.push_str(&format!(
            "(allow file-read-metadata (literal (param \"{name}\")))\n"
        ));
        args.push(CString::new(name)?);
        args.push(CString::new(p.as_os_str().as_bytes())?);
    }
    let mut ptrs: Vec<_> = args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let profile = CString::new(content)?;
    let mut error = std::ptr::null_mut();
    // SAFETY: all parameter CStrings outlive the call. The pointer array
    // terminates with NULL. No string is interpolated into the profile.
    if unsafe { sandbox_init_with_parameters(profile.as_ptr(), 0, ptrs.as_ptr(), &mut error) } != 0
    {
        if !error.is_null() {
            // SAFETY: sandbox_init_with_parameters allocated this message.
            unsafe { sandbox_free_error(error) };
        }
        return Err("resource owner sandbox unavailable".into());
    }
    Ok(())
}

pub(super) fn immutable(owner: &Owner<'_>) -> Result<()> {
    let pid = i32::try_from(std::process::id())?;
    for path in [
        owner.store.volume.path.join(&owner.record.page),
        owner.store.volume.path.join("origin"),
        owner
            .store
            .witness
            .path
            .join(register::slot(owner.record.seq)),
    ] {
        ensure(
            query(pid, "file-write-data", Some(&path))? == 1
                && query(pid, "file-write-unlink", Some(&path))? == 1,
            "existing record remains writable",
        )?;
    }
    ensure(
        query(
            pid,
            "file-write-create",
            Some(&owner.store.witness.path.join("publication")),
        )? == 1,
        "service can create approvals",
    )?;
    Ok(())
}

pub(super) fn restrict(owner: &mut Owner<'_>, role: &str, canary: &Path) -> Result<()> {
    let inst = &owner.inst;
    let broker = tools::Launcher::start(inst)?;
    let (parent, peer, app, model) = match role {
        "adapter" => ("python_process", "python_process", "codex", "runner"),
        "sublime" => ("sublime", "plugin_host", "sublime", "sublime"),
        "vim" => ("vim", "vim", "vim", "vim"),
        _ => return Err("unavailable custody role".into()),
    };
    let socket = broker.socket();
    let kernel = inst.release.root.join("agent-guard-kernel");
    let params = [
        ("PAGES", owner.store.volume.path.as_path()),
        ("SLOTS", owner.store.witness.path.as_path()),
        ("HOST", inst.path("host_process")?),
        ("KERNEL", kernel.as_path()),
        ("PARENT", inst.path(parent)?),
        ("PEER", inst.path(peer)?),
        ("CODEX", inst.path(app)?),
        ("MODEL", inst.path(model)?),
        ("PY", inst.path("python_process")?),
        ("CLANG", inst.path("clangd")?),
        ("LAUNCH", socket.as_path()),
        ("CANARY", canary),
    ];
    apply_service(&params)?;
    let pid = i32::try_from(std::process::id())?;
    let forbidden = inst.directory.join("installation.json");
    ensure(
        query(pid, "", None)? == 1
            && query(pid, "network-bind", None)? == 1
            && query(pid, "process-fork", None)? == 1
            && query(pid, "process-exec*", Some(&inst.release.git))? == 1
            && query(pid, "file-read-data", Some(&kernel))? == 0
            && query(pid, "file-read-data", Some(&forbidden))? == 1
            && query(pid, "file-write-data", Some(&forbidden))? == 1
            && std::fs::File::open(&forbidden)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            && std::net::TcpListener::bind(("127.0.0.1", 0))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied),
        "resource owner did not surrender authority",
    )?;
    immutable(owner)?;
    owner.inst.launcher = Some(broker);
    Ok(())
}
