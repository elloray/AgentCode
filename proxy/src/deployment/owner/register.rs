//! A private immutable page store and a separately locked, append-only
//! witness. Only a new witness slot changes visibility. The same read path
//! is used on startup, after a lost reply and immediately before selection.
use super::*;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

// Darwin sys/fcntl.h and sys/stdio.h for the measured OS build.
const SAFE: i32 = 0x20000000 | 0x01000000 | 4; // NOFOLLOW_ANY, CLOEXEC, NONBLOCK
const CREATED: i32 = 1 | 0x200 | 0x800; // WRONLY, CREAT, EXCL
const RENAME_EXCL: u32 = 4;
unsafe extern "C" {
    fn openat(dir: i32, name: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn renameatx_np(
        a: i32,
        from: *const std::ffi::c_char,
        b: i32,
        to: *const std::ffi::c_char,
        flags: u32,
    ) -> i32;
}

pub(super) type Id = (u64, u64);
pub(super) struct Dir {
    pub path: PathBuf,
    file: File,
    id: Id,
}

fn leaf(name: &str) -> Result<CString> {
    ensure(
        !name.is_empty()
            && name.len() <= 90
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
        "invalid private slot",
    )?;
    Ok(CString::new(name)?)
}

impl Dir {
    pub fn own(path: PathBuf) -> Result<Self> {
        let file = files::lock(&path)?;
        let id = files::identity(&file)?;
        Ok(Self { path, file, id })
    }

    pub fn id(&self) -> Result<Id> {
        ensure(
            files::identity(&files::directory(&self.path)?)? == self.id
                && files::identity(&self.file)? == self.id
                && self.file.metadata()?.mode() & 0o077 == 0,
            "private directory changed",
        )?;
        Ok(self.id)
    }

    fn open(&self, key: &str, new: bool) -> Result<File> {
        let key = leaf(key)?;
        let flags = SAFE | if new { CREATED } else { 0 };
        // SAFETY: single validated, NUL-terminated component under a live
        // directory descriptor. Creation is exclusive, with owner-only access.
        let fd = unsafe { openat(self.file.as_raw_fd(), key.as_ptr(), flags, 0o400u32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returns an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub fn read(&self, key: &str, max: u64) -> Result<Vec<u8>> {
        let mut f = self.open(key, false)?;
        let info = f.metadata()?;
        ensure(
            info.is_file()
                && info.len() <= max
                && info.nlink() == 1
                && info.mode() & 0o7777 == 0o400
                && info.uid() == self.file.metadata()?.uid()
                && info.dev() == self.id.0,
            "private object is not sealed",
        )?;
        let mut data = Vec::new();
        Read::by_ref(&mut f).take(max + 1).read_to_end(&mut data)?;
        let now = self.open(key, false)?.metadata()?;
        ensure(
            now.nlink() == 1
                && info.ino() == now.ino()
                && info.dev() == now.dev()
                && info.ctime() == now.ctime()
                && info.ctime_nsec() == now.ctime_nsec()
                && data.len() as u64 == info.len()
                && now.len() == info.len(),
            "private object changed",
        )?;
        Ok(data)
    }

    pub fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        self.install(name, bytes, |_| {})
    }

    // Hooks are monomorphized to a no-op in the distribution. Tests kill a
    // separate process at each boundary, including the two sides of rename.
    fn install(&self, name: &str, bytes: &[u8], mut at: impl FnMut(&str)) -> Result<()> {
        self.id()?;
        let staging = format!("tmp-{}", files::nonce()?);
        let mut f = self.open(&staging, true)?;
        at("create");
        f.write_all(bytes)?;
        at("write");
        f.sync_all()?;
        drop(f);
        at("sync");
        ensure(
            self.read(&staging, bytes.len() as u64)? == bytes,
            "sealed readback mismatch",
        )?;
        let (from, to) = (leaf(&staging)?, leaf(name)?);
        let fd = self.file.as_raw_fd();
        at("readback");
        // SAFETY: same held directory on both sides. Darwin RENAME_EXCL
        // atomically refuses a previously installed target, even on a race.
        let rc = unsafe { renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), RENAME_EXCL) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        at("rename");
        self.file.sync_all()?;
        at("directory");
        ensure(
            self.read(name, bytes.len() as u64)? == bytes,
            "selected record differs",
        )?;
        self.id()?;
        at("visible");
        Ok(())
    }

    pub fn names(&self) -> Result<Vec<String>> {
        self.id()?;
        let mut names = vec![];
        for item in std::fs::read_dir(&self.path)? {
            let name = item?
                .file_name()
                .into_string()
                .map_err(|_| "invalid slot label")?;
            if !name.strip_prefix("tmp-").is_some_and(valid_hash) {
                names.push(name);
            }
            ensure(names.len() <= 1030, "witness capacity exceeded")?;
        }
        self.id()?;
        names.sort();
        Ok(names)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub seq: usize,
    pub previous: String,
    pub page: String,
    pub origin: String,
    pub parent: String,
}

pub(super) struct Register {
    pub volume: Dir,
    pub witness: Dir,
}

pub(super) fn slot(n: usize) -> String {
    format!("slot-{n:04}")
}

impl Register {
    pub fn bind(volume: PathBuf, witness: PathBuf) -> Result<Self> {
        let reg = Self {
            volume: Dir::own(volume)?,
            witness: Dir::own(witness)?,
        };
        ensure(
            reg.volume.id()? != reg.witness.id()?,
            "witness must be independent",
        )?;
        Ok(reg)
    }

    pub fn records(&self, origin: &str) -> Result<Vec<Record>> {
        let mut records: Vec<Record> = vec![];
        let mut names = self.witness.names()?;
        // A single use publication consumes the terminal head. The claim is
        // monotone and can only be installed after the last selection.
        names.retain(|n| n != "publication");
        ensure(
            !names.is_empty() && names.len() <= 1025,
            "missing witness or too many events",
        )?;
        let mut previous = ZERO.to_owned();
        let mut parent = ZERO.to_owned();
        for (i, key) in names.iter().enumerate() {
            ensure(*key == slot(i), "gap or unexpected authority record")?;
            let data = self.witness.read(key, 1024)?;
            let rec: Record = decode(&data)?;
            ensure(
                rec.seq == i
                    && rec.previous == previous
                    && rec.parent == parent
                    && valid_hash(&rec.page)
                    && rec.origin == origin
                    && rec.page != previous
                    && serde_json::to_vec(&rec)? == data,
                "invalid witness chain",
            )?;
            previous = rec.page.clone();
            parent = sha256_hex(&data);
            records.push(rec);
        }
        Ok(records)
    }

    pub fn page(&self, head: &str) -> Result<Vec<u8>> {
        ensure(valid_hash(head), "invalid page key")?;
        let bytes = self.volume.read(head, MAX_PAGE)?;
        ensure(sha256_hex(&bytes) == head, "page binding mismatch")?;
        Ok(bytes)
    }

    pub fn stage(&self, bytes: &[u8]) -> Result<String> {
        ensure(bytes.len() as u64 <= MAX_PAGE, "sealed page too large")?;
        let hash = sha256_hex(bytes);
        // An identical orphan can be reused after a pre-selection crash.
        if !self.volume.path.join(&hash).try_exists()? {
            self.volume.put(&hash, bytes)?;
        }
        ensure(self.page(&hash)? == bytes, "incorrect staging page")?;
        self.volume.file.sync_all()?;
        Ok(hash)
    }

    pub fn select(
        &self,
        old: Option<&Record>,
        origin: &str,
        head: &str,
        bytes: &[u8],
    ) -> Result<Record> {
        self.select_at(old, origin, head, bytes, |_| {})
    }

    fn select_at(
        &self,
        old: Option<&Record>,
        origin: &str,
        head: &str,
        bytes: &[u8],
        at: impl FnMut(&str),
    ) -> Result<Record> {
        let (seq, previous, parent) = if let Some(old) = old {
            ensure(
                self.records(origin)?.last() == Some(old),
                "stale or forked checkpoint",
            )?;
            (old.seq + 1, old.page.clone(), digest(old)?)
        } else {
            ensure(
                self.witness.names()?.is_empty(),
                "genesis already installed",
            )?;
            (0, ZERO.into(), ZERO.into())
        };
        ensure(
            seq <= 1024 && previous != head && self.page(head)? == bytes,
            "stale selection or changed target",
        )?;
        let next = Record {
            seq,
            previous,
            page: head.to_owned(),
            origin: origin.to_owned(),
            parent,
        };
        self.witness
            .install(&slot(seq), &serde_json::to_vec(&next)?, at)?;
        ensure(
            self.records(origin)?.last() == Some(&next) && self.page(head)? == bytes,
            "unknown commit outcome",
        )?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::Barrier;

    fn scratch() -> PathBuf {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("owner-test-{}", files::nonce().unwrap()));
        files::create_dir(&root).unwrap();
        root
    }

    #[test]
    fn exclusive_even_without_a_cooperative_writer() {
        let path = scratch();
        let dir = Dir::own(path.clone()).unwrap();
        let barrier = Barrier::new(2);
        let outcomes = std::thread::scope(|s| {
            let race = |bytes: &'static [u8]| {
                dir.install("slot-0001", bytes, |p| {
                    if p == "readback" {
                        barrier.wait();
                    }
                })
                .is_ok()
            };
            let a = s.spawn(move || race(b"A"));
            let b = s.spawn(move || race(b"B"));
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_ne!(outcomes[0], outcomes[1]);
        assert_eq!(
            dir.read("slot-0001", 1).unwrap(),
            if outcomes[0] { b"A" } else { b"B" }
        );
        assert!(dir.put("slot-0001", b"C").is_err());
        assert!(Dir::own(path.clone()).is_err());
        drop(dir);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn readback_requires_private_unaliased_objects() {
        let path = scratch();
        let dir = Dir::own(path.clone()).unwrap();
        dir.put("good", b"data").unwrap();
        assert!(dir.put("../escape", b"data").is_err());
        assert!(dir.read("good", 3).is_err());
        std::os::unix::fs::symlink(path.join("good"), path.join("alias")).unwrap();
        assert!(dir.read("alias", 4).is_err());
        std::fs::hard_link(path.join("good"), path.join("second")).unwrap();
        assert!(dir.read("good", 4).is_err());
        drop(dir);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rejects_reused_or_substituted_selection() {
        let path = scratch();
        let (a, b) = (path.join("store"), path.join("authority"));
        files::create_dir(&a).unwrap();
        files::create_dir(&b).unwrap();
        let reg = Register::bind(a, b).unwrap();
        let origin = sha256_hex(b"origin");
        let p = reg.stage(b"old").unwrap();
        let old = reg.select(None, &origin, &p, b"old").unwrap();
        let a = reg.stage(b"left").unwrap();
        let b = reg.stage(b"right").unwrap();
        assert!(reg.select(Some(&old), &origin, &a, b"right").is_err());
        let installed = reg.select(Some(&old), &origin, &a, b"left").unwrap();
        assert!(reg.select(Some(&old), &origin, &b, b"right").is_err());
        assert_eq!(reg.records(&origin).unwrap().last(), Some(&installed));
        assert!(reg.records(&sha256_hex(b"other")).is_err());
        drop(reg);
        std::fs::remove_dir_all(path).unwrap();
    }

    // Only the test binary has the artificial exit mechanism.
    #[test]
    fn child_terminates_at_selected_boundary() {
        let Some(root) = std::env::var_os("OWNER_CRASH_FIXTURE") else {
            return;
        };
        let at = std::env::var("OWNER_CRASH_BOUNDARY").unwrap();
        let path = PathBuf::from(root);
        let reg = Register::bind(path.join("data"), path.join("authority")).unwrap();
        let bytes = b"successor";
        let id = sha256_hex(bytes);
        let origin = sha256_hex(b"origin");
        let initial = reg.records(&origin).unwrap().pop().unwrap();
        let boundary = |which: &str, phase: &str| {
            if format!("{which}-{phase}") == at {
                std::process::exit(73)
            }
        };
        reg.volume
            .install(&id, bytes, |p| boundary("page", p))
            .unwrap();
        reg.select_at(Some(&initial), &origin, &id, bytes, |p| boundary("slot", p))
            .unwrap();
        if at == "before-reply" {
            std::process::exit(73);
        }
        // Use the real bounded, newline-framed reply on a captured pipe.
        super::super::channel::send(&mut std::io::stdout(), "owner-ack-once").unwrap();
        if at == "after-reply" {
            std::process::exit(73);
        }
        panic!("no exit reached")
    }

    #[test]
    fn abrupt_exit_at_each_persistence_and_reply_boundary() {
        let phases = [
            "create",
            "write",
            "sync",
            "readback",
            "rename",
            "directory",
            "visible",
        ];
        let mut cuts: Vec<_> = ["page", "slot"]
            .iter()
            .flat_map(|which| phases.iter().map(move |p| format!("{which}-{p}")))
            .collect();
        cuts.extend(["before-reply".into(), "after-reply".into()]);
        for (i, cut) in cuts.iter().enumerate() {
            let root = scratch();
            let (a, b) = (root.join("data"), root.join("authority"));
            files::create_dir(&a).unwrap();
            files::create_dir(&b).unwrap();
            let origin = sha256_hex(b"origin");
            let initial = {
                let reg = Register::bind(a.clone(), b.clone()).unwrap();
                let id = reg.stage(b"initial").unwrap();
                reg.select(None, &origin, &id, b"initial").unwrap()
            };
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "--nocapture",
                    "deployment::owner::register::tests::child_terminates_at_selected_boundary",
                ])
                .env("OWNER_CRASH_FIXTURE", &root)
                .env("OWNER_CRASH_BOUNDARY", cut)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(73), "{cut}");
            let reg = Register::bind(a, b).unwrap();
            let records = reg.records(&origin).unwrap();
            let selected = i >= 11;
            assert_eq!(records.len(), if selected { 2 } else { 1 }, "{cut}");
            assert_eq!(records[0], initial);
            let pin = records.last().unwrap().page.clone();
            let want: &[u8] = if selected { b"successor" } else { b"initial" };
            assert_eq!(reg.page(&pin).unwrap(), want, "{cut}");
            assert_eq!(
                String::from_utf8(out.stdout)
                    .unwrap()
                    .matches("owner-ack-once\n")
                    .count(),
                usize::from(cut == "after-reply")
            );
            if selected {
                let later = reg.stage(b"fork").unwrap();
                assert!(
                    reg.select(Some(&initial), &origin, &later, b"fork")
                        .is_err()
                );
                assert_eq!(reg.records(&origin).unwrap(), records);
            }
            drop(reg);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
