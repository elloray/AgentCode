//! The source tree is an import, never a live execution directory. Only
//! exact allowlisted UTF-8 objects in a fresh private volume are writable.
use super::{Result, ensure, schema::*};
use crate::audit::sha256_hex;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

// From Darwin <sys/fcntl.h>. The OS builds for this module are pinned.
const O_NOFOLLOW_ANY: i32 = 0x20000000;
const O_NONBLOCK: i32 = 4;
const O_DIRECTORY: i32 = 0x00100000;

pub(super) fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(sha256_hex(&bytes))
}

pub(super) fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_ANY | O_NONBLOCK)
        .open(path)?;
    let stat = file.metadata()?;
    ensure(
        stat.is_file() && stat.nlink() == 1 && stat.len() <= max,
        "expected a bounded regular file without links",
    )?;
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take(max + 1)
        .read_to_end(&mut data)?;
    let after = path.symlink_metadata()?;
    ensure(
        stat.len() == data.len() as u64
            && stat.dev() == after.dev()
            && stat.ino() == after.ino()
            && stat.ctime() == after.ctime()
            && stat.ctime_nsec() == after.ctime_nsec()
            && after.nlink() == 1,
        "object changed while reading",
    )?;
    Ok(data)
}

pub(super) fn existing(path: &Path) -> Result<PathBuf> {
    ensure(
        !path.symlink_metadata()?.is_symlink(),
        "symbolic link at pinned path",
    )?;
    Ok(path.canonicalize()?)
}

pub(super) fn target(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or("missing directory name")?;
    let parent = std::path::absolute(path)?
        .parent()
        .ok_or("missing parent")?
        .canonicalize()?;
    let path = parent.join(name);
    ensure(
        path.symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "destination must be new",
    )?;
    Ok(path)
}

pub(super) fn separate(a: &Path, b: &Path) -> Result<()> {
    ensure(
        !a.starts_with(b) && !b.starts_with(a),
        "trusted directories must be disjoint",
    )
}

pub(super) fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_ANY | O_DIRECTORY)
        .open(path)?)
}

pub(super) fn create_dir(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    directory(path.parent().ok_or("missing parent")?)?.sync_all()?;
    Ok(())
}

pub(super) fn fresh_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_ANY)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    directory(path.parent().ok_or("missing parent")?)?.sync_all()?;
    Ok(())
}

// The caller holds both directory locks. No rename is allowed without
// comparing the complete expected prior byte string, including the anchor.
pub(super) fn replace(path: &Path, old: &[u8], new: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("missing parent")?;
    let temp = parent.join(format!(".stage-{}", nonce()?));
    fresh_file(&temp, new)?;
    ensure(
        read(path, old.len() as u64)? == old,
        "compare-and-replace mismatch",
    )?;
    fs::rename(&temp, path)?;
    directory(parent)?.sync_all()?;
    ensure(read(path, new.len() as u64)? == new, "post-rename mismatch")
}

pub(super) fn lock(path: &Path) -> Result<File> {
    let file = directory(path)?;
    let stat = file.metadata()?;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no arguments or side effects.
    ensure(
        stat.mode() & 0o077 == 0 && stat.uid() == unsafe { geteuid() },
        "directory must be private and operator-owned",
    )?;
    file.try_lock()
        .map_err(|_| "another supervisor owns the resource lock")?;
    Ok(file)
}

pub(super) fn identity(dir: &File) -> Result<(u64, u64)> {
    let meta = dir.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn import(root: &Path, config: Config) -> Result<Setup> {
    config.validate()?;
    ensure(
        sha256_hex(&read(&root.join("AGENT-PROTOCOL.md"), MAX_FRAME)?) == POLICY,
        "workspace policy differs from the reviewed policy",
    )?;
    let mut objects = Vec::new();
    let mut total = 0usize;
    for key in config.files {
        let path = root.join(&key);
        let bytes = read(&path, MAX_TEXT as u64)?;
        ensure(path.canonicalize()? == path, "noncanonical object spelling")?;
        total += bytes.len();
        ensure(total <= MAX_FRAME as usize, "initial volume too large")?;
        let text = String::from_utf8(bytes).map_err(|_| "expected UTF-8 text")?;
        validate_text(&text)?;
        if let Some(check) = config.checks.iter().find(|c| c.key == key) {
            ensure(
                !protected(&key) || check.expected == text,
                "a test would require changing a protected file",
            )?;
        }
        objects.push(Object {
            key,
            version: 0,
            text,
        });
    }
    Ok(Setup {
        epoch: nonce()?,
        files: objects,
        checks: config.checks,
        artifact: config.artifact,
        branches: config.branches,
        hosts: config.hosts,
    })
}

pub(super) fn materialize(root: &Path, objects: &[Object]) -> Result<()> {
    create_dir(root)?;
    for o in objects {
        validate_key(&o.key)?;
        let dest = root.join(&o.key);
        let mut path = root.to_path_buf();
        let parent = Path::new(&o.key).parent().ok_or("bad key")?;
        for component in parent.iter() {
            path.push(component);
            if !path.try_exists()? {
                create_dir(&path)?;
            }
            directory(&path)?;
        }
        fresh_file(&dest, o.text.as_bytes())?;
    }
    ensure(observe(root, objects)? == objects, "materialization failed")
}

fn walk(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut u64,
    inventory: Option<&[Object]>,
) -> Result<()> {
    directory(dir)?;
    ensure(
        dir.strip_prefix(root)?.components().count() <= 16,
        "excessive tree depth",
    )?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let key = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("non-UTF8 key")?
            .to_owned();
        if entry.file_type()?.is_dir() {
            if let Some(keys) = inventory {
                let prefix = format!("{key}/");
                ensure(
                    keys.iter().any(|o| o.key.starts_with(&prefix)),
                    "unlisted directory",
                )?;
            }
            walk(root, &path, files, total, inventory)?;
        } else {
            ensure(
                entry.file_type()?.is_file() && files.len() < 2048,
                "unexpected volume entry",
            )?;
            if let Some(keys) = inventory {
                ensure(keys.iter().any(|o| o.key == key), "unlisted file")?;
            }
            let data = read(
                &path,
                if inventory.is_some() {
                    MAX_TEXT as u64
                } else {
                    MAX_WIRE
                },
            )?;
            *total += data.len() as u64;
            ensure(*total <= 32 * 1024 * 1024, "volume is too large")?;
            files.insert(key, data);
        }
    }
    Ok(())
}

pub(super) fn tree_hash(root: &Path) -> Result<String> {
    let mut objects = BTreeMap::new();
    walk(root, root, &mut objects, &mut 0, None)?;
    let map: BTreeMap<_, _> = objects
        .into_iter()
        .map(|(k, v)| (k, sha256_hex(&v)))
        .collect();
    digest(&map)
}

// Versions are logical counters from the authenticated history. Every text
// field below comes from a new OS read, never from that history.
pub(super) fn observe(root: &Path, expected: &[Object]) -> Result<Vec<Object>> {
    let mut objects = BTreeMap::new();
    walk(root, root, &mut objects, &mut 0, Some(expected))?;
    ensure(objects.len() == expected.len(), "volume inventory changed")?;
    expected
        .iter()
        .map(|o| {
            let bytes = objects.remove(&o.key).ok_or("missing volume object")?;
            let text = String::from_utf8(bytes).map_err(|_| "invalid volume text")?;
            validate_text(&text)?;
            Ok(Object {
                key: o.key.clone(),
                version: o.version,
                text,
            })
        })
        .collect()
}
