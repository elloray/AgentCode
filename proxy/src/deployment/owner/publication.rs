//! Single-use local publication. The grant is retained at the witness
//! before exactly one conditional update. A lost result has only a query.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const REF: &str = "refs/heads/main";
const PROFILE: &str = include_str!("../../../../scripts/l1_managed/owner-git.sb");

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

struct Receiver<'a> {
    root: register::Dir,
    repo: PathBuf,
    git: &'a Path,
}
impl Receiver<'_> {
    fn git(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let libs = self
            .git
            .ancestors()
            .nth(2)
            .ok_or("invalid Git runtime")?
            .join("lib");
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.env_clear()
            .current_dir(&self.repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "Local L1 owner")
            .env("GIT_COMMITTER_NAME", "Local L1 owner")
            .env("GIT_AUTHOR_EMAIL", "local@owner.invalid")
            .env("GIT_COMMITTER_EMAIL", "local@owner.invalid")
            .env("TZ", "UTC");
        for (k, v) in [
            ("GIT", self.git),
            ("REPO", self.repo.as_path()),
            ("LIBS", libs.as_path()),
        ] {
            cmd.arg("-D").arg(format!("{k}={}", v.display()));
        }
        // Git resolves the bare repository one ancestor at a time. Grant
        // metadata on these directories only. No path is profile source.
        let mut profile = PROFILE.to_owned();
        for (i, p) in self.repo.ancestors().skip(1).enumerate() {
            ensure(i < 64, "receiver path too deep")?;
            cmd.arg("-D").arg(format!("PARENT{i}={}", p.display()));
            profile.push_str(&format!(
                "\n(allow file-read-metadata (literal (param \"PARENT{i}\")))"
            ));
        }
        let mut child = cmd
            .args(["-p", &profile])
            .arg(self.git)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "gc.auto=0",
                "-c",
                "core.fsync=all",
                "--git-dir",
            ])
            .arg(&self.repo)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .ok_or("Git input missing")?
            .write_all(input);
        let output = child.wait_with_output()?;
        sent?;
        ensure(
            output.status.success()
                && output.stderr.is_empty()
                && output.stdout.len() <= 1024 * 1024,
            "private local Git command failed",
        )?;
        Ok(output.stdout)
    }

    fn oid(&self, args: &[&str], input: &[u8]) -> Result<String> {
        let id = String::from_utf8(self.git(args, input)?)?;
        let id = id.trim_end_matches('\n');
        ensure(valid_hash(id), "expected SHA-256 Git object")?;
        Ok(id.into())
    }

    fn scan(&self, path: &Path) -> Result<()> {
        for item in std::fs::read_dir(path)? {
            let item = item?;
            let path = item.path();
            let key = path
                .strip_prefix(&self.repo)?
                .to_str()
                .ok_or("invalid Git object name")?;
            let loose = key.strip_prefix("objects/").is_some_and(|s| {
                s.split_once('/').is_some_and(|(a, b)| {
                    a.len() == 2 && b.len() == 62 && valid_hash(&format!("{a}{b}"))
                })
            });
            if item.file_type()?.is_dir() {
                ensure(
                    matches!(
                        key,
                        "objects"
                            | "objects/info"
                            | "objects/pack"
                            | "refs"
                            | "refs/heads"
                            | "refs/tags"
                    ) || key
                        .strip_prefix("objects/")
                        .is_some_and(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit())),
                    "unapproved Git directory",
                )?;
                self.scan(&path)?;
            } else {
                ensure(
                    item.file_type()?.is_file()
                        && (matches!(key, "HEAD" | "config" | REF) || loose),
                    "unapproved Git file",
                )?;
                files::read(&path, 1024 * 1024)?;
            }
        }
        Ok(())
    }

    fn inspect(&self) -> Result<(String, String)> {
        self.scan(&self.repo)?;
        ensure(
            files::read(&self.repo.join("HEAD"), 64)? == b"ref: refs/heads/main\n",
            "unrecognized receiver",
        )?;
        let id = digest(&(
            self.root.id()?,
            files::identity(&files::directory(&self.repo)?)?,
            &self.repo,
            sha256_hex(&files::read(&self.repo.join("config"), 8192)?),
        ))?;
        let content = String::from_utf8(files::read(&self.repo.join(REF), 65)?)?;
        let name = content.strip_suffix('\n').ok_or("invalid local ref")?;
        ensure(valid_hash(name), "invalid local reference")?;
        Ok((id, name.to_owned()))
    }

    fn tree(&self, objects: &[Object], prefix: &str) -> Result<String> {
        let mut rows = vec![];
        let mut dirs = BTreeSet::new();
        for o in objects {
            if o.text == VACANT {
                continue;
            }
            if let Some(name) = o.key.strip_prefix(prefix) {
                if let Some((dir, _)) = name.split_once('/') {
                    dirs.insert(dir);
                } else {
                    let id = self.oid(
                        &["hash-object", "--no-filters", "-w", "--stdin"],
                        o.text.as_bytes(),
                    )?;
                    rows.extend(format!("100644 blob {id}\t{name}\0").as_bytes());
                }
            }
        }
        for dir in dirs {
            let id = self.tree(objects, &format!("{prefix}{dir}/"))?;
            rows.extend(format!("040000 tree {id}\t{dir}\0").as_bytes());
        }
        self.oid(&["mktree", "-z"], &rows)
    }

    fn verify(&self, owner: &Owner<'_>, c: &Value) -> Result<String> {
        let (repository, current) = self.inspect()?;
        ensure(
            c[0] == repository
                && c[1] == REF
                && c[6] == POLICY
                && c[7] == owner.inst.pin
                && c[8] == owner.record.page
                && c[9] == owner.head.passed.as_ref().ok_or("missing test")?.0
                && c[10] == owner.inst.deploy
                && c[14] == json!(owner.head.objects)
                && [2usize, 3, 4, 11]
                    .iter()
                    .all(|&i| c[i].as_str().is_some_and(valid_hash)),
            "wrong approved receiver or snapshot",
        )?;
        let commit = string(&c[3])?;
        let old = string(&c[2])?;
        let tree = string(&c[4])?;
        let raw = String::from_utf8(self.git(&["cat-file", "commit", commit], &[])?)?;
        let (headers, body) = raw.split_once("\n\n").ok_or("invalid commit")?;
        ensure(
            headers.starts_with(&format!("tree {tree}\nparent {old}\n"))
                && headers.lines().filter(|l| l.starts_with("parent ")).count() == 1
                && body == message(&owner.record.page, string(&c[11])?)
                && c[5] == json!([old]),
            "changed Git candidate",
        )?;
        let listing = self.git(&["ls-tree", "-r", "-z", tree], &[])?;
        let mut observed = BTreeMap::new();
        for row in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let (mode, key) = std::str::from_utf8(row)?
                .split_once('\t')
                .ok_or("invalid tree")?;
            let id = mode
                .strip_prefix("100644 blob ")
                .ok_or("unexpected tree entry")?;
            ensure(
                valid_hash(id)
                    && observed
                        .insert(key, self.git(&["cat-file", "blob", id], &[])?)
                        .is_none(),
                "invalid published object",
            )?;
        }
        let expected: BTreeMap<_, _> = owner
            .head
            .objects
            .iter()
            .filter(|o| o.text != VACANT)
            .map(|o| (o.key.as_str(), o.text.as_bytes().to_vec()))
            .collect();
        ensure(observed == expected, "tree differs from the tested objects")?;
        Ok(current)
    }

    fn prepare(&self, owner: &Owner<'_>, ttl: u64) -> Result<Value> {
        ensure((1..=3600).contains(&ttl), "approval lifetime out of range")?;
        files::create_dir(&self.repo)?;
        self.git(
            &[
                "init",
                "-q",
                "--bare",
                "--template=",
                "--object-format=sha256",
                "--initial-branch=main",
            ],
            &[],
        )?;
        let empty = self.oid(&["mktree"], &[])?;
        let base = self.oid(&["commit-tree", &empty], b"Empty local L1 receiver\n")?;
        self.git(&["update-ref", "--no-deref", REF, &base, ZERO], &[])?;
        let tree = self.tree(&owner.head.objects, "")?;
        let nonce = files::nonce()?;
        let commit = self.oid(
            &["commit-tree", &tree, "-p", &base],
            message(&owner.record.page, &nonce).as_bytes(),
        )?;
        let issued = now()?;
        let (identity, old) = self.inspect()?;
        let run = &owner.head.passed.as_ref().ok_or("missing project run")?.0;
        let c = json!([
            identity,
            REF,
            old,
            commit,
            tree,
            [base],
            POLICY,
            owner.inst.pin,
            owner.record.page,
            run,
            owner.inst.deploy,
            nonce,
            issued,
            issued + ttl,
            owner.head.objects
        ]);
        ensure(self.verify(owner, &c)? == base, "candidate parent mismatch")?;
        let data = serde_json::to_vec(&c)?;
        self.root.put("candidate", &data)?;
        Ok(
            json!({"candidate":sha256_hex(&data),"old":base,"commit":commit,"tree":tree,
            "ref":REF,"expiry":issued+ttl,"local":true}),
        )
    }
}

fn message(head: &str, token: &str) -> String {
    format!("Tested L1 snapshot {head}\n\nOffer {token}\n")
}

pub(super) fn operate(owner: &Owner<'_>, op: &str, mut flags: Flags<'_>) -> Result<Value> {
    ensure(
        owner.head.stopped && owner.head.passed.is_some(),
        "publication needs a tested terminal snapshot",
    )?;
    let prepare = op == "owner-prepare";
    let query = op == "owner-reconcile";
    let path = Path::new(flags.take("--receiver")?);
    let path = if prepare {
        files::target(path)?
    } else {
        files::existing(path)?
    };
    for p in [
        &owner.store.volume.path,
        &owner.store.witness.path,
        &owner.inst.directory,
        &owner.inst.release.root,
    ] {
        files::separate(&path, p)?;
    }
    let used = owner
        .store
        .witness
        .names()?
        .iter()
        .any(|n| n == "publication");
    ensure(used == query, "missing claim or consumed approval")?;
    let ttl = if prepare {
        flags.take("--ttl")?.parse()?
    } else {
        0
    };
    let approval = if prepare {
        ""
    } else {
        flags.take("--candidate")?
    };
    flags.done()?;
    if prepare {
        files::create_dir(&path)?;
    }
    owner.inst.image("git")?;
    let recv = Receiver {
        repo: path.join("receiver.git"),
        root: register::Dir::own(path)?,
        git: &owner.inst.release.git,
    };
    let mut result = owner.summary();
    if prepare {
        result["local"] = recv.prepare(owner, ttl)?;
        return Ok(result);
    }
    let bytes = recv.root.read("candidate", MAX_PAGE)?;
    ensure(sha256_hex(&bytes) == approval, "wrong operator approval")?;
    let c: Value = decode(&bytes)?;
    let actual = recv.verify(owner, &c)?;
    let at = if query {
        let (claimed, head, at): (String, String, u64) =
            decode(&owner.store.witness.read("publication", 1024)?)?;
        ensure(
            claimed == approval && head == owner.record.page,
            "missing bound publication intent",
        )?;
        at
    } else {
        ensure(c[2] == actual, "local receiver advanced")?;
        now()?
    };
    if !query {
        let raw = std::str::from_utf8(&bytes)?;
        let grant =
            owner
                .inst
                .instruction(&json!(["publish", [owner.head, c, c, false, at], raw]))?;
        ensure(grant == json!(["publish", raw]), "publication refused")?;
        owner.current()?;
        owner.store.witness.put(
            "publication",
            &serde_json::to_vec(&(approval, &owner.record.page, at))?,
        )?;
        let t = now()?;
        ensure(
            t >= at && t < c[13].as_u64().ok_or("no expiry")?,
            "expired approval",
        )?;
        recv.git(
            &[
                "update-ref",
                "--no-deref",
                REF,
                string(&c[3])?,
                string(&c[2])?,
            ],
            &[],
        )?;
    }
    let current = recv.verify(owner, &c)?;
    ensure(
        // A stored claim is always consumed. This query has no
        // instruction output, even when confirming a lost receipt.
        process::owner_query(
            owner.inst.release,
            "--l1-owner-reconcile",
            &json!([[owner.head, c, c, true, at], current]),
        )? == true,
        "publication outcome unknown, query only",
    )?;
    result["local"] = json!({"commit":current,"candidate":approval,"ref":REF,"queried":query});
    Ok(result)
}
