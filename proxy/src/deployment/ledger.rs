//! One protected anchor per volume. The directory locks span bootstrap,
//! replay, dispatch, readback and publication. Replayed grants are compared
//! but never sent to any backend. Unacknowledged I/O cannot be retried.
pub(super) mod client;
mod transaction;

pub(super) use client::{parse_pid as parse_peer_pid, parse_timeout as parse_client_timeout};

use super::{
    Result, backend, ensure, files,
    process::{Kernel, Worker},
    release::Release,
    schema::*,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

const MAX_LEDGER: u64 = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    build: String,
    volume: (u64, u64),
    witness: (u64, u64),
    setup: Setup,
    git: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
enum ResultOf {
    Local,
    Tests { executed: u64, scope: String },
    Publication { commit: String, tree: String },
    Fetch { sha256: String },
}

impl ResultOf {
    fn test_count(&self) -> Option<u64> {
        match self {
            Self::Tests { executed, .. } => Some(*executed),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    parent: String,
    frame: Frame,
    receipt: ResultOf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    genesis: Genesis,
    records: Vec<Record>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
enum Anchor {
    Ready { head: String },
    Pending { parent: String, request: String },
    // The full receipt, physical readback and new ledger have all been
    // validated. Recovery of this phase never invokes the effect again.
    Confirmed { parent: String, head: String },
}

struct Roots {
    store: PathBuf,
    anchor: PathBuf,
    store_lock: File,
    anchor_lock: File,
}

impl Roots {
    fn open(store: PathBuf, anchor: PathBuf) -> Result<Self> {
        files::separate(&store, &anchor)?;
        let store_lock = files::lock(&store)?;
        let anchor_lock = files::lock(&anchor)?;
        ensure(
            files::identity(&store_lock)? != files::identity(&anchor_lock)?,
            "same resource and anchor",
        )?;
        Ok(Self {
            store,
            anchor,
            store_lock,
            anchor_lock,
        })
    }
    fn check(&self, genesis: &Genesis) -> Result<()> {
        ensure(
            files::identity(&self.store_lock)? == genesis.volume
                && files::identity(&self.anchor_lock)? == genesis.witness
                && files::identity(&files::directory(&self.store)?)? == genesis.volume
                && files::identity(&files::directory(&self.anchor)?)? == genesis.witness,
            "volume or anchor identity changed",
        )
    }
    fn head(&self) -> PathBuf {
        self.anchor.join("HEAD")
    }
    fn tape(&self) -> PathBuf {
        self.store.join("ledger.json")
    }
    fn live(&self) -> PathBuf {
        self.store.join("live")
    }
    fn git(&self) -> PathBuf {
        self.store.join("publication.git")
    }

    fn set(&self, from: Anchor, to: Anchor) -> Result<()> {
        files::replace(
            &self.head(),
            &serde_json::to_vec(&from)?,
            &serde_json::to_vec(&to)?,
        )
    }

    fn guest(&self, release: &Release, setup: &Setup) -> Result<Worker> {
        let config = self.git().join("config");
        let artifact = self.live().join(&setup.artifact);
        Worker::confine(
            release,
            &self.tape(),
            &self.head(),
            &artifact,
            (!setup.branches.is_empty()).then_some(config.as_path()),
        )
    }
}

#[derive(Default)]
struct Publications {
    tree: Option<String>,
    refs: BTreeMap<String, (String, Object)>,
}

impl Publications {
    fn validate(&self, roots: &Roots) -> Result<()> {
        if let Some(tree) = &self.tree {
            ensure(
                files::tree_hash(&roots.git())? == *tree,
                "private Git store diverged",
            )?;
        } else {
            ensure(!roots.git().try_exists()?, "unexpected publication store")?;
        }
        Ok(())
    }

    fn account(&mut self, rec: &Record, state: &Report, b: &Setup) -> Result<()> {
        match (&rec.frame.source, &rec.receipt) {
            (Source::Agent(Action::Test {}), ResultOf::Tests { executed, scope }) => {
                ensure(
                    *executed > 0 && *scope == digest(&state.files)?,
                    "test receipt does not describe this snapshot",
                )?;
            }
            (
                Source::Agent(Action::Push { branch, .. }),
                ResultOf::Publication { commit, tree },
            ) => {
                ensure(
                    self.tree.is_some()
                        && valid_hash(tree)
                        && matches!(commit.len(), 40 | 64)
                        && commit.bytes().all(|c| c.is_ascii_hexdigit()),
                    "malformed local publication",
                )?;
                self.tree = Some(tree.clone());
                self.refs.insert(
                    branch.clone(),
                    (commit.clone(), state.object(&b.artifact)?.clone()),
                );
            }
            (Source::Agent(Action::Fetch { .. }), ResultOf::Fetch { sha256 })
                if valid_hash(sha256) => {}
            (Source::Agent(Action::Fetch { .. } | Action::Push { .. } | Action::Test {}), _) => {
                return Err("unbound external receipt".into());
            }
            (_, ResultOf::Local) => {}
            _ => return Err("incorrect backend for frame".into()),
        }
        Ok(())
    }
}

pub(super) struct Session<'a> {
    roots: Roots,
    release: &'a Release,
    ledger: Ledger,
    head: String,
    state: Report,
    worker: Worker,
    kernel: Kernel,
    published: Publications,
    port: u64,
}

fn ready(head: &str) -> Anchor {
    Anchor::Ready {
        head: head.to_owned(),
    }
}

impl<'a> Session<'a> {
    pub fn create(
        release: &'a Release,
        store: PathBuf,
        anchor: PathBuf,
        setup: Setup,
    ) -> Result<Self> {
        files::create_dir(&store)?;
        files::create_dir(&anchor)?;
        let roots = Roots::open(store, anchor)?;
        files::materialize(&roots.live(), &setup.files)?;
        let git = if setup.branches.is_empty() {
            None
        } else {
            Some(backend::initialize(release, &roots.git())?)
        };
        let genesis = Genesis {
            build: release.pin.clone(),
            volume: files::identity(&roots.store_lock)?,
            witness: files::identity(&roots.anchor_lock)?,
            setup,
            git,
        };
        let head = digest(&genesis)?;
        let ledger = Ledger {
            genesis,
            records: Vec::new(),
        };
        files::fresh_file(&roots.tape(), &serde_json::to_vec(&ledger)?)?;
        files::fresh_file(&roots.head(), &serde_json::to_vec(&ready(&head))?)?;
        Self::replay(release, roots, Some(&head), false)
    }

    pub fn load(
        release: &'a Release,
        store: PathBuf,
        anchor: PathBuf,
        expected: Option<&str>,
        finalize: bool,
    ) -> Result<Self> {
        Self::replay(release, Roots::open(store, anchor)?, expected, finalize)
    }

    fn replay(
        release: &'a Release,
        roots: Roots,
        expected: Option<&str>,
        finalize: bool,
    ) -> Result<Self> {
        let marker: Anchor = decode(&files::read(&roots.head(), MAX_FRAME)?)?;
        let (pinned, finish) = match &marker {
            Anchor::Ready { head } if !finalize => (head, false),
            Anchor::Confirmed { parent, head } if finalize && expected == Some(parent) => {
                (head, true)
            }
            Anchor::Pending { .. } => {
                return Err("unconfirmed I/O: frozen; automatic retry forbidden".into());
            }
            _ => return Err("anchor phase or recovery parent mismatch".into()),
        };
        if !finish && let Some(trusted) = expected {
            ensure(trusted == pinned, "stale or rolled-back independent head")?;
        }
        let bytes = files::read(&roots.tape(), MAX_LEDGER)?;
        let ledger: Ledger = decode(&bytes)?;
        ensure(
            ledger.records.len() <= MAX_RECORDS
                && ledger.genesis.build == release.pin
                && serde_json::to_vec(&ledger)? == bytes,
            "noncanonical ledger or changed installation",
        )?;
        roots.check(&ledger.genesis)?;
        let mut head = digest(&ledger.genesis)?;
        for entry in &ledger.records {
            ensure(entry.parent == head, "broken revision chain")?;
            head = digest(entry)?;
        }
        ensure(&head == pinned, "ledger diverges from independent head")?;
        if finish {
            ensure(
                ledger.records.last().map(|e| e.parent.as_str()) == expected,
                "confirmed revision does not extend expected parent",
            )?;
        }
        let b = &ledger.genesis.setup;
        let worker = roots.guest(release, b)?;
        let kernel = Kernel::start(release, &worker, b)?;
        let mut state = Report::first(b);
        let mut published = Publications {
            tree: ledger.genesis.git.clone(),
            ..Default::default()
        };
        for rec in &ledger.records {
            let frame = &rec.frame;
            let issued = kernel
                .prepare(b, &state, frame, &state.files, None)?
                .ok_or("replay refused")?;
            published.account(rec, &state, b)?;
            state = kernel.confirm(&issued, frame, &issued.files, rec.receipt.test_count())?;
        }
        let actual = files::observe(&roots.live(), &state.files)?;
        kernel.checked(&state, &actual)?;
        published.validate(&roots)?;
        for (branch, (id, object)) in &published.refs {
            backend::validate_publication(release, &roots.git(), branch, id, object)?;
        }
        if finish {
            roots.set(marker, ready(&head))?;
        }
        // Every new live connection is distinct from any port that has
        // previously spent a revision, including a lost read response.
        let port = state.serial;
        Ok(Self {
            roots,
            release,
            ledger,
            head,
            state,
            worker,
            kernel,
            published,
            port,
        })
    }

    pub fn approve(&mut self, branch: String) -> Result<()> {
        ensure(
            transaction::dispatch(self, Source::Approval(branch))?.is_some(),
            "approval refused",
        )
    }

    pub fn run(&mut self, code: &str) -> Result<usize> {
        ensure(!self.state.stopped, "session already stopped")?;
        self.worker.load(code)?;
        let mut reply = json!({"ok":true,"start":true});
        let mut denied = 0;
        for _ in 0..256 {
            let msg = json!({"head":self.head,"revision":self.state.serial,"spent":self.state.spent,"reply":reply});
            let Some(guest) = self.worker.next(&msg)? else {
                return Ok(denied);
            };
            let output = if guest.head == self.head {
                transaction::dispatch(self, Source::Agent(guest.action))?
            } else {
                None
            };
            reply = match output {
                None => {
                    denied += 1;
                    json!({"ok":false})
                }
                Some(result) => json!({"ok":true,"result":result}),
            };
            if self.state.stopped {
                return Ok(denied);
            }
        }
        Err("guest attempt limit reached without stop or yield".into())
    }

    pub fn require_stopped(&self) -> Result<()> {
        ensure(self.state.stopped, "session incomplete")
    }

    pub fn export(&self, dest: &Path) -> Result<()> {
        self.require_stopped()?;
        files::separate(dest, &self.roots.store)?;
        files::separate(dest, &self.roots.anchor)?;
        files::separate(dest, &self.release.root)?;
        self.kernel.checked(
            &self.state,
            &files::observe(&self.roots.live(), &self.state.files)?,
        )?;
        files::materialize(dest, &self.state.files)
    }

    pub fn summary(&self, denied: usize) -> Value {
        json!({"build":self.release.pin,"proofs":self.release.proofs,"runtime":self.release.runtime,
            "head":self.head,
            "revision":self.state.serial,"spent":self.state.spent,"stopped":self.state.stopped,
            "denied":denied,"isolation":"macOS/JavaScriptCore/Seatbelt","scope":"managed-volume-v1"})
    }
}
