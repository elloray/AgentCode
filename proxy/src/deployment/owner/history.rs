//! Native representation of Runtime.Chain. The original guest string and
//! the block boundaries are retained through every selection and audit.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

type Scope = (Setup, String, String, String, String, usize);
pub(super) type Pass = (String, Vec<usize>, usize);
pub(super) type Entry = (usize, u64, String, Option<Pass>);
type Fields = (
    Scope,
    Vec<Vec<Entry>>,
    Vec<Vec<Frame>>,
    Vec<Object>,
    Option<Pass>,
    u64,
    bool,
);
pub(super) type Page = (String, String, History, Value);

#[derive(Serialize, Deserialize, Clone)]
#[serde(from = "Fields", into = "Fields")]
pub(super) struct History {
    pub scope: Scope,
    pub entries: Vec<Entry>,
    pub tape: Vec<Frame>,
    pub objects: Vec<Object>,
    pub passed: Option<Pass>,
    pub spent: u64,
    pub stopped: bool,
}
fn blocks<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    items.chunks(64).map(<[_]>::to_vec).collect()
}
impl From<Fields> for History {
    fn from((scope, entries, tape, objects, passed, spent, stopped): Fields) -> Self {
        Self {
            scope,
            entries: entries.into_iter().flatten().collect(),
            tape: tape.into_iter().flatten().collect(),
            objects,
            passed,
            spent,
            stopped,
        }
    }
}
impl From<History> for Fields {
    fn from(h: History) -> Self {
        (
            h.scope,
            blocks(&h.entries),
            blocks(&h.tape),
            h.objects,
            h.passed,
            h.spent,
            h.stopped,
        )
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Case {
    Text {
        key: String,
        expected: Option<String>,
    },
    Python {
        key: String,
        function: String,
        args: Vec<Value>,
        expected: Value,
    },
    Clangd {
        key: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Project {
    files: Vec<String>,
    vacant: Vec<String>,
    tests: Vec<Case>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin {
    pub build: String,
    pub install: String,
    pub deploy: String,
    pub volume: register::Id,
    pub witness: register::Id,
    pub epoch: String,
    pub tests: Vec<Case>,
    pub suite: String,
    pub initial: String,
}

impl Project {
    pub fn import(
        self,
        root: &Path,
        reg: &Register,
        install: &Install<'_>,
    ) -> Result<(Origin, History)> {
        let policy = String::from_utf8(files::read(&root.join(POLICY_FILE), MAX_TEXT as u64)?)?;
        let config = Config {
            files: self.files,
            checks: vec![Check {
                key: POLICY_FILE.into(),
                expected: policy,
            }],
            artifact: POLICY_FILE.into(),
            branches: vec![],
            hosts: vec![],
        };
        let mut b = files::import(root, config)?;
        ensure(
            b.files.iter().all(|o| o.text != VACANT),
            "reserved initial text",
        )?;
        for key in self.vacant {
            validate_key(&key)?;
            ensure(
                !protected(&key) && !root.join(&key).try_exists()?,
                "invalid vacant slot",
            )?;
            b.files.push(Object {
                key,
                text: VACANT.into(),
                version: 0,
            });
        }
        validate(&b.files)?;
        let suite = normalize(&self.tests, &b.files)?;
        let origin = Origin {
            build: install.release.pin.clone(),
            install: install.pin.clone(),
            deploy: install.deploy.clone(),
            volume: reg.volume.id()?,
            witness: reg.witness.id()?,
            epoch: b.epoch.clone(),
            tests: self.tests,
            suite,
            initial: digest(&b)?,
        };
        let files = b.files.clone();
        let start = History {
            scope: (
                b,
                install.pin.clone(),
                // The exact normalized private test specification is part
                // of every page and every challenge. The checker compares
                // its contents independently of any digest calculation.
                origin.suite.clone(),
                install.tools.clone(),
                digest(&(&install.deps, digest(&origin)?))?,
                origin.tests.len(),
            ),
            entries: vec![],
            tape: vec![],
            objects: files,
            passed: None,
            spent: 0,
            stopped: false,
        };
        Ok((origin, start))
    }
}

pub(super) fn validate(files: &[Object]) -> Result<()> {
    ensure(!files.is_empty() && files.len() <= 64, "invalid inventory")?;
    let mut names = BTreeSet::new();
    let mut directories = BTreeMap::new();
    let mut size = 0;
    for o in files {
        validate_key(&o.key)?;
        validate_text(&o.text)?;
        let key = o.key.to_ascii_lowercase();
        ensure(
            !directories.contains_key(&key) && names.insert(key),
            "alias or duplicate slot",
        )?;
        for (i, _) in o.key.match_indices('/') {
            let p = &o.key[..i];
            let fold = p.to_ascii_lowercase();
            ensure(
                !names.contains(&fold) && directories.entry(fold).or_insert(p) == &p,
                "ambiguous parent",
            )?;
        }
        if protected(&o.key) {
            ensure(o.version == 0 && o.text != VACANT, "changed protected file")?;
        }
        if o.key == POLICY_FILE {
            ensure(
                sha256_hex(o.text.as_bytes()) == POLICY,
                "policy substitution",
            )?;
        }
        size += o.text.len();
    }
    ensure(
        size <= MAX_FRAME as usize && names.contains("agent-protocol.md"),
        "oversized or unbound volume",
    )
}

fn normalize(tests: &[Case], objects: &[Object]) -> Result<String> {
    ensure((1..=64).contains(&tests.len()), "invalid suite size")?;
    let mut seen = BTreeSet::new();
    let mut rows = vec![];
    for case in tests {
        let (key, v) = match case {
            Case::Text { key, expected } => {
                if let Some(t) = expected {
                    validate_text(t)?;
                    ensure(t != VACANT, "reserved test value")?;
                }
                (key, json!(["text", key, expected]))
            }
            Case::Python {
                key,
                function,
                args,
                expected,
            } => {
                ensure(
                    key.ends_with(".py")
                        && function.len() <= 81
                        && function
                            .as_bytes()
                            .first()
                            .is_some_and(u8::is_ascii_alphabetic)
                        && function
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                        && serde_json::to_vec(case)?.len() <= 8192,
                    "invalid isolated Python case",
                )?;
                (
                    key,
                    json!([
                        "python",
                        key,
                        function,
                        serde_json::to_string(args)?,
                        serde_json::to_string(expected)?
                    ]),
                )
            }
            Case::Clangd { key } => {
                ensure(
                    [".c", ".cpp", ".h", ".hpp"]
                        .iter()
                        .any(|e| key.ends_with(e)),
                    "invalid clangd buffer",
                )?;
                (key, json!(["clangd", key]))
            }
        };
        ensure(
            objects.iter().any(|o| &o.key == key) && seen.insert(digest(&v)?),
            "unknown or duplicate test",
        )?;
        rows.push(v);
    }
    Ok(serde_json::to_string(&rows)?)
}

impl Origin {
    pub fn check(&self, h: &History, reg: &Register, inst: &Install<'_>) -> Result<()> {
        let (b, pin, suite, tools, deps, count) = &h.scope;
        ensure(
            self.build == inst.release.pin
                && self.install == inst.pin
                && self.deploy == inst.deploy
                && self.volume == reg.volume.id()?
                && self.witness == reg.witness.id()?
                && self.initial == digest(b)?
                && self.epoch == b.epoch
                && self.suite == normalize(&self.tests, &b.files)?
                && &self.install == pin
                && *suite == self.suite
                && *count == self.tests.len()
                && tools == &inst.tools
                && *deps == digest(&(&inst.deps, digest(self)?))?,
            "unrecognized deployment or modified test definition",
        )?;
        validate(&h.objects)
    }
}

impl History {
    pub fn verify(&self, inst: &Install<'_>) -> Result<()> {
        ensure(
            self.entries.len() <= 1024
                && self.tape.len() <= 1024
                && self.spent <= 100
                && inst.managed("history", json!(self))? == true,
            "Lean rejected history",
        )
    }

    pub fn ticket(&self, id: &str) -> Value {
        let (setup, pin, suite, tools, deps, count) = &self.scope;
        json!([
            setup.epoch,
            POLICY,
            pin,
            suite,
            tools,
            deps,
            id,
            count,
            self.objects
        ])
    }

    pub fn context(&self, port: usize, minimum: u64, raw: &str, receipt: &Option<Pass>) -> Value {
        let proof = receipt.as_ref().map(|(id, indices, status)| {
            let ticket = self.ticket(id);
            json!([ticket, [ticket, indices, status]])
        });
        json!([
            self.scope.0,
            blocks(&self.tape),
            port,
            minimum,
            raw,
            self.objects,
            proof
        ])
    }

    pub fn successor(&self, entry: Entry, frames: Vec<Frame>, after: Vec<Object>) -> Result<Self> {
        ensure(
            (1..=64).contains(&frames.len())
                && self.tape.len() + frames.len() <= 1024
                && self.entries.len() < 1024,
            "no remaining capacity",
        )?;
        let mut replay = Report {
            serial: self.tape.len() as u64,
            files: self.objects.clone(),
            spent: self.spent,
            stopped: self.stopped,
            frame: None,
            status: "ready".into(),
        };
        let mut next = self.clone();
        for f in &frames {
            ensure(
                f.port == entry.0 as u64
                    && matches!(
                        f.source,
                        Source::Agent(
                            Action::Read { .. }
                                | Action::Edit { .. }
                                | Action::Test {}
                                | Action::Stop {}
                        )
                    ),
                "invalid proposal source",
            )?;
            replay = replay.issued(&self.scope.0, f)?;
        }
        validate(&after)?;
        ensure(replay.files == after, "wrong planned bytes")?;
        next.passed = if self.objects != after {
            None
        } else {
            entry.3.clone().or(self.passed.clone())
        };
        next.entries.push(entry);
        next.tape.extend(frames);
        next.objects = after;
        next.stopped = replay.stopped;
        next.spent = replay.spent;
        Ok(next)
    }
}
