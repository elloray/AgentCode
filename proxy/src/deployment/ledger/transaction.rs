//! Each token is private, moved once, has no Clone, and borrows the
//! entire locked session exclusively. The only caller of the effectful
//! primitive is the generated straight-line fragment. An error drops
//! the token and propagates through the command to process termination.
use super::*;

include!("program.rs");

struct Authorized<'s, 'r> {
    session: &'s mut Session<'r>,
    next: Report,
    frame: Frame,
    prior: Vec<u8>,
}
struct Pending<'s, 'r> {
    tx: Authorized<'s, 'r>,
    intent: Anchor,
}
struct Applied<'s, 'r> {
    pending: Pending<'s, 'r>,
    receipt: ResultOf,
}
struct Checked<'s, 'r> {
    session: &'s mut Session<'r>,
    prior: Vec<u8>,
    record: Record,
    intent: Anchor,
    response: Value,
    state: Report,
}
struct Recorded<'s, 'r> {
    session: &'s mut Session<'r>,
    intent: Anchor,
    head: String,
    response: Value,
    state: Report,
}
struct Confirmed<'s, 'r> {
    session: &'s mut Session<'r>,
    witness: Anchor,
    head: String,
    response: Value,
    state: Report,
}

pub(super) fn dispatch(session: &mut Session<'_>, source: Source) -> Result<Option<Value>> {
    dispatch_input(session, source, None)
}

pub(super) fn dispatch_input(
    session: &mut Session<'_>,
    source: Source,
    client: Option<crate::deployment::process::ClientEnvelope<'_>>,
) -> Result<Option<Value>> {
    ensure(
        session.ledger.records.len() < MAX_RECORDS,
        "supervisor ledger capacity reached",
    )?;
    session.roots.check(&session.ledger.genesis)?;
    let b = &session.ledger.genesis.setup;
    let request = Frame {
        epoch: b.epoch.clone(),
        base: session.state.serial,
        port: session.port,
        source,
    };
    let actual = files::observe(&session.roots.live(), &session.state.files)?;
    session.published.validate(&session.roots)?;
    let Some(next) = session
        .kernel
        .prepare(b, &session.state, &request, &actual, client)?
    else {
        return Ok(None);
    };
    // Only the independently compared kernel reply supplies effect arguments.
    let frame = next.frame.clone().ok_or("missing kernel frame")?;
    let prior = serde_json::to_vec(&session.ledger)?;
    ensure(
        files::read(&session.roots.tape(), MAX_LEDGER)? == prior,
        "ledger changed during session",
    )?;
    ensure(
        prior.len() + serde_json::to_vec(&frame)?.len() + 1024 < MAX_LEDGER as usize,
        "journal full",
    )?;
    commit_transaction(Authorized {
        session,
        next,
        frame,
        prior,
    })
    .map(Some)
}

impl<'s, 'r> Authorized<'s, 'r> {
    fn persist(self) -> Result<Pending<'s, 'r>> {
        let intent = Anchor::Pending {
            parent: self.session.head.clone(),
            request: digest(&self.frame)?,
        };
        self.session
            .roots
            .set(ready(&self.session.head), intent.clone())?;
        Ok(Pending { tx: self, intent })
    }
}

impl<'s, 'r> Pending<'s, 'r> {
    fn apply(self) -> Result<Applied<'s, 'r>> {
        let session = &self.tx.session;
        let frame = &self.tx.frame;
        let receipt = match &frame.source {
            Source::Agent(Action::Edit { key, text, .. }) => {
                let prior = session.state.object(key)?;
                files::replace(
                    &session.roots.live().join(&prior.key),
                    prior.text.as_bytes(),
                    text.as_bytes(),
                )?;
                ResultOf::Local
            }
            Source::Agent(Action::Push { branch, force }) => {
                let object = session
                    .state
                    .object(&session.ledger.genesis.setup.artifact)?;
                let prev = session.published.refs.get(branch).map(|p| p.0.as_str());
                let repo = session.roots.git();
                let commit = backend::publish(
                    session.release,
                    &repo,
                    object,
                    branch,
                    *force,
                    prev,
                    frame.base + 1,
                )?;
                ResultOf::Publication {
                    commit,
                    tree: files::tree_hash(&repo)?,
                }
            }
            Source::Agent(Action::Fetch { host }) => ResultOf::Fetch {
                sha256: backend::fetch(host)?,
            },
            Source::Agent(Action::Test {}) => {
                let files = files::observe(&session.roots.live(), &session.state.files)?;
                ensure(files == session.state.files, "test input changed")?;
                let executed =
                    backend::host_tests(session.release, &session.ledger.genesis.setup, &files)?;
                ResultOf::Tests {
                    executed,
                    scope: digest(&files)?,
                }
            }
            Source::Agent(Action::Read { .. } | Action::Stop {}) | Source::Approval(_) => {
                ResultOf::Local
            }
        };
        Ok(Applied {
            pending: self,
            receipt,
        })
    }
}

impl<'s, 'r> Applied<'s, 'r> {
    fn acknowledge(self) -> Result<Checked<'s, 'r>> {
        let Pending {
            tx:
                Authorized {
                    session,
                    next,
                    frame,
                    prior,
                },
            intent,
        } = self.pending;
        let after = files::observe(&session.roots.live(), &next.files)?;
        let state = session
            .kernel
            .confirm(&next, &frame, &after, self.receipt.test_count())?;
        let record = Record {
            parent: session.head.clone(),
            frame,
            receipt: self.receipt,
        };
        session
            .published
            .account(&record, &session.state, &session.ledger.genesis.setup)?;
        session.published.validate(&session.roots)?;
        let response = match (&record.frame.source, &record.receipt) {
            (Source::Agent(Action::Read { key }), _) => serde_json::to_value(state.object(key)?)?,
            (_, ResultOf::Publication { commit, .. }) => json!({"commit":commit}),
            (_, ResultOf::Tests { executed, .. }) => json!({"executed":executed}),
            (_, ResultOf::Fetch { sha256 }) => json!({"sha256":sha256}),
            _ => Value::Null,
        };
        Ok(Checked {
            session,
            prior,
            record,
            intent,
            response,
            state,
        })
    }
}

impl<'s, 'r> Checked<'s, 'r> {
    fn record(self) -> Result<Recorded<'s, 'r>> {
        let Self {
            session,
            prior,
            record,
            intent,
            response,
            state,
        } = self;
        let head = digest(&record)?;
        session.ledger.records.push(record);
        files::replace(
            &session.roots.tape(),
            &prior,
            &serde_json::to_vec(&session.ledger)?,
        )?;
        Ok(Recorded {
            session,
            intent,
            head,
            response,
            state,
        })
    }
}

impl<'s, 'r> Recorded<'s, 'r> {
    fn confirm(self) -> Result<Confirmed<'s, 'r>> {
        let Self {
            session,
            intent,
            head,
            response,
            state,
        } = self;
        let witness = Anchor::Confirmed {
            parent: session.head.clone(),
            head: head.clone(),
        };
        session.roots.set(intent, witness.clone())?;
        Ok(Confirmed {
            session,
            witness,
            head,
            response,
            state,
        })
    }
}

impl Confirmed<'_, '_> {
    fn finish(self) -> Result<Value> {
        let Self {
            session,
            witness,
            head,
            response,
            state,
        } = self;
        session.roots.set(witness, ready(&head))?;
        session.head = head;
        session.state = state;
        Ok(response)
    }
}
