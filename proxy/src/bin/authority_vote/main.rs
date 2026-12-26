//! Independent, read-only validator B. This binary never launches Lean,
//! opens the registry, accepts a lane selector or interprets a shell command.
//! It derives the bounded text profile from genesis, including all read
//! receipts, connection changes, test observations and the sole public reply.
#[path = "../../strict_json.rs"]
mod strict_json;
use serde::Serialize;
use serde_json::{Value as V, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};

const VACANT: &str = "--AgentCode-L1-absent-slot:v1--";
const POLICY: &str = "7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a";
const MAX_FRAME: u64 = 8 * 1024 * 1024;
type Check<T> = Result<T, ()>;

fn need(ok: bool) -> Check<()> {
    ok.then_some(()).ok_or(())
}
fn array(v: &V) -> Check<&[V]> {
    v.as_array().map(Vec::as_slice).ok_or(())
}
fn tuple<const N: usize>(v: &V) -> Check<&[V; N]> {
    array(v)?.try_into().map_err(|_| ())
}
fn string(v: &V) -> Check<&str> {
    v.as_str().ok_or(())
}
fn number(v: &V) -> Check<u64> {
    v.as_u64().ok_or(())
}
fn literal(v: &V) -> Check<V> {
    strict_json::parse(string(v)?).map_err(|_| ())
}
fn fields(v: &V, names: &[&str]) -> Check<()> {
    let map = v.as_object().ok_or(())?;
    need(map.len() == names.len() && names.iter().all(|n| map.contains_key(*n)))
}
fn pin(v: &V) -> Check<()> {
    let s = string(v)?;
    need(
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
    )
}
fn text(s: &str) -> Check<()> {
    need(
        s.len() <= 65536
            && !s
                .chars()
                .any(|c| c < ' ' && c != '\n' && c != '\t' && c != '\r'),
    )
}
fn key(s: &str) -> Check<()> {
    need(!s.is_empty() && s.len() <= 192 && s.split('/').count() <= 12)?;
    for atom in s.split('/') {
        let lower = atom.to_ascii_lowercase();
        need(
            !atom.is_empty()
                && atom.len() <= 96
                && (!atom.starts_with('.') || atom == ".github")
                && !atom.ends_with('.')
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && ![
                    ".env",
                    ".env.local",
                    ".env.production",
                    "id_rsa",
                    "id_ed25519",
                    "credentials.json",
                    ".pem",
                    ".pfx",
                    ".p12",
                    ".key",
                    ".lock.tmp",
                ]
                .iter()
                .any(|suffix| lower.ends_with(suffix)),
        )?;
    }
    Ok(())
}
fn editable(name: &str) -> Check<()> {
    let s = name.to_ascii_lowercase();
    need(
        !s.starts_with("migrations")
            && !s.starts_with(".github/workflows")
            && !matches!(
                s.as_str(),
                "proxy/cargo.lock" | "agents.md" | "agent-protocol.md"
            ),
    )
}

#[derive(Serialize)]
struct Reply<'a> {
    id: u64,
    ok: bool,
    revision: usize,
    stopped: bool,
    result: Payload<'a>,
}
#[derive(Serialize)]
#[serde(untagged)]
enum Payload<'a> {
    Read {
        key: &'a str,
        version: u64,
        text: Option<&'a str>,
    },
    Tested {
        executed: usize,
    },
    Empty,
}

struct Model<'a> {
    scope: &'a V,
    files: Vec<V>,
    tests: Vec<V>,
    items: Vec<V>,
    tape: Vec<V>,
    reads: BTreeMap<String, u64>,
    challenges: BTreeSet<String>,
    pass: V,
    port: u64,
    minimum: u64,
    spent: usize,
    stopped: bool,
}

impl<'a> Model<'a> {
    fn new(scope: &'a V, domain: &V) -> Check<Self> {
        let [setup, build, suite, tools, deps, count] = tuple(scope)?;
        fields(
            setup,
            &["epoch", "files", "artifact", "checks", "hosts", "branches"],
        )?;
        for digest in [domain, build, tools, deps] {
            pin(digest)?;
        }
        need(
            setup["epoch"] == *domain
                && setup["hosts"] == json!([])
                && setup["branches"] == json!([])
                && setup["artifact"] == "AGENT-PROTOCOL.md",
        )?;
        let files = array(&setup["files"])?;
        need(!files.is_empty() && files.len() <= 64)?;
        let mut keys = BTreeSet::new();
        let mut has_policy = false;
        for f in files {
            fields(f, &["key", "version", "text"])?;
            let name = string(&f["key"])?;
            key(name)?;
            let content = string(&f["text"])?;
            text(content)?;
            need(number(&f["version"])? == 0 && keys.insert(name.to_ascii_lowercase()))?;
            if name == "AGENT-PROTOCOL.md" {
                need(
                    content == include_str!("../../../../AGENT-PROTOCOL.md")
                        && setup["checks"] == json!([{"key":name,"expected":content}]),
                )?;
                has_policy = true;
            }
            if content == VACANT {
                editable(name)?;
            }
        }
        let spec = literal(suite)?;
        let cases = array(&spec)?;
        need(
            has_policy
                && !cases.is_empty()
                && cases.len() <= 64
                && number(count)? == cases.len() as u64,
        )?;
        for test in cases {
            let [op, name, want] = tuple(test)?;
            need(
                op == "text"
                    && files.iter().any(|f| f["key"] == *name)
                    && (want.is_null() || string(want)? != VACANT),
            )?;
        }
        Ok(Self {
            scope,
            files: files.to_vec(),
            tests: cases.to_vec(),
            items: vec![],
            tape: vec![],
            reads: BTreeMap::new(),
            challenges: BTreeSet::new(),
            pass: V::Null,
            port: 0,
            minimum: 1,
            spent: 0,
            stopped: false,
        })
    }

    fn file(&self, name: &str) -> Check<&V> {
        self.files.iter().find(|f| f["key"] == name).ok_or(())
    }
    fn mark(&mut self, action: V) -> Check<()> {
        need(self.tape.len() < 1024)?;
        self.tape
            .push(json!({"epoch":self.scope[0]["epoch"],"port":self.port,
            "base":self.tape.len(),"source":{"agent":action}}));
        Ok(())
    }
    fn charge(&mut self) -> Check<()> {
        need(self.spent < 100)?;
        self.spent += 1;
        Ok(())
    }
    fn write(&mut self, name: &str, v: u64, data: &str) -> Check<()> {
        editable(name)?;
        text(data)?;
        need(self.reads.remove(name) == Some(v) && number(&self.file(name)?["version"])? == v)?;
        self.charge()?;
        let f = self.files.iter_mut().find(|f| f["key"] == name).ok_or(())?;
        *f = json!({"key":name,"version":v.checked_add(1).ok_or(())?,"text":data});
        self.pass = V::Null;
        self.mark(json!({"op":"edit","key":name,"version":v,"text":data}))
    }
    fn change(&mut self, change: &V) -> Check<()> {
        let name = string(&change["key"])?;
        let version = number(&change["version"])?;
        let content = string(&self.file(name)?["text"])?.to_owned();
        match string(&change["op"])? {
            op @ ("edit" | "create") => {
                fields(change, &["op", "key", "version", "text"])?;
                let data = string(&change["text"])?;
                need((content == VACANT) == (op == "create") && data != VACANT)?;
                self.write(name, version, data)
            }
            "delete" => {
                fields(change, &["op", "key", "version"])?;
                need(content != VACANT)?;
                self.write(name, version, VACANT)
            }
            "rename" => {
                fields(change, &["op", "key", "version", "to", "targetVersion"])?;
                let to = string(&change["to"])?;
                need(
                    !to.eq_ignore_ascii_case(name)
                        && content != VACANT
                        && self.file(to)?["text"] == VACANT,
                )?;
                self.write(name, version, VACANT)?;
                self.write(to, number(&change["targetVersion"])?, &content)
            }
            _ => Err(()),
        }
    }

    fn tests(&mut self, report: &V) -> Check<V> {
        let [id, indices, status] = tuple(report)?;
        pin(id)?;
        need(
            self.pass.is_null()
                && self.challenges.insert(string(id)?.to_owned())
                && number(status)? == 0
                && *indices == json!((0..self.tests.len()).collect::<Vec<_>>()),
        )?;
        for case in &self.tests {
            let f = self.file(string(&case[1])?)?;
            let wanted = if case[2].is_null() {
                VACANT
            } else {
                string(&case[2])?
            };
            need(f["text"] == wanted)?;
        }
        let s = self.scope;
        Ok(json!([
            [
                s[0]["epoch"],
                POLICY,
                s[1],
                s[2],
                s[3],
                s[4],
                id,
                s[5],
                self.files
            ],
            vec![V::Null; self.tests.len()]
        ]))
    }

    fn step(&mut self, entry: &V) -> Check<(V, String)> {
        let [p, min, raw, receipt] = tuple(entry)?;
        need(!self.stopped && self.items.len() < 1024 && string(raw)?.len() < 262144)?;
        let port = number(p)?;
        if port != self.port {
            need(port == self.tape.len() as u64)?;
            self.port = port;
            self.minimum = 1;
            self.reads.clear();
        }
        let packet = literal(raw)?;
        fields(&packet, &["id", "revision", "action"])?;
        let id = number(&packet["id"])?;
        need(
            id <= 9_007_199_254_740_991
                && self.minimum == number(min)?
                && id >= self.minimum
                && number(&packet["revision"])? == self.tape.len() as u64,
        )?;
        self.minimum = id + 1;
        let action = &packet["action"];
        let mut data = V::Null;
        let start = self.tape.len();
        self.items.push(entry.clone());
        let reply = match string(&action["op"])? {
            "read" => {
                fields(action, &["op", "key"])?;
                need(receipt.is_null())?;
                self.charge()?;
                self.mark(action.clone())?;
                let key = string(&action["key"])?;
                let version = number(&self.file(key)?["version"])?;
                self.reads.insert(key.to_owned(), version);
                let current = string(&self.file(key)?["text"])?;
                Payload::Read {
                    key,
                    version,
                    text: (current != VACANT).then_some(current),
                }
            }
            "test" => {
                fields(action, &["op"])?;
                data = self.tests(receipt)?;
                self.pass = receipt.clone();
                self.mark(action.clone())?;
                Payload::Tested {
                    executed: self.tests.len(),
                }
            }
            "stop" => {
                fields(action, &["op"])?;
                need(!self.pass.is_null() && self.pass == *receipt)?;
                self.stopped = true;
                self.mark(action.clone())?;
                Payload::Empty
            }
            op => {
                need(receipt.is_null())?;
                if op == "batch" {
                    fields(action, &["op", "changes"])?;
                    for change in array(&action["changes"])? {
                        self.change(change)?;
                    }
                } else {
                    self.change(action)?;
                }
                Payload::Empty
            }
        };
        need((1..=64).contains(&(self.tape.len() - start)))?;
        let raw = serde_json::to_string(&Reply {
            id,
            ok: true,
            revision: self.tape.len(),
            stopped: self.stopped,
            result: reply,
        })
        .map_err(|_| ())?;
        need(raw.len() < 262144)?;
        Ok((data, raw))
    }

    fn history(&self) -> V {
        json!([
            self.scope,
            self.items.chunks(64).collect::<Vec<_>>(),
            self.tape.chunks(64).collect::<Vec<_>>(),
            self.files,
            self.pass,
            self.spent,
            self.stopped
        ])
    }
}

fn replay<'a>(h: &'a V, domain: &V) -> Check<Model<'a>> {
    let [scope, entries, _, _, _, _, _] = tuple(h)?;
    let mut m = Model::new(scope, domain)?;
    for block in array(entries)? {
        for entry in array(block)? {
            m.step(entry)?;
        }
    }
    need(m.history() == *h)?;
    Ok(m)
}

fn publication(v: &V) -> Check<()> {
    let [
        tag,
        domain,
        epoch,
        pos,
        head,
        page,
        repo,
        operator,
        actual,
        time,
        measured,
        permit,
    ] = tuple(v)?;
    let [registration, generation, index, approved_head, raw] = tuple(permit)?;
    let selected = literal(page)?;
    let [_, _, h, evidence] = tuple(&selected)?;
    let m = replay(h, domain)?;
    let [
        destination,
        reference,
        old,
        new,
        tree,
        parents,
        policy,
        build,
        pin_id,
        run,
        person,
        token,
        issued,
        expires,
        objects,
    ] = tuple(measured)?;
    for digest in [domain, head, repo, operator, actual, new, tree, token, run] {
        pin(digest)?;
    }
    number(epoch)?;
    let (begin, now, end) = (number(issued)?, number(time)?, number(expires)?);
    need(
        tag == "publish-1"
            && domain == registration
            && epoch == generation
            && pos == index
            && head == approved_head
            && head == pin_id
            && m.stopped
            && !m.pass.is_null()
            && evidence.is_null()
            && m.items.len() as u64 == number(pos)?
            && m.pass[0] == *run
            && *measured == literal(raw)?
            && repo == destination
            && reference == "refs/heads/main"
            && old == actual
            && old != new
            && *parents == json!([actual])
            && policy == POLICY
            && m.scope[1] == *build
            && person == operator
            && begin <= now
            && now < end
            && end - begin <= 3600
            && array(objects)? == m.files,
    )
}

/// All comparisons use complete decoded values. At the application boundary the
/// returned command is also compared against the exact canonical byte string.
fn validate(input: &str) -> Check<()> {
    let v = strict_json::parse(input).map_err(|_| ())?;
    if v[0] == "publish-1" {
        return publication(&v);
    }
    let [
        tag,
        domain,
        epoch,
        pos,
        handle,
        from,
        prior,
        to,
        proposed,
        peer,
        port,
        raw,
        observation,
        command,
    ] = tuple(&v)?;
    need(tag == "select-1" && number(handle)? > 0 && number(pos)? < 1024 && from != to)?;
    number(epoch)?;
    for s in [domain, peer, from, to] {
        pin(s)?;
    }
    need(string(proposed)?.len() < 1048576 && string(prior)?.len() < 1048576)?;
    let old = literal(prior)?;
    let [_, last_peer, h, _] = tuple(&old)?;
    let new = literal(proposed)?;
    let [parent, connection, after, evidence] = tuple(&new)?;
    need(parent == from && connection == peer && evidence == observation)?;
    let mut m = replay(h, domain)?;
    need(number(pos)? == m.items.len() as u64)?;
    if number(port)? != m.tape.len() as u64 {
        need(peer == last_peer && number(port)? == m.port)?;
    }
    let last = array(&after[1])?
        .last()
        .and_then(V::as_array)
        .and_then(|b| b.last())
        .ok_or(())?;
    need(last[0] == *port && last[2] == *raw)?;
    let (observed, reply) = m.step(last)?;
    need(observed == *observation && m.history() == *after)?;
    let expected = json!(["select", from, number(pos)? + 1, to, proposed, reply]);
    need(string(command)? == serde_json::to_string(&expected).map_err(|_| ())?)
}

// The pre-opened data port cannot vote for publication. Parse each record
// with a new Model, retaining no decisions or privileges between frames.
fn session(mut input: impl BufRead, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "B")?;
    out.flush()?;
    for _ in 0..4096 {
        let mut buf = String::new();
        let size = (&mut input).take(MAX_FRAME + 1).read_line(&mut buf)?;
        if size == 0 {
            return Ok(());
        }
        let Some(line) = buf.strip_suffix('\n') else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if (size as u64) <= MAX_FRAME
            && line.starts_with("[\"select-1\",")
            && !line.contains('\r')
            && validate(line).is_ok()
        {
            writeln!(out, "B {line}")?;
        } else {
            writeln!(out, "deny")?;
        }
        out.flush()?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [name] = args.as_slice()
        && name == "session"
    {
        return session(io::stdin().lock(), io::stdout().lock());
    }
    if !args.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut input = String::new();
    io::stdin()
        .lock()
        .take(MAX_FRAME + 1)
        .read_to_string(&mut input)?;
    let mut out = io::stdout().lock();
    if input.len() as u64 <= MAX_FRAME
        && let Some(line) = input.strip_suffix('\n')
        && !line.contains(['\n', '\r'])
        && validate(line).is_ok()
    {
        writeln!(out, "B {line}")
    } else {
        writeln!(out, "deny")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_data_stream() {
        let mut out = vec![];
        session(&b"[]\n[\"publish-1\"]\nfalse\n"[..], &mut out).unwrap();
        assert_eq!(out, b"B\ndeny\ndeny\ndeny\n");
        assert!(session(&b"truncated"[..], io::sink()).is_err());
    }
    #[test]
    fn refuses_ambiguous_frames_and_untrusted_selectors() {
        for bad in [
            "",
            "true",
            "{}",
            "[]",
            "[1,2]",
            r#"{"op":"a","op":"b"}"#,
            r#"["publish-1"]"#,
            r#"["select-1",1]"#,
        ] {
            assert!(validate(bad).is_err());
        }
    }
    #[test]
    fn authority_inventory_is_closed() {
        for name in [
            "proxy/Cargo.lock",
            "AgEnTs.Md",
            "migrations/x",
            ".github/workflows/test",
            "agent-protocol.md",
        ] {
            assert!(editable(name).is_err());
        }
        for name in [
            "",
            ".git/config",
            "../foo",
            "src/../file",
            "src/id_rsa",
            "data/private.pem",
            "/abs",
            "a//b",
        ] {
            assert!(key(name).is_err());
        }
    }
}
