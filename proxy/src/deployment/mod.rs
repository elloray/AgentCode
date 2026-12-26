//! Independently pinned, fail-closed L1 deployment. It deliberately has no
//! "unsandboxed", "observe", shell, model-provider or arbitrary MCP mode.
mod backend;
mod files;
mod ledger;
mod owner;
mod process;
mod release;
mod schema;
mod topology;

use ledger::Session;
use release::Release;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(super) const DEDICATED: bool = option_env!("AGENTCODE_L1_DISTRIBUTION").is_some();

fn ensure(ok: bool, msg: &'static str) -> Result<()> {
    if !ok {
        return Err(msg.into());
    }
    Ok(())
}

pub(super) const HELP: &str = "\
agents-lean l1 <operation> --store DIR --anchor DIR --expect-build SHA256
  owner-*        use scripts/l1_workspace.py for the isolated v2 owner
  init           --workspace DIR --config FILE.json
  run            --expect-head SHA256 --agent FILE.js
  client         --expect-head SHA256 [--timeout-secs N]
  serve          --expect-head SHA256 --socket NEW_SOCK --allow-peer-pid PID [--timeout-secs N]
  approve        --expect-head SHA256 --branch BRANCH
  verify         [--expect-head SHA256] [--require-stopped]
  finalize       --expect-head PARENT_SHA256
  export         --expect-head SHA256 --dest NEW_DIR
  check-topology --expect-build SHA256 --manifest FILE.json
Use scripts/l1_deploy.py to measure and verify the release before exec.
Requires the measured macOS worker. Existing proxy/exec modes are separate.";

struct Flags<'a>(BTreeMap<&'a str, &'a str>);

impl<'a> Flags<'a> {
    fn parse(args: &'a [String]) -> Result<Self> {
        let mut flags = BTreeMap::new();
        let mut args = args.iter().map(String::as_str);
        while let Some(k) = args.next() {
            ensure(k.starts_with("--"), "unexpected positional argument")?;
            let v = if k == "--require-stopped" {
                "true"
            } else {
                args.next().ok_or("missing value")?
            };
            ensure(
                !v.is_empty() && !v.starts_with("--") && flags.insert(k, v).is_none(),
                "invalid or repeated argument",
            )?;
        }
        Ok(Self(flags))
    }

    fn take(&mut self, k: &'static str) -> Result<&'a str> {
        self.0
            .remove(k)
            .ok_or_else(|| format!("missing {k}").into())
    }

    fn file(&mut self, k: &'static str, ext: &str) -> Result<PathBuf> {
        let p = Path::new(self.take(k)?);
        ensure(
            p.extension().is_some_and(|s| s == ext),
            "unexpected file extension",
        )?;
        schema::validate_key(
            p.file_name()
                .and_then(|s| s.to_str())
                .ok_or("non-UTF8 input")?,
        )?;
        files::existing(p)
    }

    fn done(self) -> Result<()> {
        ensure(self.0.is_empty(), "unsupported argument")
    }
}

fn command(args: &[String]) -> Result<()> {
    let (op, rest) = args.split_first().ok_or(HELP)?;
    if matches!(op.as_str(), "--help" | "-h" | "help") && rest.is_empty() {
        println!("{HELP}");
        return Ok(());
    }
    let mut flags = Flags::parse(rest)?;
    ensure(
        DEDICATED,
        "build a measured package with scripts/l1_deploy.py",
    )?;
    if op.starts_with("owner-") {
        owner::check_entry()?;
    }
    let release = Release::load(flags.take("--expect-build")?)?;
    if op.starts_with("owner-") {
        return owner::command(&release, op, flags);
    }
    if op == "check-topology" {
        let manifest = flags.file("--manifest", "json")?;
        flags.done()?;
        let out = topology::verify_plan_bytes(&files::read(&manifest, schema::MAX_FRAME)?)?;
        println!("{out}");
        ensure(
            out.get("confined").and_then(serde_json::Value::as_bool) == Some(true),
            "authority topology not confined",
        )?;
        return Ok(());
    }
    let store = Path::new(flags.take("--store")?);
    let anchor = Path::new(flags.take("--anchor")?);
    let mut denied = 0;
    let session = if op == "init" {
        let root = files::existing(Path::new(flags.take("--workspace")?))?;
        let config = flags.file("--config", "json")?;
        flags.done()?;
        let store = files::target(store)?;
        let anchor = files::target(anchor)?;
        files::separate(&store, &anchor)?;
        for p in [&store, &anchor] {
            files::separate(p, &root)?;
            files::separate(p, &release.root)?;
        }
        let setup = files::import(
            &root,
            schema::decode(&files::read(&config, schema::MAX_FRAME)?)?,
        )?;
        Session::create(&release, store, anchor, setup)?
    } else {
        ensure(
            matches!(
                op.as_str(),
                "run" | "verify" | "approve" | "export" | "finalize" | "client" | "serve"
            ),
            HELP,
        )?;
        let expected = if op == "verify" {
            flags.0.remove("--expect-head")
        } else {
            Some(flags.take("--expect-head")?)
        };
        if let Some(head) = expected {
            ensure(schema::valid_hash(head), "invalid independent head")?;
        }
        let require_stop = op == "verify" && flags.0.remove("--require-stopped").is_some();
        let timeout = if matches!(op.as_str(), "client" | "serve") {
            Some(ledger::parse_client_timeout(
                flags.0.remove("--timeout-secs"),
            )?)
        } else {
            None
        };
        let socket_path = if op == "serve" {
            Some(files::target(Path::new(flags.take("--socket")?))?)
        } else {
            None
        };
        let allow_pid = if op == "serve" {
            Some(ledger::parse_peer_pid(flags.take("--allow-peer-pid")?)?)
        } else {
            None
        };
        let code = if op == "run" {
            let input = flags.file("--agent", "js")?;
            Some(
                String::from_utf8(files::read(&input, schema::MAX_FRAME)?)
                    .map_err(|_| "program is not UTF-8")?,
            )
        } else {
            None
        };
        let branch = if op == "approve" {
            Some(flags.take("--branch")?)
        } else {
            None
        };
        let output = if op == "export" {
            Some(files::target(Path::new(flags.take("--dest")?))?)
        } else {
            None
        };
        flags.done()?;
        let mut session = Session::load(
            &release,
            files::existing(store)?,
            files::existing(anchor)?,
            expected,
            op == "finalize",
        )?;
        if op == "client" {
            return session.client(timeout.expect("timeout"));
        }
        if let Some(sock) = socket_path {
            let report = session.serve(
                &sock,
                allow_pid.ok_or("missing approved peer")?,
                timeout.expect("timeout"),
            )?;
            println!("{}", session.serve_summary(&report));
            return Ok(());
        }
        if let Some(program) = code {
            denied = session.run(&program)?;
        }
        if let Some(name) = branch {
            session.approve(name.to_owned())?;
        }
        if let Some(dest) = output {
            session.export(&dest)?;
        }
        if require_stop {
            session.require_stopped()?;
        }
        session
    };
    println!("{}", session.summary(denied));
    Ok(())
}

pub(super) fn run(args: &[String]) -> std::result::Result<(), String> {
    command(args).map_err(|e| format!("L1 refused: {e}"))
}
