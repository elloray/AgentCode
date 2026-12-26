"""Collect an offline observation from a NEW two-file synthetic registration only."""
import secrets
import subprocess
import sys

from l1_external.bundle import GRADE, LIMITS
from l1_external.journal import immutable, name
from l1_managed.common import BASE_ENV, digest, ensure, parse, sha
from l1_managed.storage import POLICY_NAME, bounded, fingerprint, fresh
from .support import BASIC, CHECK, ROOT, STOP, TASK, Fixture, packet

KEY = "src/add.py"
BEFORE = "def add(a, b):\n    return a - b\n"
AFTER = "def add(a, b):\n    return a + b\n"
ACTIONS = [dict(op="read", key=KEY), dict(op="edit", key=KEY, text=AFTER, version=0), CHECK, STOP]
KINDS = ["open", *(["select", "drain"] * 4), "close", "review", "approve", "claim", "applied"]


def run_client(f, client, installation, pin):
    if client == "pipe":
        events, transcript = [], []
        with f.pipe() as (process, wire):
            ready = wire.receive(30)
            ensure(ready == dict(event="ready", revision=0, files=[POLICY_NAME, KEY]), "bad handshake")
            for i, action in enumerate(ACTIONS):
                raw = packet(i + 1, i, action).encode()
                wire.write(raw + b"\n")
                answer = wire.line(60)
                reply = parse(answer)
                transcript.append(dict(request=sha(raw), reply=sha(answer)))
                events.append(dict(packet=sha(raw), reply=digest(reply), revision=reply["revision"],
                                   op=action["op"], ok=reply["ok"]))
            process.stdin.close()
            ensure(process.wait(30) == 0, "data port did not close")
        return dict(grade=GRADE, authoritative=False, client=dict(client="pipe", events=events),
                    transcript=transcript)
    ensure(client in ("codex", "vim") and installation and pin, "measured client required")
    cmd = [sys.executable, "-I", "-S", "-B", ROOT / "scripts/l1_authority_client.py", client,
           "--installation", installation, "--expect-install", fingerprint(pin),
           "--grade", GRADE, "--release", f.release.path, "--expect-build", f.release.pin,
           "--home", f.home, "--expect-origin", f.origin, "--expect-epoch", "0", "--floor", f.origin]
    cmd.extend(["--task", TASK] if client == "codex" else ["--script", ROOT / "examples/l1-external/fix.vim"])
    result = subprocess.run(cmd, input=b"", check=False, capture_output=True, timeout=900, cwd="/", env=BASE_ENV)
    fresh(f.base / "client.stderr", result.stderr)
    fresh(f.base / "client.json", result.stdout)
    ensure(result.returncode == 0, "measured client failed")
    return parse(result.stdout)


def automatic_demo(release, work, client, installation=None, pin=None):
    """Only this new, known synthetic diff may be auto-approved. No arbitrary home or project."""
    f = Fixture(release, work, BASIC, init=False)
    birth = f.cli("enroll", "--project", f.src, "--spec", f.base / "spec.json",
                  "--expect-spec", digest(BASIC))
    f.origin = fingerprint(birth["origin"])
    f.log = f.reopen()
    app = run_client(f, client, installation, pin)
    seen = f.inspect()
    review = f.cli("review", "--expect-epoch", "0", "--ttl", "600", "--floor", seen["floor"])
    ensure(seen["stopped"] is True and seen["tested"] is True and seen["rows"] == 10
           and seen["publication"] == "unissued" and seen["position"] == 4 and seen["spent"] == 2
           and review["changes"] == [dict(key=KEY, before=BEFORE, after=AFTER, version=1)]
           and review["old"] == seen["current"] and review["ref"] == "refs/heads/main"
           and review["destination"] == f.log.reg["repository"]["repository"]
           and review["cases"] == [["text", KEY, AFTER]], "not the fixed synthetic outcome")
    approval = f.cli("approve", "--expect-review", review["review"], "--floor", review["floor"])
    issued = f.cli("publish", "--expect-approval", approval["approval"], "--floor", approval["floor"])
    f.cli("publish", "--expect-approval", approval["approval"], status=2)
    final = f.cli("inspect", "--challenge", secrets.token_hex(32), "--floor", issued["floor"])
    ensure(final["current"] == issued["commit"] == review["commit"] and final["floor"] == issued["floor"]
           and final["publication"] == "applied" and final["rows"] == len(KINDS)
           and bounded(f.src / KEY).decode() == BEFORE, "unexpected final state")
    records = []
    with f.log.transaction(floor=issued["floor"]):
        ensure(f.log.state.applied and f.log.state.tip == final["floor"], "missing final confirmation")
        for i in range(len(KINDS)):
            # Save literal readbacks, not another rendering of a parsed vote.
            records.append([immutable(d / name(i, KINDS[i])).decode() for d in f.log.dirs])
    release.check()
    return dict(schema="agentcode/observation/1", grade=GRADE, guarantees=LIMITS, client=app,
                installation=pin if client != "pipe" else None, release=release.m, build=release.pin,
                origin=f.origin, repository=f.log.reg["repository"], seen=seen, review=review,
                approval=approval, issued=issued, final=final, records=records)
