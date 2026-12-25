#!/usr/bin/env python3
"""Offline regression using the real release, kernel, sidecar and policy input bytes."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts/live"))
from audit_inputs import audit
from verify_live import require

NAMES = ("contract-client", "contract-research", "contract-digest")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, data):
    if path.exists() and path.read_bytes() == data:
        return
    path.write_bytes(data)


def without_declaration(source, name):
    parts = re.split(r"(?m)(?=^- (?:id|tool|meta): |^```$)", source)
    matches = [p for p in parts if re.match(r"- (?:id|tool|meta): " + re.escape(name) + r"\n", p)]
    require(len(matches) == 1, "Ambiguous declaration " + name)
    return "".join(p for p in parts if p != matches[0])


class Project:
    def __init__(self, base, cli, home, name):
        self.dir = base / ("新项目 " + name + "'s client")
        self.dir.mkdir()
        self.cli = cli
        self.md = self.dir / "AGENT-PROTOCOL.md"
        self.original = (HERE / (name + ".md")).read_text()
        self.source(self.original)
        self.home = home
        self.env = dict(PATH=str(cli.parent) + os.pathsep + os.environ["PATH"], HOME=str(home), LANG="en_US.UTF-8",
                        CODEX_HOME=str(home / "blank-codex"), PYTHONDONTWRITEBYTECODE="1")
        self.setup = ("setup", "--codex" if name == NAMES[0] else "--mcp-only")
        self.session = "daily"
        self.results = []
        self.name = name

    def source(self, text):
        write(self.md, text.encode())

    def call(self, *args, text=None, success=True, env=None):
        p = subprocess.run([self.cli, *args], input=text, stdin=subprocess.DEVNULL if text is None else None,
                           env=env or self.env, cwd=self.dir, text=True, capture_output=True, timeout=30)
        require(p.returncode == 0 if success else p.returncode > 0,
                f"{args[:3]} unexpected exit {p.returncode} {p.stdout[-160:]} {p.stderr[-320:]}")
        return p.stdout if success else p.stdout + p.stderr

    def sidecar(self, payload):
        return json.loads(self.call("protocol-serve", text=json.dumps(payload) + "\n"))

    def versions(self):
        before = self.md.read_bytes()
        self.call(*self.setup)
        inside = dict(self.env, AGENT_GUARD_HOME=str(self.dir / "unsafe-runtime"))
        require("outside" in self.call(*self.setup, "--write", env=inside, success=False), "In-project key store")
        require(not (self.dir / "unsafe-runtime").exists(), "Unsafe runtime written")
        require(not (self.dir / ".codex").exists(), "Preview installed hooks")
        self.call(*self.setup, "--write")
        self.call(*self.setup, "--write")
        require(self.md.read_bytes() == before, "Setup rewrote user policy")
        key = self.home / ".agent-guard/signing.key"
        require(stat.S_IMODE(key.stat().st_mode) == 0o600, "Signing key permissions")
        data = json.loads(self.call("check", "--json"))
        require(data["documentSha256"] == digest(before) and len(data["metas"]) == 3, "Missing Meta rule")
        for kind, name in re.findall(r"^- (id|meta|tool): ([\w:-]+)$", self.original, re.M):
            self.source(without_declaration(self.original, name))
            changed = self.call("check", "--json", success=False)
            require("Reviewed policy changed" in changed or "error" in changed.lower(), "Missing refusal")
            gate = self.sidecar(dict(cmd="stopGate", session=self.session))
            require(not gate.get("ok") and not gate.get("allow"), "Weakened policy used by sidecar")
            self.call(*self.setup, "--write", success=False)
            self.results.append(dict(policy=self.name, removed=name, kind=kind, refused=True))
        self.source(self.original)
        return data

    def drop_lines(self, entries):
        chunks = self.original.splitlines(keepends=True)
        for item in entries:
            if item["policy"] != self.name:
                continue
            index = item["line"] - 1
            self.source("".join(chunks[:index] + chunks[index+1:]))
            self.call("check", "--json", success=False)
            check = self.sidecar(dict(cmd="dispatch", session=self.session, toolUseId="after-omission",
                                      tool="Read", args=dict(path="lean_agent_guard.py")))
            require(check.get("ok") is False and not check.get("issued"), "Omitted source was used")
            item["setup_refused"] = True
        self.source(self.original)
        self.call("check", "--json")

    def change_control(self):
        after = self.original + "\nReviewed copy\n"
        self.source(after)
        self.call(*self.setup, "--write", "--expect-document", "0" * 64, success=False)
        self.call("check", success=False)
        self.call(*self.setup, "--write", "--expect-document", digest(after.encode()))
        require(json.loads(self.call("check", "--json"))["documentSha256"] == digest(after.encode()), "Update lost")
        self.source(self.original)
        self.call("check", success=False)
        self.call(*self.setup, "--write", "--expect-document", digest(self.original.encode()))

    def weakened_witness(self, old, new):
        require(old in self.original, "Missing witness input")
        modified = self.original.replace(old, new, 1)
        self.source(modified)
        result = self.call(*self.setup, "--write", "--expect-document", digest(modified.encode()), success=False)
        require("meta" in result.lower(), "Witness passed or failed for another reason " + result[-395:])
        self.source(self.original)
        self.results.append(dict(policy=self.name, weaker=old, replacement=new, refused=True))

    def guard_cli(self):
        self.source(without_declaration(self.original, "small-release"))
        denial = self.call("codex-exec", "--trust-guard-hooks", "--", "检查 Python SDK", success=False)
        require("Reviewed policy changed" in denial, "Codex started after Meta removal")
        self.source(self.original)
        hooks = self.dir / ".codex/hooks.json"
        original = hooks.read_bytes()
        write(hooks, original.replace(b"codex-hook", b"unexpected-hook", 1))
        refusal = self.call("codex-exec", "--trust-guard-hooks", "--", "核对项目", success=False)
        require("Scoped approval requires" in refusal, "Unreviewed hooks trusted")
        write(hooks, original)
        require("Scoped approval cannot" in self.call("codex-exec", "--trust-guard-hooks", "--",
                                                       "-c", "hooks={}", "核对项目", success=False), "Manual override")
        self.call("codex-exec", "--trust-guard-hooks", "--", "--dangerously-bypass-hook-trust", "核对项目",
                  success=False)
        approval, = (self.home / ".agent-guard/reviewed").glob("*.json")
        backup = approval.with_suffix(".backup")
        approval.rename(backup)
        try:
            require("Missing reviewed workspace policy" in self.call("codex-exec", "--trust-guard-hooks", "--",
                    "检查工作区", success=False), "Missing approval accepted")
        finally:
            backup.rename(approval)
        require("Select a daily launcher" in self.call("task", "核对项目", success=False), "Automatic hook trust")
        self.call(*self.setup, "--trust-guard-hooks", "--write")
        self.call(*self.setup, "--write")
        signed = json.loads(approval.read_text())
        require(signed["reviewed"]["launch"] == {"kind": "coding"}, "Lost daily target")
        write(hooks, original.replace(b"codex-hook", b"unexpected-hook", 1))
        require("Scoped approval requires" in self.call("task", "核对项目", success=False), "Unexpected hooks")
        self.call(*self.setup, "--trust-guard-hooks", "--write", success=False)
        require(hooks.read_bytes() != original, "Unreviewed settings overwritten")
        write(hooks, original)
        for args in (["--service", "unreviewed"], ["--model", "a", "--model", "b"], ["-c", "hooks={}"]):
            result = self.call("task", *args, "核对项目", success=False)
            require("Use task" in result, "Invalid task args escaped validation")
        self.source(without_declaration(self.original, "small-release"))
        require("Reviewed policy changed" in self.call("task", "核对项目", success=False), "Task missed removed rule")
        self.source(self.original)
        self.call("doctor", "--probe-codex", success=False)
        empty = dict(self.env, AGENT_GUARD_SIGNING_KEY="off")
        require("signing key" in self.call("check", env=empty, success=False), "Keyless activation")

    def rejected(self):
        marker = "REDACTION_CHECK_7236"
        argv = ["agent-guard-proxy", "verify", "--help", marker]
        self.call("exec", "--session", "rejections", "--", *argv, success=False)
        text = self.call("verify", "--replay-only", "--session", "rejections")
        h = digest(json.dumps(argv, separators=(",", ":")).encode())
        require(marker not in text and "OUTER" in text and h in text, "Rejection lost its argv identity")
        require("family=guard argc=4" in text, "Lost safe diagnostic metadata")
        self.call("exec", "--session", "unknown", "--", marker, "--help", success=False)
        unknown = self.call("verify", "--replay-only", "--session", "unknown")
        require(marker not in unknown and "family=other argc=2" in unknown, "Unrecognized program leaked")
        files = (self.home / ".agent-guard/protocol").glob("*.jsonl")
        require(not any(marker in p.read_text() for p in files), "Rejected argument leaked")
        help_text = self.call("verify", "--help")
        require("--replay-only" in help_text and "--require-sealed" in help_text, "No static help")
        self.call("exec", "--session", "help", "--", "agent-guard-proxy", "verify", "--help")
        replay = self.call("verify", "--session", "help", "--replay-only")
        require("OUTER" not in replay and "$host:test_pass" not in replay and "Read(" not in replay, "Help earned evidence")
        blocked = self.call("exec", "--session", "rejections", "--", "agents-lean", "verify", "--help",
                            "--all-sessions", success=False)
        require("safeExecBlocked" in blocked, "Extra help arguments permitted")

    def invalid_service(self):
        spec = self.home / "service.json"
        data = dict(name="office", command=sys.executable, args=["-I", str(HERE / "weekly.py")],
                    tools=["run_statistics", "file_brief"])
        cmd = ["codex-mcp", "--service", spec, "--", "整理周报"]
        for diff in (dict(command="relative"), dict(tools=["run_statistics", "run_statistics"]),
                     dict(tools=["unknown"]), dict(close_owned_pages=True), dict(tools=[]),
                     dict(extra=True), dict(tools=["guard_status"]), dict(name="office.local")):
            write(spec, json.dumps(dict(data, **diff)).encode())
            result = self.call(*cmd, success=False)
            require("MCP session" not in result and "Codex" not in result, "Invalid scope launched")
        raw = json.dumps(data).replace('"tools":', '"tools": [], "tools":')
        write(spec, raw.encode())
        require("duplicate" in self.call(*cmd, success=False).lower(), "Repeated field accepted")
        write(spec, json.dumps(data).encode())
        self.source(without_declaration(self.original, "one-final-copy"))
        require("Reviewed policy changed" in self.call(*cmd, success=False), "Missing MCP pin")
        self.source(self.original)
        original = spec.read_bytes()
        local = self.dir / "service.json"
        write(local, original)
        require("outside" in self.call(*self.setup, "--service", local, "--write", success=False), "Writable service")
        linked = self.home / "service-link"
        linked.symlink_to(spec)
        self.call(*self.setup, "--service", linked, "--write", success=False)
        alt = dict(data, command=str(local))
        write(spec, json.dumps(alt).encode())
        self.call(*self.setup, "--service", spec, "--write", success=False)
        write(spec, original)
        configure = (*self.setup, "--service", spec)
        require(digest(original) in self.call(*configure), "Missing configuration digest")
        self.call(*configure, "--expect-service", "0" * 64, "--write", success=False)
        self.call(*configure, "--write")
        self.call(*configure, "--write")
        write(spec, original + b"\n")
        for invocation in (cmd, ["task", "整理周报"]):
            blocked = self.call(*invocation, success=False)
            require("differs from the reviewed" in blocked and "MCP session" not in blocked,
                    "Unreviewed server configuration was launched")
        require("--expect-service" in self.call(*configure, "--write", success=False), "Server drift not blocked")
        self.call(*configure, "--expect-service", digest(spec.read_bytes()), "--write")
        write(spec, original)
        self.call(*self.setup, "--write")
        require("differs from the reviewed" in self.call("task", "整理周报", success=False), "Setup dropped pin")
        self.call(*configure, "--expect-service", digest(original), "--write")
        require("MCP-only" in self.call("codex-exec", "--trust-guard-hooks", "--", "整理周报", success=False),
                "MCP task exposed shell")
        request = dict(cmd="dispatch", session=self.session, tool="file_brief", toolUseId="too-early",
                       args={"edition":"unknown", "commentary":"无根据的报告"})
        gate = self.sidecar(request)
        require(not gate.get("issued") and not gate.get("allow") and
                "new-statistics-per-issue" in str(gate), "Ungrounded report issued")
        missing = dict(request, toolUseId="invalid", args={"edition":123, "extra":"incorrect"})
        denied = self.sidecar(missing)
        require(not denied.get("issued") and not denied.get("allow"), "Malformed arguments accepted")
        expected = digest(json.dumps(["file_brief", missing["args"]], separators=(",", ":"), sort_keys=True).encode())
        decisions = (json.loads(row) for f in (self.home / ".agent-guard/protocol").glob("*.jsonl")
                     for row in f.read_text().splitlines())
        require(any(r.get("requestHash") == expected and r.get("channel") and not r["allow"]
                    for r in decisions if r["kind"] == "check"), "Runtime rejection lost its request")


def initial_setup(root, cli, home):
    """No connection state is shared with the three reviewed workspaces."""
    env = dict(PATH=str(cli.parent) + os.pathsep + os.environ["PATH"], HOME=str(home), LANG="en_US.UTF-8")
    outputs = []
    for profile in ("coding", "browser", "work", "minimal"):
        ws = root / ("clean " + profile)
        ws.mkdir()
        target, instructions = ws / "AGENT-PROTOCOL.md", ws / "AGENTS.md"
        launch = "--codex" if profile == "coding" else "--mcp-only"
        def setup(*flags, ok=False):
            cmd = [cli, "setup", launch, *flags]
            proc = subprocess.run(cmd, cwd=ws, env=env, text=True, capture_output=True, timeout=25)
            require(proc.returncode == 0 if ok else proc.returncode > 0, f"{profile} {flags} {proc.stderr[:170]}")
            return proc.stdout + proc.stderr

        source = b"# Notes\nCheck with the release owner before publishing.\n"
        if profile == "coding":
            for bad in (b"```agent-protocol\n- meta: alone\n```\n", b"```Agent-Protocol\n```\n"):
                write(instructions, bad)
                setup("--profile", profile, "--write")
                require(not target.exists() and instructions.read_bytes() == bad, "Replaced invalid rule file")
            write(instructions, source)
            require("prose only" in setup("--write"), "Silent conversion of human instructions")
        else:
            setup("--write")
        options = ("--profile", profile)
        preview = setup(*options, ok=True)
        pinned = re.search(r"Document SHA-256 ([0-9a-f]{64})", preview)[1]
        setup(*options, "--write", "--expect-document", "0" * 64)
        require(not target.exists() and not (ws / ".codex").exists(), "Wrong pin created project files")
        setup(*options, "--write", "--expect-document", pinned, ok=True)
        require(target.read_text() in preview and digest(target.read_bytes()) == pinned, "Preview differs")
        if profile == "coding":
            require(instructions.read_bytes() == source, "Human file changed")
        saved = ws / "original-copy.md"
        target.rename(saved)
        setup(*options, "--write")
        require(not target.exists(), "Implicitly restored a removed source")
        saved.rename(target)
        outputs.append(dict(profile=profile, reviewed_template=pinned))
    return outputs


def package(archive, root):
    home = root / "new home"
    home.mkdir()
    target = home / ".local/bin"
    env = dict(PATH=os.environ["PATH"], HOME=str(home), LANG="en_US.UTF-8")
    cmd = ["bash", ROOT / "scripts/install.sh", "--from-archive", archive]
    standalone = root / "no-companion.tar.gz"
    write(standalone, archive.read_bytes())
    missing = subprocess.run([*cmd[:-1], standalone], env=env, text=True, capture_output=True)
    require(missing.returncode > 0 and "Missing checksum" in missing.stderr and not (target / "agents-lean").exists(),
            "Unsigned release without any digest installed")
    wrong = subprocess.run([*cmd, "--sha256", "0" * 64], env=env, text=True, capture_output=True)
    require(wrong.returncode > 0 and "mismatch" in wrong.stderr and not (target / "agents-lean").exists(),
            "Invalid archive installed")
    actual = digest(archive.read_bytes())
    subprocess.run([*cmd, "--sha256", actual], env=env, check=True, capture_output=True)
    return home, target / "agents-lean"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    results = []
    with tempfile.TemporaryDirectory(prefix="first-check-") as directory:
        root = Path(directory).resolve()
        home, cli = package(args.archive.resolve(strict=True), root)
        lines = audit(cli, HERE, NAMES)
        for name in NAMES:
            p = Project(root, cli, home, name)
            data = p.versions()
            p.drop_lines(lines)
            p.change_control()
            if name == NAMES[0]:
                p.guard_cli()
                p.rejected()
                p.weakened_witness("  max: 4", "  max: 5")
                p.weakened_witness("  require: Write, Edit, MultiEdit", "  require: Read")
                p.weakened_witness("coding/read-before-edit, coding/test-before-stop", "coding/read-before-edit")
            elif name == NAMES[1]:
                p.weakened_witness("  max: 3", "  max: 4")
                p.weakened_witness("  require_when: out.snapshot.id exists and ", "  require_when: ")
                p.weakened_witness("browser/strict-active-tab", "browser/own-page")
            else:
                p.invalid_service()
                p.weakened_witness("  valid_for_secs: 600", "  valid_for_secs: 601")
                p.weakened_witness("  consume_once: true", "  consume_once: false")
                p.weakened_witness("  max: 1", "  max: 2")
                p.weakened_witness("  where: earlier.out.edition == this.arg.edition\n", "")
                p.weakened_witness("  effect: write", "  effect: read")
                p.weakened_witness("  require_when: out.persisted == true and out.receipt exists and out.digest exists",
                                   "  require_when: out.persisted == true")
            results.extend(p.results)
            print(name, len(data["rules"]), "expanded rules,", len(data["metas"]), "metas checked")
        require(all(r.get("setup_refused") for r in lines), "Incomplete first-use omission coverage")
        records = list((home / ".agent-guard/reviewed").glob("*.json"))
        require(len(records) == len(NAMES), "Missing separate approval records")
        setup_checks = initial_setup(root, cli, home)
        for record in records:
            updated = json.loads(record.read_text())
            updated["reviewed"]["documentSha256"] = "0"*64
            write(record, json.dumps(updated).encode())
        require("Invalid operator" in p.call("check", success=False), "Modified approval accepted")
    summary = dict(omissions=len(lines), by_outcome=dict(Counter(r["outcome"] for r in lines)),
                   declarations=sum("removed" in r for r in results), weakened=sum("weaker" in r for r in results))
    with args.out.open("x") as f:
        json.dump(dict(summary=summary, lines=lines, changes=results, templates=setup_checks), f, indent=2, ensure_ascii=False)
    print("PASS", summary)


if __name__ == "__main__":
    main()
