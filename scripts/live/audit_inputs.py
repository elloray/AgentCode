#!/usr/bin/env python3
"""Check every one-line omission against the exact policies used by live tasks."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def audit(exe, policies, names=("coding-repair", "docs-review", "handoff", "dependency-review")):
    results = []
    with tempfile.TemporaryDirectory(prefix="agents-lean-policy-") as root:
        work = Path(root).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_GUARD_EXPECT_POLICY")}
        env.pop("AGENT_GUARD_EXPECT_DOCUMENT_SHA256", None)
        env.update(AGENT_GUARD_HOME=str(work / "runtime"), AGENT_GUARD_NO_USER_MCP="1")

        def check(sample, **pins):
            return subprocess.run([exe, "check", "--agents-md", sample, "--json"], cwd=work, text=True,
                                  env=dict(env, **pins), capture_output=True, timeout=20)

        for name in names:
            source = policies / (name + ".md")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            pin = dict(AGENT_GUARD_EXPECT_DOCUMENT_SHA256=digest, AGENT_GUARD_EXPECT_POLICY_WORKSPACE=str(work))
            original = check(source, **pin)
            original.check_returncode()
            ref = json.loads(original.stdout)
            if ref["documentSha256"] != digest or ref["ok"] is not True:
                raise RuntimeError(f"Unverified source {name}")
            lines = source.read_bytes().splitlines(keepends=True)
            in_block = False
            for i, line in enumerate(lines):
                label = line.decode().strip()
                if label.startswith("```"):
                    in_block = label == "```agent-protocol"
                    continue
                if not in_block or not label or label.startswith("#"):
                    continue
                path = work / f"{name}-{i+1}.md"
                path.write_bytes(b"".join(lines[:i] + lines[i+1:]))
                trial = check(path)
                pinned = check(path, **pin)
                if pinned.returncode <= 0 or trial.returncode < 0:
                    raise RuntimeError(f"Changed source accepted or checker crashed at {name}:{i+1}")
                outcome = "invalid"
                if trial.returncode == 0:
                    data = json.loads(trial.stdout)
                    if (data["documentSha256"] != hashlib.sha256(path.read_bytes()).hexdigest()
                            or "pinned SHA-256" not in pinned.stdout + pinned.stderr):
                        raise RuntimeError(f"Missing document check at {name}:{i+1}")
                    outcome = "policy_changed" if ref["policyHash"] != data["policyHash"] else "same_default"
                results.append(dict(policy=name, line=i+1, deleted=label, outcome=outcome,
                                    pinned_exit=pinned.returncode))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="New JSON report")
    parser.add_argument("--policies", type=Path, default=ROOT / "examples")
    args = parser.parse_args()
    exe = os.getenv("AGENT_GUARD_PROXY", ROOT / "proxy/target/release/agent-guard-proxy")
    results = audit(exe, args.policies.resolve())
    if not results or {r["policy"] for r in results} != {"coding-repair", "docs-review", "handoff", "dependency-review"}:
        raise RuntimeError("Incomplete coverage")
    print(f"{len(results)} pinned changes rejected", dict(Counter(r["outcome"] for r in results)))
    for row in results:
        if row["outcome"] == "same_default":
            print(row["policy"], row["line"], row["deleted"])
    if args.out:
        with args.out.open("x", encoding="utf-8") as file:
            json.dump(results, file, ensure_ascii=False, indent=2)
            file.write("\n")


if __name__ == "__main__":
    main()
