"""Ensure the handoff theorems reject four independently changed observations."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check


def run(root, data, out):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    original = {name: check.read(data / name) for name in sorted(check.INPUTS)}
    code = check.read(check.TEMPLATE)
    with tempfile.TemporaryDirectory(prefix="l1-handoff-controls-") as work:
        stage = Path(work).resolve() / "stage"
        subprocess.run([sys.executable, "-I", "-B", str(root / "examples/l1-host-lab/stage.py"),
                        "--source", str(root), "--dest", str(stage)], check=True)
        kernel = stage / "kernel"
        with (out / "build.log").open("xb") as target:
            subprocess.run(["lake", "build", "AgentGuard.L1.Runtime.Client"], cwd=kernel,
                           stdout=target, stderr=subprocess.STDOUT, check=True, timeout=600)
        for label, field, old, new, theorem in [
            ("original", None, None, None, None),
            ("denied-as-allowed", "3", b'"ok":false', b'"ok":true', "journal_matches"),
            ("test-count", "7", b'"executed":2', b'"executed":0', "journal_matches"),
            ("old-channel", "frames", b'"base":1,"port":1', b'"base":1,"port":0', "effects_match"),
            ("wrong-export", "exported", b"revision 1", b"revision 2", "fixture"),
        ]:
            trial = stage / label
            inputs = trial / "hdata"
            inputs.mkdir(parents=True)
            test = original.copy()
            if field:
                check.require(test[field].count(old) == 1, "mutation target missing")
                test[field] = test[field].replace(old, new)
                if field.isdecimal():
                    test["journal"] = b"".join(test[str(i)] + b"\n" for i in range(9))
            for name, value in test.items():
                (inputs / name).write_bytes(value)
            script = trial / "Handoff.lean"
            script.write_bytes(code)
            proc = subprocess.run(["lake", "env", "lean", "-R", str(trial), str(script)],
                                  cwd=kernel, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=300)
            (out / (label + ".log")).write_bytes(proc.stdout)
            if theorem:
                source = code.decode()
                start = source.index("theorem " + theorem + " ")
                end = source.find("\ntheorem ", start)
                last = source[:end if end >= 0 else len(source)].count("\n") + 1
                first = source[:start].count("\n") + 1
                check.require(proc.returncode == 1 and
                    any(("Handoff.lean:" + str(n) + ":").encode() in proc.stdout
                        for n in range(first, last + 1)) and b"decide" in proc.stdout,
                    "expected proof failure for " + label)
            else:
                proc.check_returncode()
                check.require(proc.stdout == b"", "unexpected diagnostic")
            print(label, "rejected at " + theorem if theorem else "accepted", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "data", "out"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    base, fixed, dest = args.source.resolve(strict=True), args.data.resolve(strict=True), args.out.resolve()
    check.require(not any(dest.is_relative_to(p) for p in (base, fixed, HERE)),
                  "use an external output directory")
    run(base, fixed, dest)
