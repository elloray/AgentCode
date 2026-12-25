"""Same head, new channel. Vim must not inherit Codex's read."""
import codex_lab
import vim_lab
from fixture import Volume, compact, parse, require

if __name__ == "__main__":
    opts = codex_lab.arguments_for_test(True)
    volume = Volume(opts.source, opts.release, opts.pin, opts.out / "host")
    first = codex_lab.exercise(opts.codex.resolve(strict=True), volume, opts.out, handoff=True)
    second = vim_lab.exercise(volume, opts.out, handoff=True)
    ledger = parse((volume.base / "managed/ledger.json").read_bytes())
    ports = [r["frame"]["port"] for r in ledger["records"]]
    require(ports == [0, 1, 1, 1, 1], "reused client ports")
    print(compact(dict(codex=first, vim=second, ports=ports)))
