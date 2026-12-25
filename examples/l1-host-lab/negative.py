"""Regression cases for exactly one managed volume, including reconnects."""
import subprocess
from codex_lab import arguments_for_test
from fixture import (ADMIN, EDIT, READ, STOP, TEST, OLD, KEY, Volume, compact, parse, packet, require)


def exercise(a):
    rows = []
    def test(name, ok):
        require(ok, name)
        rows.append(name)

    def fresh(name):
        return Volume(a.source, a.release, a.pin, a.out / name, include_policy=True)

    def denied(name, raw):
        before = v.head
        row = v.exchange(raw)
        test(name, row["ok"] is False and row["result"] is None and v.head == before)

    def allowed(action):
        require(v.exchange(packet(v.revision, action))["ok"], "expected " + action["op"])

    def refused(name, args, data=None):
        p = subprocess.run(args, cwd="/", env=v.env, input=data or b"", timeout=15, capture_output=True)
        test(name, p.returncode != 0 and b"refused" in p.stderr.lower())

    v = fresh("channels")
    try:
        v.connect()
        for name, action in [("admin", ADMIN), ("receipt", {"op":"test","passed":True}),
                             ("publish", {"op":"push","branch":"main","force":False}),
                             ("fetch", {"op":"fetch","host":"docs.rs"}), ("blind", EDIT),
                             ("wrong object", dict(READ, key="unknown.txt")),
                             ("no path alias", dict(READ, key="../work.txt"))]:
            denied(name, packet(0, action))
        for name, raw in [("port injection", compact(dict(revision=0, action=READ, port=0))),
                          ("forged head", compact(dict(revision=0, action=READ, head="fake"))),
                          ("extra key", packet(0, dict(READ,operator=True))),
                          ("duplicate key", r'{"revision":0,"re\u0076ision":0,"action":{"op":"test"}}'),
                          ("float", packet(0.0, READ)), ("compound json", "{}{}")]:
            denied(name, raw)
        head0 = v.head
        allowed(READ)
        denied("stale revision", packet(0, READ))
        denied("wrong file version", packet(1, dict(EDIT, version=1)))
        refused("second live writer", v.args("client"))
        v.disconnect()
        bad = v.args("client")
        bad[-1] = head0
        refused("previous head", bad)
        v.connect()
        denied("read belongs to old connection", packet(1, EDIT))
        allowed(READ)
        allowed(EDIT)
        denied("duplicate edit", packet(2, EDIT))
        denied("early finish", packet(3, STOP))
        allowed(TEST)
        allowed(STOP)
        test("confirmed after reconnect", v.confirm(5, 3)["stopped"])
        refused("after stop", v.args("client"))
        frames = [r["frame"] for r in parse((v.base / "managed/ledger.json").read_text())["records"]]
        test("host ports", [f["port"] for f in frames] == [0, 1, 1, 1, 1])
        test("guest origin", all(list(f["source"]) == ["agent"] for f in frames))
        test("serials", [f["base"] for f in frames] == list(range(5)))
        v = fresh("budget")
        for size in (43, 57):
            v.connect()
            for _ in range(size):
                allowed(READ)
            v.disconnect()
        v.connect()
        denied("101st charged action", packet(100, READ))
        denied("budget survives reconnect", packet(100, EDIT))
        allowed(STOP)
        v.disconnect()
        state = v.call("verify", "--require-stopped")
        test("100 charged actions + stop", state["spent"] == 100 and state["revision"] == 101)
        v = fresh("boundary")
        refused("truncated", v.args("client"), packet(0, READ).encode())
        refused("oversize", v.args("client"), b"x"*262144+b"\n")
        test("no committed operation", v.call("verify")["revision"] == 0)
        v.connect()
        allowed(dict(READ, key="AGENT-PROTOCOL.md"))
        denied("immutable after read", packet(1, dict(EDIT, key="AGENT-PROTOCOL.md")))
        test("original preserved", (v.base / "unmanaged" / KEY).read_text() == OLD)
    finally:
        v.disconnect(False)
    print(compact({"passed":len(rows), "cases":rows}))


if __name__ == "__main__":
    exercise(arguments_for_test())
