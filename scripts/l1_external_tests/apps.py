"""Opt-in installed, enrolled applications. No model or editor downloads."""
from types import SimpleNamespace

import l1_authority_client as adapter
from l1_external.bundle import GRADE
from l1_external.journal import enroll
from l1_external_proof import CONTROLS, bind
import l1_managed as pkg
from l1_managed import codex, desktop, installation, observed
from l1_managed.common import digest, encode, sha
from l1_managed.model import Turn, endpoint
from l1_managed.storage import POLICY_NAME, fresh
from .observation import automatic_demo
from .support import CHECK, EDIT, READ, STOP, Case


class Apps(Case):
    installation = None
    pin = None

    def setup_client(self, f):
        files = adapter.l1_workspace.sources()
        settings = installation.Settings(self.installation, self.pin, {k: sha(v) for k, v in files.items()})
        settings.recheck()
        args = SimpleNamespace(grade=GRADE, release=self.release.path, expect_build=self.release.pin,
                               home=f.home, expect_origin=f.origin, expect_epoch=0, floor=f.origin)
        controls, _ = adapter.control_paths(args, pkg)
        self.assertEqual(list(controls), list(CONTROLS))
        return settings, args, controls

    def test_app_server(self):
        # A fixed offline responder deliberately attempts an illegal first write, then recovers.
        f = self.fixture()
        settings, args, controls = self.setup_client(f)
        actions = iter([EDIT, READ, EDIT, CHECK, STOP])
        with adapter.connect(args, pkg) as conn, (self.area / "server.stderr").open("xb") as err:
            turn = Turn("Run the bounded local transaction.", lambda _: next(actions), conn.revision, 7)
            with endpoint(turn) as (port, url), codex.app(settings.codex, port, url, err) as (app, work):
                observed.verify(app.process, settings.codex, controls.values())
                probes = app.probe(work, controls)
                result = app.run(work, turn, conn.exchange)
        settings.recheck()
        self.assertEqual([x["ok"] for x in result["events"]], [False, True, True, True, True])
        self.assertEqual(result["outcome"]["reason"], "stopped")
        self.assertEqual(len(probes), 15)
        self.assertEqual(sum(p["allowed"] for p in probes), 2)
        view = f.inspect()
        self.assertEqual((view["position"], view["spent"], view["stopped"]), (4, 2, True))
        self.record(probes=probes, status=view, responder="fixed", result=result, stream=conn.transcript)

    def test_sublime(self):
        key = "src/sample.c"
        spec = dict(files=[POLICY_NAME, key, "x"], vacant=[], tests=[
            dict(kind="text", key=key, expected="int main() { return 0; }\n"),
            dict(kind="text", key="x", expected="b")])
        f = self.fixture(spec, init=False)
        fresh(f.src / key, b"int main() { return nope; }\n")
        f.origin = enroll(self.release, f.home, f.src, spec, (None,) * 3)
        settings, args, controls = self.setup_client(f)
        with adapter.connect(args, pkg) as conn, (self.area / "sublime.stderr").open("xb") as err:
            result = desktop.run(settings, controls, conn, key, exercise=True, errors=err)
        settings.recheck()
        view = f.inspect()
        self.assertEqual((view["position"], view["spent"], view["tested"], view["stopped"]), (5, 3, True, True))
        self.assertEqual([e["count"] for e in result["events"] if e["op"] == "diagnostics"], [1, 0])
        self.assertEqual([e["op"] for e in result["events"] if e["op"] != "diagnostics"],
                         ["read", "edit", "read", "test", "stop"])
        self.assertEqual((f.src / key).read_bytes(), b"int main() { return nope; }\n")
        self.record(status=view, result=result, stream=conn.transcript)

    def measured_client(self, name):
        self.count += 1
        data = automatic_demo(self.release, self.area / "synthetic", name, self.installation, self.pin)
        self.assertEqual(data["client"]["client"]["client"], name)
        self.assertEqual(bind(data)["commit"].decode(), data["final"]["current"])
        fresh(self.area / "run.json", encode(data))
        self.record(run=digest(data), installation=self.pin, observations=data["client"],
                    floor=data["final"]["floor"])

    def test_vim(self):
        self.measured_client("vim")

    def test_codex(self):
        self.measured_client("codex")
