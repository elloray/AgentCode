"""Replay a real signed log in a second process without the signing key."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

if not Path(__file__).with_name("lean_agent_guard.py").is_file():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk/python"))
from lean_agent_guard import LeanAgentGuard


class ArchivedInspection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        project = home / "service"
        project.mkdir()
        rules = project / "AGENT-PROTOCOL.md"
        rules.write_text("```agent-protocol\n- id: approvals\n  limit: issue\n  max: 2\n```\n")
        self.doc = hashlib.sha256(rules.read_bytes()).hexdigest()
        proxy = (os.environ.get("AGENT_GUARD_PROXY") or shutil.which("agent-guard-proxy")
                 or str(Path(__file__).resolve().parents[2] / "proxy/target/release/agent-guard-proxy"))
        kernel = os.environ.get("AGENT_GUARD_KERNEL")
        original = {k: v for k, v in os.environ.items() if not k.startswith(("AGENT_GUARD_", "CODEX_", "OPENAI_"))}
        original.update(HOME=str(home), AGENT_GUARD_HOME=str(home / "runtime"),
                        AGENT_GUARD_USER_HOME=str(home), AGENT_GUARD_NO_USER_MCP="1")
        self.addCleanup(os.environ.update, os.environ.copy())
        self.addCleanup(os.environ.clear)
        os.environ.clear()
        os.environ.update(original)
        subprocess.run([proxy, "keygen"], cwd=project, check=True, capture_output=True)
        self.guard = LeanAgentGuard(workspace=project, session="original", proxy_bin=proxy,
                                    kernel_bin=kernel, finish_on_exit=False)
        with self.guard as current:
            self.head = current.finish()["chainHead"]
        os.environ["AGENT_GUARD_SIGNING_KEY"] = "off"

    def test_decisions_without_authentication(self):
        view = self.guard.verify(replay_only=True, expected_head=self.head, expected_document=self.doc)
        self.assertIn("Replay         : PASS", view)
        self.assertIn("INCOMPLETE", view)
        self.assertIn("unverified-signatures", view)
        self.assertNotIn("L1 verification: PASS", view)

    def test_strict_verification_cannot_be_downgraded(self):
        with self.assertRaises(RuntimeError):
            self.guard.verify()
        with self.assertRaises((ValueError, RuntimeError)):
            self.guard.verify(require_complete=True, replay_only=True)
        with self.assertRaises((ValueError, RuntimeError)):
            self.guard.verify(require_sealed=True, replay_only=True)
        with self.assertRaises((ValueError, RuntimeError)):
            self.guard.verify(require_sig=True, replay_only=True)
        with self.assertRaises(RuntimeError):
            self.guard.verify(replay_only=True, expected_head="1"*64)
        with self.assertRaises(RuntimeError):
            self.guard.verify(replay_only=True, expected_document="2"*64)


if __name__ == "__main__":
    unittest.main()
