import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SDK_DIR = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = SDK_DIR.parents[1]
sys.path.insert(0, str(SDK_DIR))

from lean_agent_guard import LeanAgentGuard, ProtocolBlockedError  # noqa: E402


PROXY_BIN = str(REPO_ROOT / "proxy/target/release/agent-guard-proxy")
KERNEL_BIN = str(REPO_ROOT / "kernel/.lake/build/bin/agent-guard-kernel")


class TestLeanAgentGuardPythonSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="ag-py-sdk-")
        self.ws = pathlib.Path(self.tmp.name)
        (self.ws / "src").mkdir()
        (self.ws / "src/app.py").write_text("x = 1\n", encoding="utf-8")
        (self.ws / "AGENTS.md").write_text(
            """```agent-protocol
presets: [coding/read-before-edit, work/draft-before-send, work/verifier-gate]
context_anchor: true
```
""",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_decorator_enforces_draft_before_send_and_consume_once(self) -> None:
        with LeanAgentGuard(
            workspace=self.ws,
            session="py-draft-1",
            agent="mail-bot",
            proxy_bin=PROXY_BIN,
            kernel_bin=KERNEL_BIN,
        ) as guard:
            @guard.tool("create_draft")
            def create_draft(title: str):
                return {"draftId": "dr-100", "title": title}

            @guard.tool("send_email")
            def send_email(draftId: str, to: str):
                return {"sent": True, "draftId": draftId, "to": to}

            with self.assertRaises(ProtocolBlockedError) as ctx:
                send_email(draftId="dr-missing", to="a@b.com")
            self.assertIn("work:draft-before-send", str(ctx.exception))

            d = create_draft(title="Hello")
            self.assertEqual(d["draftId"], "dr-100")
            self.assertTrue(send_email(draftId="dr-100", to="a@b.com")["sent"])

            # Single-use draft cannot be sent twice
            with self.assertRaises(ProtocolBlockedError):
                send_email(draftId="dr-100", to="a@b.com")

            chk = guard.checklist()
            self.assertTrue(chk["ok"])
            self.assertEqual(len(chk["rules"]), 3)

        # Offline Lean 4 replay must reproduce 100% of decisions
        res = subprocess.run(
            [PROXY_BIN, "verify-protocol", "--workspace", str(self.ws), "--kernel", KERNEL_BIN, "--session", "py-draft-1"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("VERDICT        : PASS", res.stdout)

    def test_failed_tool_does_not_count_as_evidence_and_world_sync_catches_drift(self) -> None:
        with LeanAgentGuard(
            workspace=self.ws,
            session="py-world-1",
            agent="code-bot",
            proxy_bin=PROXY_BIN,
            kernel_bin=KERNEL_BIN,
        ) as guard:
            @guard.tool("Read")
            def read_file(path: str, fail: bool = False):
                if fail:
                    raise IOError("permission denied")
                return {"content": (self.ws / path).read_text(encoding="utf-8")}

            @guard.tool("Edit")
            def edit_file(path: str, body: str):
                (self.ws / path).write_text(body, encoding="utf-8")
                return {"edited": True}

            # Failed Read must NOT unlock Edit!
            with self.assertRaises(IOError):
                read_file(path="src/app.py", fail=True)
            with self.assertRaises(ProtocolBlockedError):
                edit_file(path="src/app.py", body="x = 2\n")

            # Real Read unlocks Edit
            read_file(path="src/app.py")
            edit_file(path="src/app.py", body="x = 2\n")

            # External process modifies disk file -> World-Sync invalidates Read!
            (self.ws / "src/app.py").write_text("x = 999  # external edit\n", encoding="utf-8")
            with self.assertRaises(ProtocolBlockedError) as ctx:
                edit_file(path="src/app.py", body="x = 3\n")
            self.assertEqual(ctx.exception.world_sync_invalidated, "src/app.py")

            # Re-reading restores permission
            read_file(path="src/app.py")
            self.assertTrue(edit_file(path="src/app.py", body="x = 3\n")["edited"])

        res = subprocess.run(
            [PROXY_BIN, "verify-protocol", "--workspace", str(self.ws), "--kernel", KERNEL_BIN, "--session", "py-world-1"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("WORLD", res.stdout)
        self.assertIn("VERDICT        : PASS", res.stdout)

    def test_concurrent_reservation_and_release_pending(self) -> None:
        with LeanAgentGuard(
            workspace=self.ws,
            session="py-res-1",
            agent="multi-bot",
            proxy_bin=PROXY_BIN,
            kernel_bin=KERNEL_BIN,
        ) as guard:
            guard.pre_check("create_draft", {}, tool_use_id="c1", raise_on_block=True)
            guard.post_commit("create_draft", {}, response={"draftId": "dr-7"}, tool_use_id="c1")

            r1 = guard.pre_check("send_email", {"draftId": "dr-7"}, tool_use_id="s1")
            self.assertTrue(r1["allow"])
            # Concurrent second send BEFORE s1 commits must be blocked!
            r2 = guard.pre_check("send_email", {"draftId": "dr-7"}, tool_use_id="s2")
            self.assertFalse(r2["allow"])
            # Releasing s1 allows s3
            rel = guard.release_pending("s1")
            self.assertTrue(rel["released"])
            r3 = guard.pre_check("send_email", {"draftId": "dr-7"}, tool_use_id="s3")
            self.assertTrue(r3["allow"])

    def test_stop_gate_context_anchor_and_verify(self) -> None:
        (self.ws / "AGENTS.md").write_text(
            "```agent-protocol\npresets: [browser/strict-active-tab]\ncontext_anchor: true\n```\n",
            encoding="utf-8",
        )
        with LeanAgentGuard(
            workspace=self.ws,
            session="py-stop-1",
            agent="browser-bot",
            proxy_bin=PROXY_BIN,
            kernel_bin=KERNEL_BIN,
        ) as guard:
            # Implicit active-tab click blocked before new_page
            with self.assertRaises(ProtocolBlockedError):
                guard.pre_check("click", {"uid": "btn-1"}, raise_on_block=True)

            # Open own page -> pageId 5
            guard.pre_check("new_page", {"url": "https://example.com"}, tool_use_id="p1", raise_on_block=True)
            guard.post_commit("new_page", {"url": "https://example.com"}, response={"pageId": 5}, tool_use_id="p1")

            # Now implicit active-tab click succeeds!
            self.assertTrue(guard.pre_check("click", {"uid": "btn-1"}, tool_use_id="p2")["allow"])
            guard.post_commit("click", {"uid": "btn-1"}, response={"ok": True}, tool_use_id="p2")

            # Context anchor includes Lean 4 Ground-Truth state
            anchor = guard.context_anchor(source="compact")
            self.assertIn("Ground-Truth Memory Anchor (compact)", anchor)
            self.assertIn("own_tab", anchor)

            # Stop-Gate blocks while pageId=5 is still open
            with self.assertRaises(ProtocolBlockedError) as ctx:
                guard.stop_gate(raise_on_block=True)
            self.assertIn("browser:close-own-pages", str(ctx.exception))

            # Closing pageId=5 fulfills obligation AND returns state to foreign_tab
            guard.pre_check("close_page", {"pageId": 5}, tool_use_id="p3", raise_on_block=True)
            guard.post_commit("close_page", {"pageId": 5}, response={"ok": True}, tool_use_id="p3")
            self.assertTrue(guard.stop_gate(raise_on_block=True)["allow"])
            self.assertFalse(guard.pre_check("click", {"uid": "btn-2"})["allow"])

            # Built-in offline verification helper passes
            ver = guard.verify()
            self.assertIn("VERDICT        : PASS", ver)


if __name__ == "__main__":
    unittest.main()
