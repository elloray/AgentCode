"""Exercise the actual decorator, sidecar, Lean kernel and local file lookup."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from lean_agent_guard import LeanAgentGuard, ProtocolBlockedError


class DynamicToolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        os.environ["AGENT_GUARD_HOME"] = str(root / "runtime")
        (root / "AGENT-PROTOCOL.md").write_text("""```agent-protocol
mode: enforce
- id: block-private-archive
  deny: lookup
  when: arg.collection == "private"
```
""")
        self.guard = LeanAgentGuard(workspace=root, session="keyword-lookup")
        self.addCleanup(self.guard.close)
        self.calls = []

    def lookup(self, limit=5, **fields):
        self.calls.append((fields["collection"], limit))
        data = Path(__file__).with_name("lean_agent_guard.py").read_bytes()
        return dict(ok=True, digest=hashlib.sha256(data).hexdigest())

    def test_keywords(self):
        lookup = self.guard.tool("lookup")(self.lookup)
        self.assertEqual(len(lookup(collection="public")["digest"]), 64)
        with self.assertRaises(ProtocolBlockedError):
            lookup(collection="private")
        self.assertEqual(self.calls, [("public", 5)])
        self.assertTrue(self.guard.finish()["allow"])

    async def test_async_keywords(self):
        @self.guard.tool("lookup")
        async def lookup(limit, /, **fields):
            return self.lookup(limit, **fields)
        await lookup(7, collection="public")
        with self.assertRaises(ProtocolBlockedError):
            await lookup(7, collection="private")
        with self.assertRaises(TypeError):
            await lookup(7, limit=9, collection="public")
        self.assertEqual(self.calls, [("public", 7)])
        self.assertTrue(self.guard.finish()["allow"])
