"""
Agents.lean Zero-Dependency Python SDK.

Wraps the long-lived `agent-guard-proxy protocol-serve` NDJSON sidecar (backed by the
compiled Lean 4 universal protocol kernel) so any Python agent framework (LangGraph,
OpenAI Agents SDK, AutoGen, CrewAI, or custom WorkAgents) gets sub-millisecond
formally verified Pre-Check / Post-Commit / Concurrent-Reservation enforcement in 3 lines:

    from lean_agent_guard import LeanAgentGuard

    with LeanAgentGuard(workspace=".", session="task-1", agent="worker-1") as guard:
        @guard.tool("send_email")
        def send_email(draftId: str, to: str):
            ...
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


class ProtocolBlockedError(RuntimeError):
    """Raised when the Lean 4 protocol kernel blocks a tool invocation."""

    def __init__(
        self,
        tool: str,
        violations: List[Dict[str, Any]],
        seq: Optional[int] = None,
        world_sync_invalidated: Optional[str] = None,
    ) -> None:
        self.tool = tool
        self.violations = violations
        self.seq = seq
        self.world_sync_invalidated = world_sync_invalidated
        ids = ", ".join(v.get("id", "?") for v in violations)
        hints = "; ".join(v.get("hint", "") for v in violations if v.get("hint"))
        super().__init__(
            f"[BLOCKED by Agents.lean] tool='{tool}' violated [{ids}] (log #{seq}): {hints}"
        )


class LeanAgentGuard:
    """Thread-safe, zero-dependency client for `agent-guard-proxy protocol-serve`."""

    def __init__(
        self,
        workspace: str | os.PathLike[str] = ".",
        *,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        agents_md: Optional[str | os.PathLike[str]] = None,
        proxy_bin: Optional[str | os.PathLike[str]] = None,
        kernel_bin: Optional[str | os.PathLike[str]] = None,
        wait_approval_secs: Optional[int] = None,
    ) -> None:
        self.workspace = str(Path(workspace).resolve())
        self.session = session
        self.agent = agent
        self.agents_md = str(agents_md) if agents_md is not None else None
        self.proxy_bin = str(proxy_bin or os.environ.get("AGENT_GUARD_PROXY", "agent-guard-proxy"))
        self.kernel_bin = str(kernel_bin) if kernel_bin is not None else os.environ.get("AGENT_GUARD_KERNEL")
        self.wait_approval_secs = wait_approval_secs
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None

    def start(self) -> "LeanAgentGuard":
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self
            cmd = [self.proxy_bin, "protocol-serve", "--workspace", self.workspace]
            if self.agents_md:
                cmd.extend(["--agents-md", self.agents_md])
            if self.kernel_bin:
                cmd.extend(["--kernel", self.kernel_bin])
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            return self

    def close(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def __enter__(self) -> "LeanAgentGuard":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.start()
        with self._lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.stdout is None:
                raise RuntimeError("LeanAgentGuard sidecar is not running (fail-closed)")
            line = json.dumps(payload, separators=(",", ":")) + "\n"
            proc.stdin.write(line)
            proc.stdin.flush()
            resp_line = proc.stdout.readline()
            if not resp_line:
                err = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"LeanAgentGuard sidecar closed unexpectedly (fail-closed): {err.strip()}")
            resp = json.loads(resp_line)
            if not resp.get("ok"):
                raise RuntimeError(f"LeanAgentGuard protocol error (fail-closed): {resp.get('error', resp)}")
            return resp

    def pre_check(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        *,
        tool_use_id: Optional[str] = None,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        wait_approval_secs: Optional[int] = None,
        ts: Optional[int] = None,
        raise_on_block: bool = False,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
            "cmd": "preCheck",
            "tool": tool,
            "args": args or {},
        }
        sid = session if session is not None else self.session
        aid = agent if agent is not None else self.agent
        wsecs = wait_approval_secs if wait_approval_secs is not None else self.wait_approval_secs
        if sid:
            req["session"] = sid
        if aid:
            req["agent"] = aid
        if tool_use_id:
            req["toolUseId"] = tool_use_id
        if wsecs is not None:
            req["waitApprovalSecs"] = wsecs
        if ts is not None:
            req["ts"] = ts
        resp = self._send(req)
        if raise_on_block and not resp.get("allow", False):
            raise ProtocolBlockedError(
                tool=tool,
                violations=resp.get("violations", []),
                seq=resp.get("seq"),
                world_sync_invalidated=resp.get("worldSyncInvalidated"),
            )
        return resp

    def post_commit(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        *,
        response: Any = None,
        tool_use_id: Optional[str] = None,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
            "cmd": "postCommit",
            "tool": tool,
            "args": args or {},
            "response": response if response is not None else {"ok": True},
        }
        sid = session if session is not None else self.session
        aid = agent if agent is not None else self.agent
        if sid:
            req["session"] = sid
        if aid:
            req["agent"] = aid
        if tool_use_id:
            req["toolUseId"] = tool_use_id
        if ts is not None:
            req["ts"] = ts
        return self._send(req)

    def release_pending(
        self,
        tool_use_id: str,
        *,
        session: Optional[str] = None,
        agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {"cmd": "releasePending", "toolUseId": tool_use_id}
        sid = session if session is not None else self.session
        aid = agent if agent is not None else self.agent
        if sid:
            req["session"] = sid
        if aid:
            req["agent"] = aid
        return self._send(req)

    def host_signal(
        self,
        signal: str,
        args: Optional[Dict[str, Any]] = None,
        *,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {
            "cmd": "hostSignal",
            "signal": signal,
            "args": args or {},
        }
        sid = session if session is not None else self.session
        aid = agent if agent is not None else self.agent
        if sid:
            req["session"] = sid
        if aid:
            req["agent"] = aid
        if ts is not None:
            req["ts"] = ts
        return self._send(req)

    def status(self, *, session: Optional[str] = None) -> Dict[str, Any]:
        req: Dict[str, Any] = {"cmd": "status"}
        sid = session if session is not None else self.session
        if sid:
            req["session"] = sid
        return self._send(req)

    def checklist(self, *, session: Optional[str] = None) -> Dict[str, Any]:
        req: Dict[str, Any] = {"cmd": "checklist"}
        sid = session if session is not None else self.session
        if sid:
            req["session"] = sid
        return self._send(req)

    def stop_gate(
        self,
        *,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        raise_on_block: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate Lean 4 `obligate` Stop-Gate (`$lifecycle:stop`) before ending an agent turn."""
        req: Dict[str, Any] = {"cmd": "stopGate"}
        sid = session if session is not None else self.session
        aid = agent if agent is not None else self.agent
        if sid:
            req["session"] = sid
        if aid:
            req["agent"] = aid
        resp = self._send(req)
        if raise_on_block and not resp.get("allow", False):
            raise ProtocolBlockedError(
                tool="$lifecycle:stop",
                violations=resp.get("violations", []),
                seq=resp.get("seq"),
            )
        return resp

    def context_anchor(
        self,
        *,
        session: Optional[str] = None,
        source: str = "sdk",
    ) -> str:
        """Fetch deterministic Lean 4 Ground-Truth Memory Anchor for anti-compaction prompt injection."""
        req: Dict[str, Any] = {"cmd": "contextAnchor", "source": source}
        sid = session if session is not None else self.session
        if sid:
            req["session"] = sid
        resp = self._send(req)
        return str(resp.get("contextAnchor", ""))

    def verify(
        self,
        *,
        session: Optional[str] = None,
        require_sig: bool = False,
        all_sessions: bool = False,
    ) -> str:
        """Run offline cryptographic + Lean 4 replay verification (`verify-protocol`)."""
        cmd = [self.proxy_bin, "verify-protocol", "--workspace", self.workspace]
        if self.agents_md:
            cmd.extend(["--agents-md", self.agents_md])
        if self.kernel_bin:
            cmd.extend(["--kernel", self.kernel_bin])
        if all_sessions:
            cmd.append("--all-sessions")
        else:
            sid = session if session is not None else self.session
            if sid:
                cmd.extend(["--session", sid])
        if require_sig:
            cmd.append("--require-sig")
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"LeanAgentGuard offline verification FAILED (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        return res.stdout

    def tool(
        self,
        name: Optional[str] = None,
        *,
        session: Optional[str] = None,
        agent: Optional[str] = None,
        wait_approval_secs: Optional[int] = None,
    ) -> Callable[[F], F]:
        """Decorator enforcing Pre-Check -> Execute -> Post-Commit (with auto-release on crash)."""

        def decorator(fn: F) -> F:
            tool_name = name or fn.__name__
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                call_args = dict(bound.arguments)
                tid = f"py-{uuid.uuid4().hex[:12]}"
                self.pre_check(
                    tool_name,
                    call_args,
                    tool_use_id=tid,
                    session=session,
                    agent=agent,
                    wait_approval_secs=wait_approval_secs,
                    raise_on_block=True,
                )
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:
                    # Commit real failure (ok=False, never counts as evidence) and clear reservation.
                    try:
                        self.post_commit(
                            tool_name,
                            call_args,
                            response={"isError": True, "error": str(exc)},
                            tool_use_id=tid,
                            session=session,
                            agent=agent,
                        )
                    except Exception:
                        try:
                            self.release_pending(tid, session=session, agent=agent)
                        except Exception:
                            pass
                    raise

                commit_resp = result if isinstance(result, dict) else {"result": result}
                self.post_commit(
                    tool_name,
                    call_args,
                    response=commit_resp,
                    tool_use_id=tid,
                    session=session,
                    agent=agent,
                )
                return result

            return wrapper  # type: ignore[return-value]

        return decorator


# Canonical alias matching the Agents.lean project name (while preserving LeanAgentGuard)
AgentsLean = LeanAgentGuard
