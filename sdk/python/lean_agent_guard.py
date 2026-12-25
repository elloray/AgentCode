"""
Agents.lean Zero-Dependency Python SDK.

Wraps the long-lived `agent-guard-proxy protocol-serve` NDJSON sidecar (backed by the
compiled Lean 4 universal protocol kernel) so any Python agent framework (LangGraph,
OpenAI Agents SDK, AutoGen, CrewAI, or custom WorkAgents) can check calls, commit execution receipts and manage pending reservations:

    from lean_agent_guard import LeanAgentGuard

    with LeanAgentGuard(workspace=".", session="task-1", agent="worker-1") as guard:
        @guard.tool("send_email")
        def send_email(draftId: str, to: str):
            ...
"""

from __future__ import annotations

import copy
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
        finish_on_exit: bool = True,
    ) -> None:
        self.workspace = str(Path(workspace).resolve())
        self.finish_on_exit = finish_on_exit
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

    def finish(self) -> Dict[str, Any]:
        """End the task with a mandatory gate. close() only stops the transport."""
        try:
            return self.stop_gate(raise_on_block=True)
        finally:
            self.close()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None and self.finish_on_exit:
            self.finish()
        else:
            self.close()

    def _send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.start()
        with self._lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.stdout is None:
                raise RuntimeError("LeanAgentGuard sidecar is not running (fail-closed)")
            line = json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n"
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
        dispatch: bool = False,
    ) -> Dict[str, Any]:
        """Reserve a call, or request a one-use dispatch for immediate execution."""
        req: Dict[str, Any] = {
            "cmd": "dispatch" if dispatch else "preCheck",
            "tool": tool,
            "args": {} if args is None else args,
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
        if dispatch and resp.get("allow") and resp.get("issued") is not True:
            raise RuntimeError("The sidecar did not issue an L1 dispatch")
        if raise_on_block and not resp.get("allow", False):
            raise ProtocolBlockedError(
                tool=tool,
                violations=resp.get("violations", []),
                seq=resp.get("seq"),
                world_sync_invalidated=resp.get("worldSyncInvalidated"),
            )
        return resp

    def l1_snapshot(self, *, session: Optional[str] = None) -> Dict[str, Any]:
        """Read a versioned, payload-free view of a recorded L1 prefix."""
        return self._send({"cmd": "l1Snapshot", "session": session if session is not None else self.session})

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
            "args": {} if args is None else args,
            "response": response,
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
            "args": {} if args is None else args,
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
        require_complete: bool = False,
        expected_head: Optional[str] = None,
        expected_document: Optional[str] = None,
        require_l1: bool = False,
        require_sealed: bool = False,
        l1_reference: Optional[str] = None,
        replay_only: bool = False,
    ) -> str:
        """Verify offline, or inspect historical decisions with replay_only=True.

        Replay can succeed with unverified signatures. Its report is for
        inspection only. Expected chain head and document checks still apply.
        """
        cmd = [self.proxy_bin, "verify", "--workspace", self.workspace]
        if not isinstance(replay_only, bool):
            raise TypeError("replay_only must be a boolean")
        if replay_only:
            if require_sig or require_complete or require_sealed or require_l1 or l1_reference is not None:
                raise ValueError("replay_only cannot be combined with strict verification requirements")
            cmd.append("--replay-only")
        if self.agents_md:
            cmd.extend(["--agents-md", self.agents_md])
        if self.kernel_bin:
            cmd.extend(["--kernel", self.kernel_bin])
        if require_sealed:
            cmd.append("--require-sealed")
        if require_l1 or l1_reference is not None:
            cmd.append("--require-l1")
        if l1_reference is not None:
            cmd.extend(["--l1-reference", l1_reference])
        if require_complete:
            cmd.append("--require-complete")
        if expected_head is not None:
            cmd.extend(["--expect-head", expected_head])
        if expected_document is not None:
            cmd.extend(["--expect-document", expected_document])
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
        inventory: Optional[Callable[[], Any]] = None,
    ) -> Callable[[F], F]:
        """Check first, await execution and commit its actual receipt exactly once."""

        def decorator(fn: F) -> F:
            tool_name = name or fn.__name__
            sig = inspect.signature(fn)
            extra_name = next(
                (p.name for p in sig.parameters.values() if p.kind == inspect.Parameter.VAR_KEYWORD),
                None,
            )

            def prepare(args: Any, kwargs: Any) -> Any:
                bound = sig.bind(*args, **kwargs)
                bound.apply_defaults()
                # Freeze both the invocation and the receipt key before waiting for
                # approval or inventory. No mutable request is shared with the caller.
                bound.arguments = copy.deepcopy(bound.arguments)
                params = copy.deepcopy(dict(bound.arguments))
                if extra_name is not None:
                    extras = params.pop(extra_name)
                    for key, value in extras.items():
                        if key in params:
                            raise TypeError(f"Keyword {key!r} conflicts with a bound tool argument")
                        params[key] = value
                invocation = (bound.args, bound.kwargs)
                if inventory is not None:
                    if tool_name == "new_page":
                        return invocation, params, begin("list_pages", {})
                    if tool_name == "browser_new_tab" or (
                        tool_name == "browser_tabs" and str(params.get("action")).lower() in ("new", "open", "create")
                    ):
                        return invocation, params, begin("browser_tabs", {"action": "list"})
                    if tool_name != "browser_tabs":
                        raise ValueError("inventory requires a browser opening tool")
                return invocation, params, None

            def begin(tool: str, params: Dict[str, Any]) -> Any:
                opts = dict(tool_use_id=f"py-{uuid.uuid4().hex}", session=session, agent=agent)
                self.pre_check(tool, params, **opts, wait_approval_secs=wait_approval_secs,
                               raise_on_block=True, dispatch=True)

                def commit(result: Any) -> bool:
                    resp = self.post_commit(tool, params, response=result, **opts)
                    if resp.get("committed") is not True:
                        raise RuntimeError(f"No matching reservation for {tool}")
                    return resp.get("succeeded") is True
                return commit

            def record_exception(commit: Any, exc: BaseException) -> None:
                # Even a Read can raise an OSError after exposing data.
                # Only a receipt can establish whether it actually succeeded.
                try:
                    commit(None)
                except Exception as err:
                    if hasattr(exc, "add_note"):
                        exc.add_note(str(err))

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    (args, kwargs), params, refresh = prepare(args, kwargs)
                    if refresh is not None and inventory is not None:
                        try:
                            reply = inventory()
                            if inspect.isawaitable(reply):
                                reply = await reply
                        except BaseException as exc:
                            record_exception(refresh, exc)
                            raise
                        if not refresh(reply):
                            raise RuntimeError("No successful browser inventory")
                    commit = begin(tool_name, params)
                    try:
                        result = await fn(*args, **kwargs)
                    except BaseException as exc:
                        record_exception(commit, exc)
                        raise
                    commit(result)
                    return result

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                (args, kwargs), params, refresh = prepare(args, kwargs)
                if refresh is not None and inventory is not None:
                    try:
                        reply = inventory()
                        if inspect.isawaitable(reply):
                            if inspect.iscoroutine(reply):
                                reply.close()
                            raise TypeError("Use an async tool for asynchronous inventory")
                    except BaseException as exc:
                        record_exception(refresh, exc)
                        raise
                    if not refresh(reply):
                        raise RuntimeError("No successful browser inventory")
                commit = begin(tool_name, params)
                try:
                    result = fn(*args, **kwargs)
                except BaseException as exc:
                    record_exception(commit, exc)
                    raise
                commit(result)
                return result

            return wrapper  # type: ignore[return-value]

        return decorator


# Canonical alias matching the Agents.lean project name (while preserving LeanAgentGuard)
AgentsLean = LeanAgentGuard
