/**
 * Agents.lean Zero-Dependency TypeScript / Node.js SDK.
 *
 * Wraps the long-lived `agent-guard-proxy protocol-serve` NDJSON sidecar (backed by the
 * compiled Lean 4 universal protocol kernel) so any TypeScript / Node.js agent
 * (Vercel AI SDK, LangGraph.js, Mastra, OpenAI Agents JS, or custom WorkAgents) gets
 * incremental checks, execution receipts and reservations for concurrent operations.
 */

import { type ChildProcessWithoutNullStreams, execFileSync, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as path from "node:path";
import * as readline from "node:readline";
import { isDeepStrictEqual } from "node:util";

export interface Violation {
  id: string;
  hint: string;
}

export interface PreCheckResult {
  ok: true;
  allow: boolean;
  issued?: boolean;
  seq: number;
  chainHead: string;
  violations: Violation[];
  stateSummary: string[];
  worldSyncInvalidated?: string | null;
  hotApproved?: boolean;
}

export interface PostCommitResult {
  ok: true;
  committed: boolean;
  seq?: number;
  succeeded?: boolean;
  stateSummary?: string[];
  contextAnchor?: string | null;
}

export interface GuardOptions {
  workspace?: string;
  session?: string;
  agent?: string;
  agentsMd?: string;
  proxyBin?: string;
  kernelBin?: string;
  waitApprovalSecs?: number;
}

export interface CallOptions {
  toolUseId?: string;
  session?: string;
  agent?: string;
  waitApprovalSecs?: number;
  ts?: number;
  throwOnBlock?: boolean;
  dispatch?: boolean;
}

export interface ToolOptions extends Omit<CallOptions, "toolUseId" | "throwOnBlock"> {
  /** Raw, trusted listing API for new_page or Playwright new tab operations. */
  inventory?: () => unknown;
}

export class ProtocolBlockedError extends Error {
  public readonly tool: string;
  public readonly violations: Violation[];
  public readonly seq?: number;

  constructor(tool: string, violations: Violation[], seq?: number) {
    const ids = violations.map((v) => v.id).join(", ");
    const hints = violations.map((v) => v.hint).join("; ");
    super(`[BLOCKED by Agents.lean] tool='${tool}' violated [${ids}] (log #${seq ?? "?"}): ${hints}`);
    this.name = "ProtocolBlockedError";
    this.tool = tool;
    this.violations = violations;
    this.seq = seq;
  }
}

export class LeanAgentGuard {
  private readonly workspace: string;
  private readonly session?: string;
  private readonly agent?: string;
  private readonly agentsMd?: string;
  private readonly proxyBin: string;
  private readonly kernelBin?: string;
  private readonly waitApprovalSecs?: number;

  private proc?: ChildProcessWithoutNullStreams;
  private queue: Promise<unknown> = Promise.resolve();
  // send() serializes requests. Never let a late response from an old
  // process satisfy a new call or leave a waiter behind after an exit.
  private pending?: { resolve: (line: string) => void; reject: (error: Error) => void };

  constructor(options: GuardOptions = {}) {
    this.workspace = path.resolve(options.workspace ?? ".");
    this.session = options.session;
    this.agent = options.agent;
    this.agentsMd = options.agentsMd;
    this.proxyBin = options.proxyBin ?? process.env.AGENT_GUARD_PROXY ?? "agent-guard-proxy";
    this.kernelBin = options.kernelBin ?? process.env.AGENT_GUARD_KERNEL;
    this.waitApprovalSecs = options.waitApprovalSecs;
  }

  public start(): this {
    if (this.proc) {
      return this;
    }
    const args = ["protocol-serve", "--workspace", this.workspace];
    if (this.agentsMd) args.push("--agents-md", this.agentsMd);
    if (this.kernelBin) args.push("--kernel", this.kernelBin);

    const proc = spawn(this.proxyBin, args, { stdio: ["pipe", "pipe", "pipe"] });
    this.proc = proc;
    const rl = readline.createInterface({ input: proc.stdout });
    const lost = (reason: string): void => {
      if (this.proc !== proc) return;
      this.disconnect(new Error("LeanAgentGuard sidecar " + reason + ". Inspect status before retrying."));
    };
    proc.once("error", err => lost(err.message));
    proc.once("close", code => lost("closed with exit code " + code));
    proc.stdin.on("error", err => lost(err.message));
    proc.stdout.on("error", err => lost(err.message));
    proc.stderr.on("error", err => lost(err.message));
    proc.stderr.resume();
    rl.once("error", err => lost(err.message));
    rl.once("close", () => lost("closed its response stream"));
    rl.on("line", (line) => {
      if (this.proc !== proc) return;
      const waiter = this.pending;
      if (!waiter) return lost("sent an unsolicited response");
      this.pending = undefined;
      waiter.resolve(line);
    });
    return this;
  }

  /** Finish a task. close() by itself only disconnects the transport. */
  public async finish(): Promise<PreCheckResult> {
    try {
      return await this.stopGate({ throwOnBlock: true });
    } finally {
      this.close();
    }
  }

  private disconnect(error: Error): void {
    const proc = this.proc;
    this.proc = undefined;
    const waiter = this.pending;
    this.pending = undefined;
    waiter?.reject(error);
    if (proc) {
      proc.stdin.destroy();
      if (proc.exitCode === null && proc.signalCode === null) proc.kill();
    }
  }

  public close(): void {
    this.disconnect(new Error("LeanAgentGuard sidecar disconnected by caller"));
  }

  private async send<T>(payload: Record<string, unknown>): Promise<T> {
    // Capture the request before a previous sidecar call can delay serialization.
    const line = `${JSON.stringify(payload, (_key, value) => {
      if (typeof value === "bigint" || (typeof value === "number" &&
        (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))))) {
        throw new RangeError("Use a decimal string for IDs outside the safe integer range");
      }
      return value;
    })}\n`;
    const run = async (): Promise<T> => {
      this.start();
      if (!this.proc) {
        throw new Error("LeanAgentGuard sidecar unavailable (fail-closed)");
      }
      const proc = this.proc;
      const raw = await new Promise<string>((resolve, reject) => {
        this.pending = { resolve, reject };
        try {
          proc.stdin.write(line);
        } catch (error) {
          this.disconnect(error instanceof Error ? error : new Error(String(error)));
        }
      });
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed.ok !== true) {
        throw new Error(`LeanAgentGuard protocol error (fail-closed): ${String(parsed.error ?? raw)}`);
      }
      return parsed as T;
    };
    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  public async l1Snapshot(session = this.session): Promise<{
    ok: true; schema: 1; version: {policy: string; engine: string; session: string; head: string};
    serial: number; phase: "free" | "held" | "sent" | "unknown" | "stopped"; rules: string[];
  }> {
    return this.send({ cmd: "l1Snapshot", session });
  }

  public async preCheck(
    tool: string,
    args: Record<string, unknown> = {},
    opts: CallOptions = {}
  ): Promise<PreCheckResult> {
    const req: Record<string, unknown> = { cmd: opts.dispatch ? "dispatch" : "preCheck", tool, args };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    const waitApprovalSecs = opts.waitApprovalSecs ?? this.waitApprovalSecs;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    if (opts.toolUseId) req.toolUseId = opts.toolUseId;
    if (waitApprovalSecs !== undefined) req.waitApprovalSecs = waitApprovalSecs;
    if (opts.ts !== undefined) req.ts = opts.ts;

    const resp = await this.send<PreCheckResult>(req);
    if (opts.dispatch && resp.allow && resp.issued !== true) {
      throw new Error("The sidecar did not issue an L1 dispatch");
    }
    if (opts.throwOnBlock && !resp.allow) {
      throw new ProtocolBlockedError(tool, resp.violations ?? [], resp.seq);
    }
    return resp;
  }

  public async postCommit(
    tool: string,
    args: Record<string, unknown> = {},
    response: unknown = null,
    opts: Pick<CallOptions, "toolUseId" | "session" | "agent" | "ts"> = {}
  ): Promise<PostCommitResult> {
    const req: Record<string, unknown> = { cmd: "postCommit", tool, args, response };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    if (opts.toolUseId) req.toolUseId = opts.toolUseId;
    if (opts.ts !== undefined) req.ts = opts.ts;
    return this.send<PostCommitResult>(req);
  }

  public async releasePending(
    toolUseId: string,
    opts: Pick<CallOptions, "session" | "agent"> = {}
  ): Promise<{ ok: true; released: boolean }> {
    const req: Record<string, unknown> = { cmd: "releasePending", toolUseId };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    return this.send(req);
  }

  public async hostSignal(
    signal: string,
    args: Record<string, unknown> = {},
    opts: Pick<CallOptions, "session" | "agent" | "ts"> = {}
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = { cmd: "hostSignal", signal, args };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    if (opts.ts !== undefined) req.ts = opts.ts;
    return this.send(req);
  }

  public async status(session?: string): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = { cmd: "status" };
    const sid = session ?? this.session;
    if (sid) req.session = sid;
    return this.send(req);
  }

  public async checklist(session?: string): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = { cmd: "checklist" };
    const sid = session ?? this.session;
    if (sid) req.session = sid;
    return this.send(req);
  }

  public async stopGate(
    opts: { session?: string; agent?: string; throwOnBlock?: boolean } = {}
  ): Promise<PreCheckResult> {
    const req: Record<string, unknown> = { cmd: "stopGate" };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    const resp = await this.send<PreCheckResult>(req);
    if (opts.throwOnBlock && !resp.allow) {
      throw new ProtocolBlockedError("$lifecycle:stop", resp.violations ?? [], resp.seq);
    }
    return resp;
  }

  public async contextAnchor(opts: { session?: string; source?: string } = {}): Promise<string> {
    const req: Record<string, unknown> = { cmd: "contextAnchor", source: opts.source ?? "sdk" };
    const sid = opts.session ?? this.session;
    if (sid) req.session = sid;
    const resp = await this.send<{ ok: true; contextAnchor: string }>(req);
    return resp.contextAnchor ?? "";
  }

  public verify(opts: { session?: string; requireSig?: boolean; allSessions?: boolean; requireComplete?: boolean; expectedHead?: string; expectedDocument?: string;
    replayOnly?: boolean; requireL1?: boolean; requireSealed?: boolean; l1Reference?: "typed" | "workspace" | "review" } = {}): string {
    const args = ["verify", "--workspace", this.workspace];
    if (opts.replayOnly !== undefined && typeof opts.replayOnly !== "boolean") {
      throw new TypeError("replayOnly must be a boolean");
    }
    if (opts.replayOnly) {
      if (opts.requireSig || opts.requireComplete || opts.requireSealed || opts.requireL1 || opts.l1Reference !== undefined) {
        throw new Error("replayOnly cannot be combined with strict verification requirements");
      }
      args.push("--replay-only");
    }
    if (this.agentsMd) args.push("--agents-md", this.agentsMd);
    if (this.kernelBin) args.push("--kernel", this.kernelBin);
    if (opts.allSessions) {
      args.push("--all-sessions");
    } else {
      const sid = opts.session ?? this.session;
      if (sid) args.push("--session", sid);
    }
    if (opts.requireSig) args.push("--require-sig");
    if (opts.requireL1) args.push("--require-l1");
    if (opts.requireSealed) args.push("--require-sealed");
    if (opts.l1Reference) args.push("--l1-reference", opts.l1Reference);
    if (opts.requireComplete) args.push("--require-complete");
    if (opts.expectedHead !== undefined) args.push("--expect-head", opts.expectedHead);
    if (opts.expectedDocument !== undefined) args.push("--expect-document", opts.expectedDocument);
    return execFileSync(this.proxyBin, args, { encoding: "utf-8" });
  }

  /**
   * Wrap any async tool handler with Lean 4 Pre-Check -> Execute -> Post-Commit enforcement.
   * An exception leaves the dispatch unresolved until its actual receipt arrives.
   */
  public wrapTool<TArgs extends Record<string, unknown>, TRes>(
    toolName: string,
    fn: (args: TArgs) => Promise<TRes> | TRes,
    opts: ToolOptions = {}
  ): (args: TArgs) => Promise<TRes> {
    return async (args: TArgs): Promise<TRes> => {
      // Snapshot before the first await. The handler also gets a separate copy
      // so mutation during execution cannot change the pending receipt key.
      const options = { ...opts };
      args = structuredClone(args);
      if (!isDeepStrictEqual(args, JSON.parse(JSON.stringify(args)))) {
        throw new TypeError("Tool arguments must round-trip through JSON without changes");
      }
      if (options.inventory) {
        const chrome = toolName === "new_page";
        const tabs = toolName === "browser_tabs";
        if (!chrome && !tabs && toolName !== "browser_new_tab") {
          throw new TypeError("inventory requires a browser opening tool");
        }
        if (!tabs || ["new", "open", "create"].includes(String(args.action).toLowerCase())) {
          const tool = chrome ? "list_pages" : "browser_tabs";
          const params = chrome ? {} : { action: "list" };
          const context = { ...options, toolUseId: crypto.randomUUID(), throwOnBlock: true, dispatch: true };
          await this.preCheck(tool, params, context);
          let observation: unknown;
          try {
            observation = await options.inventory();
          } catch (error) {
            try {
              await this.postCommit(tool, params, null, context);
            } catch (receiptError) {
              throw new AggregateError([error, receiptError], "Unresolved browser inventory");
            }
            throw error;
          }
          const receipt = await this.postCommit(tool, params, observation, context);
          if (!receipt.committed || !receipt.succeeded) throw new Error("No successful browser inventory");
        }
      }
      const toolUseId = `ts-${crypto.randomBytes(6).toString("hex")}`;
      await this.preCheck(toolName, args, { ...options, toolUseId, throwOnBlock: true, dispatch: true });
      let result: TRes;
      try {
        result = await fn(structuredClone(args));
      } catch (err) {
        // An interrupted transport does not establish that the service failed before dispatch.
        try {
          await this.postCommit(toolName, args, null, { ...options, toolUseId });
        } catch (receiptError) {
          throw new AggregateError([err, receiptError], "Unresolved execution. Inspect guard.status() before retrying.");
        }
        throw err;
      }
      // Never replace an inconclusive receipt with a fabricated failure.
      const receipt = await this.postCommit(toolName, args, result, { ...options, toolUseId });
      if (!receipt.committed) throw new Error("Missing execution reservation");
      return result;
    };
  }
}

/** Canonical alias matching the Agents.lean project name (while preserving LeanAgentGuard). */
export { LeanAgentGuard as AgentsLean };
