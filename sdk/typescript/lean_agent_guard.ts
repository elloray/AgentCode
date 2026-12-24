/**
 * Agents.lean Zero-Dependency TypeScript / Node.js SDK.
 *
 * Wraps the long-lived `agent-guard-proxy protocol-serve` NDJSON sidecar (backed by the
 * compiled Lean 4 universal protocol kernel) so any TypeScript / Node.js agent
 * (Vercel AI SDK, LangGraph.js, Mastra, OpenAI Agents JS, or custom WorkAgents) gets
 * sub-millisecond formally verified Pre-Check / Post-Commit / Concurrent-Reservation enforcement.
 */

import { type ChildProcessWithoutNullStreams, execFileSync, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as path from "node:path";
import * as readline from "node:readline";

export interface Violation {
  id: string;
  hint: string;
}

export interface PreCheckResult {
  ok: true;
  allow: boolean;
  seq: number;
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
  private pendingLines: Array<(line: string) => void> = [];
  private bufferedLines: string[] = [];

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
    if (this.proc && this.proc.exitCode === null) {
      return this;
    }
    const args = ["protocol-serve", "--workspace", this.workspace];
    if (this.agentsMd) args.push("--agents-md", this.agentsMd);
    if (this.kernelBin) args.push("--kernel", this.kernelBin);

    const proc = spawn(this.proxyBin, args, { stdio: ["pipe", "pipe", "pipe"] });
    const rl = readline.createInterface({ input: proc.stdout });
    rl.on("line", (line) => {
      const waiter = this.pendingLines.shift();
      if (waiter) {
        waiter(line);
      } else {
        this.bufferedLines.push(line);
      }
    });
    this.proc = proc;
    return this;
  }

  public close(): void {
    if (!this.proc) return;
    try {
      this.proc.stdin.end();
    } catch {
      // ignore
    }
    this.proc.kill();
    this.proc = undefined;
  }

  private nextLine(): Promise<string> {
    const existing = this.bufferedLines.shift();
    if (existing !== undefined) {
      return Promise.resolve(existing);
    }
    return new Promise((resolve) => {
      this.pendingLines.push(resolve);
    });
  }

  private send<T>(payload: Record<string, unknown>): Promise<T> {
    const run = async (): Promise<T> => {
      this.start();
      if (!this.proc) {
        throw new Error("LeanAgentGuard sidecar unavailable (fail-closed)");
      }
      const line = `${JSON.stringify(payload)}\n`;
      this.proc.stdin.write(line);
      const raw = await this.nextLine();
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

  public async preCheck(
    tool: string,
    args: Record<string, unknown> = {},
    opts: CallOptions = {}
  ): Promise<PreCheckResult> {
    const req: Record<string, unknown> = { cmd: "preCheck", tool, args };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    const waitApprovalSecs = opts.waitApprovalSecs ?? this.waitApprovalSecs;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    if (opts.toolUseId) req.toolUseId = opts.toolUseId;
    if (waitApprovalSecs !== undefined) req.waitApprovalSecs = waitApprovalSecs;
    if (opts.ts !== undefined) req.ts = opts.ts;

    const resp = await this.send<PreCheckResult>(req);
    if (opts.throwOnBlock && !resp.allow) {
      throw new ProtocolBlockedError(tool, resp.violations ?? [], resp.seq);
    }
    return resp;
  }

  public async postCommit(
    tool: string,
    args: Record<string, unknown> = {},
    response: unknown = { ok: true },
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
  ): Promise<{ ok: true; allow: boolean; seq: number; violations: Violation[]; stateSummary: string[] }> {
    const req: Record<string, unknown> = { cmd: "stopGate" };
    const session = opts.session ?? this.session;
    const agent = opts.agent ?? this.agent;
    if (session) req.session = session;
    if (agent) req.agent = agent;
    const resp = await this.send<{
      ok: true;
      allow: boolean;
      seq: number;
      violations: Violation[];
      stateSummary: string[];
    }>(req);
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

  public verify(opts: { session?: string; requireSig?: boolean; allSessions?: boolean } = {}): string {
    const args = ["verify-protocol", "--workspace", this.workspace];
    if (this.agentsMd) args.push("--agents-md", this.agentsMd);
    if (this.kernelBin) args.push("--kernel", this.kernelBin);
    if (opts.allSessions) {
      args.push("--all-sessions");
    } else {
      const sid = opts.session ?? this.session;
      if (sid) args.push("--session", sid);
    }
    if (opts.requireSig) args.push("--require-sig");
    return execFileSync(this.proxyBin, args, { encoding: "utf-8" });
  }

  /**
   * Wrap any async tool handler with Lean 4 Pre-Check -> Execute -> Post-Commit enforcement.
   * On thrown exceptions, commits `{ isError: true }` (or releases reservation) automatically.
   */
  public wrapTool<TArgs extends Record<string, unknown>, TRes>(
    toolName: string,
    fn: (args: TArgs) => Promise<TRes> | TRes,
    opts: Omit<CallOptions, "toolUseId" | "throwOnBlock"> = {}
  ): (args: TArgs) => Promise<TRes> {
    return async (args: TArgs): Promise<TRes> => {
      const toolUseId = `ts-${crypto.randomBytes(6).toString("hex")}`;
      await this.preCheck(toolName, args, { ...opts, toolUseId, throwOnBlock: true });
      try {
        const result = await fn(args);
        const payload =
          result !== null && typeof result === "object" ? result : { result };
        await this.postCommit(toolName, args, payload, { ...opts, toolUseId });
        return result;
      } catch (err) {
        try {
          await this.postCommit(
            toolName,
            args,
            { isError: true, error: err instanceof Error ? err.message : String(err) },
            { ...opts, toolUseId }
          );
        } catch {
          await this.releasePending(toolUseId, opts).catch(() => undefined);
        }
        throw err;
      }
    };
  }
}

/** Canonical alias matching the Agents.lean project name (while preserving LeanAgentGuard). */
export { LeanAgentGuard as AgentsLean };
