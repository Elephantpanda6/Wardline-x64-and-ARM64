import { execFile } from "node:child_process";
import { createConnection } from "node:net";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export const DEFAULT_PIPE_NAME =
  process.platform === "win32"
    ? "\\\\.\\pipe\\wardline_guard"
    : "/tmp/wardline_guard.sock";
const MAX_IPC_FRAME_BYTES = 16 * 1024 * 1024;
const PIPE_BUSY_MAX_RETRIES = 40;
export const EXIT_APPROVAL_REQUIRED = 3;

function pipeBusyBackoffMs(attempt: number): number {
  if (attempt < 10) return 25;
  if (attempt < 20) return 50;
  if (attempt < 30) return 100;
  return 150;
}

export interface GuardResponse {
  status: "ok" | "approval_required" | "denied" | "error";
  payload?: unknown;
  ticket_id?: string;
  action_digest_hex?: string;
  scope_key?: string;
  reason?: string;
  remediation?: string;
  code?: string;
  message?: string;
}

export interface CertProof {
  nonce: number[];
  timestamp_unix: number;
  signature: number[];
}

export type SubagentSpawnRequest = {
  op: "subagent_spawn";
  label: string;
  parent_agent_id?: string | null;
  max_actions?: number | null;
  initial_phase?: "plan" | "execute" | "verify" | "setup" | "run" | string | null;
  isolated_escrow?: boolean;
  cert_chain?: Record<string, unknown>;
};

export type SubagentListRequest = {
  op: "subagent_list";
  cert_chain?: Record<string, unknown>;
};

export type SubagentRevokeRequest = {
  op: "subagent_revoke";
  agent_id: string;
  reason?: string | null;
  cert_chain?: Record<string, unknown>;
};

export type ScopedRequest = {
  op: "scoped";
  agent_id: string;
  request: GuardRequest | Record<string, unknown>;
};

export type GuardRequest =
  | SubagentSpawnRequest
  | SubagentListRequest
  | SubagentRevokeRequest
  | ScopedRequest
  | ({ op: string } & Record<string, unknown>);

export interface SubagentSummary {
  agent_id: string;
  parent_agent_id?: string;
  label: string;
  depth?: number;
  active?: boolean;
  revoked?: boolean;
  revoke_reason?: string | null;
  created_unix_s?: number;
  actions_used?: number;
  max_actions?: number | null;
  session_phase?: string;
  provenance?: Record<string, unknown>;
  provenance_digest_hex?: string;
  active_handles?: number;
  isolated_escrow?: boolean;
  escrow_active?: boolean;
}

export interface SubagentSpawnPayload {
  subagent: SubagentSummary;
}

export interface SubagentListPayload {
  root_session_id: string;
  subagents: SubagentSummary[];
}

export interface SubagentRevokePayload {
  root_agent_id: string;
  revoked_agent_ids: string[];
  rolled_back_escrows: number;
  purged_handles: number;
  reason: string;
}

export interface SubagentSpawnOptions {
  parentAgentId?: string;
  maxActions?: number;
  initialPhase?: "plan" | "execute" | "verify" | "setup" | "run" | string;
  isolatedEscrow?: boolean;
  certChain?: Record<string, unknown>;
}

export interface SubagentRevokeOptions {
  reason?: string;
  certChain?: Record<string, unknown>;
}

export class WardlineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WardlineError";
  }
}

export class ApprovalRequiredError extends WardlineError {
  readonly ticketId: string;
  readonly actionDigestHex: string;
  readonly scopeKey: string;
  readonly reason: string;

  constructor(
    ticketId: string,
    actionDigestHex: string,
    scopeKey: string,
    reason: string,
  ) {
    super(`approval required (${ticketId}): ${reason}`);
    this.name = "ApprovalRequiredError";
    this.ticketId = ticketId;
    this.actionDigestHex = actionDigestHex;
    this.scopeKey = scopeKey;
    this.reason = reason;
  }
}

export class DeniedError extends WardlineError {
  readonly reason: string;
  readonly remediation?: string;

  constructor(reason: string, remediation?: string) {
    super(remediation ? `denied: ${reason} (${remediation})` : `denied: ${reason}`);
    this.name = "DeniedError";
    this.reason = reason;
    this.remediation = remediation;
  }
}

function encodeContentB64(content: string | Uint8Array): string {
  if (typeof content === "string") {
    return Buffer.from(content, "utf8").toString("base64");
  }
  return Buffer.from(content).toString("base64");
}

export function encodeIpcFrame(req: Record<string, unknown>): Buffer {
  const body = Buffer.from(JSON.stringify(req), "utf8");
  if (body.length > MAX_IPC_FRAME_BYTES) {
    throw new Error(`IPC request exceeds max ${MAX_IPC_FRAME_BYTES} bytes`);
  }
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32LE(body.length, 0);
  return Buffer.concat([hdr, body]);
}

export function unwrapCheckedResponse(resp: GuardResponse): GuardResponse {
  if (resp.status === "ok") {
    return resp;
  }
  if (resp.status === "approval_required") {
    throw new ApprovalRequiredError(
      resp.ticket_id ?? "",
      resp.action_digest_hex ?? "",
      resp.scope_key ?? "",
      resp.reason ?? "",
    );
  }
  if (resp.status === "denied") {
    throw new DeniedError(resp.reason ?? "denied", resp.remediation);
  }
  if (resp.status === "error") {
    throw new WardlineError(`${resp.code ?? "error"}: ${resp.message ?? ""}`);
  }
  return resp;
}

export class WardlineClient {
  private readonly wardlineBin: string;
  private readonly pipeName: string;

  constructor(wardlineBin = "wardline", pipeName = DEFAULT_PIPE_NAME) {
    this.wardlineBin = wardlineBin;
    this.pipeName = pipeName;
  }

  protected async runJsonCli(cliArgs: string[]): Promise<Record<string, unknown>> {
    try {
      const { stdout } = await execFileAsync(this.wardlineBin, cliArgs);
      const trimmed = stdout.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        return JSON.parse(trimmed) as Record<string, unknown>;
      }
      return { status: "ok", output: trimmed };
    } catch (err: unknown) {
      const stdout = (err as { stdout?: unknown })?.stdout;
      if (typeof stdout === "string" && stdout.trim().length > 0) {
        try {
          return JSON.parse(stdout) as Record<string, unknown>;
        } catch {
        }
      }
      throw err;
    }
  }

  async doctor(): Promise<Record<string, unknown>> {
    return this.runJsonCli(["doctor", "--json"]);
  }

  async policyShow(policy = "schemas/wardline.v1.toml"): Promise<Record<string, unknown>> {
    return this.runJsonCli(["policy", "show", "--policy", policy, "--json"]);
  }

  async runTool(
    executable: string,
    args: string[] = [],
    policy = "schemas/wardline.v1.toml",
    options: { isolation?: string; approvalTicket?: string } = {},
  ): Promise<Record<string, unknown>> {
    const cliArgs = ["run", "--policy", policy, "--json"];
    if (options.isolation) {
      cliArgs.push("--isolation", options.isolation);
    }
    if (options.approvalTicket) {
      cliArgs.push("--approval-ticket", options.approvalTicket);
    }
    cliArgs.push("--", executable, ...args);
    return this.runJsonCli(cliArgs);
  }

  async fetch(
    url: string,
    options: { method?: string; grant?: string; policy?: string } = {},
  ): Promise<Record<string, unknown>> {
    const cliArgs = [
      "fetch",
      "--policy",
      options.policy ?? "schemas/wardline.v1.toml",
      "--method",
      options.method ?? "get",
      "--json",
    ];
    if (options.grant) {
      cliArgs.push("--grant", options.grant);
    }
    cliArgs.push("--", url);
    return this.runJsonCli(cliArgs);
  }

  async checkNet(
    url: string,
    options: { method?: string; grant?: string; policy?: string } = {},
  ): Promise<Record<string, unknown>> {
    const cliArgs = [
      "check-net",
      "--policy",
      options.policy ?? "schemas/wardline.v1.toml",
      "--method",
      options.method ?? "get",
      "--json",
    ];
    if (options.grant) {
      cliArgs.push("--grant", options.grant);
    }
    cliArgs.push("--", url);
    return this.runJsonCli(cliArgs);
  }

  async health(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "health" }));
  }

  async learn(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "capability_learn" }));
  }

  async runToolIpc(
    executable: string,
    args: string[] = [],
    options: {
      workingDir?: string;
      envOverrides?: [string, string][];
      approvalTicketId?: string;
      certChain?: Record<string, unknown>;
    } = {},
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "run_tool",
      executable,
      args,
      env_overrides: options.envOverrides ?? [],
    };
    if (options.workingDir !== undefined) {
      req.working_dir = options.workingDir;
    }
    if (options.approvalTicketId !== undefined) {
      req.approval_ticket_id = options.approvalTicketId;
    }
    if (options.certChain !== undefined) {
      req.cert_chain = options.certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async httpFetch(
    method: string,
    url: string,
    options: {
      headers?: [string, string][];
      body?: string | Uint8Array;
      grantId?: string;
      timeoutMs?: number;
      approvalTicketId?: string;
      certChain?: Record<string, unknown>;
    } = {},
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "http_fetch",
      method: method.trim().toUpperCase(),
      url,
      headers: options.headers ?? [],
    };
    if (options.body !== undefined) {
      req.body_b64 = encodeContentB64(options.body);
    }
    if (options.grantId !== undefined) {
      req.grant_id = options.grantId;
    }
    if (options.timeoutMs !== undefined) {
      req.timeout_ms = options.timeoutMs;
    }
    if (options.approvalTicketId !== undefined) {
      req.approval_ticket_id = options.approvalTicketId;
    }
    if (options.certChain !== undefined) {
      req.cert_chain = options.certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async policyReload(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "policy_reload" }));
  }

  async consoleSnapshot(certChain?: Record<string, unknown>): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "console_snapshot" };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async approvalDecide(
    ticketId: string,
    approve: boolean,
    options: { approver?: string; certChain?: Record<string, unknown> } = {},
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "approval_decide",
      ticket_id: ticketId,
      approve,
    };
    if (options.approver !== undefined) {
      req.approver = options.approver;
    }
    if (options.certChain !== undefined) {
      req.cert_chain = options.certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async certRevokeList(certChain?: Record<string, unknown>): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "cert_revoke_list" };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async sendAuthenticated(
    innerRequest: Record<string, unknown>,
    certProof: CertProof | Record<string, unknown>,
  ): Promise<GuardResponse> {
    if (innerRequest.op === "authenticated") {
      throw new WardlineError("nested Authenticated request wrapper is not allowed");
    }
    const req: Record<string, unknown> = {
      op: "authenticated",
      request: innerRequest,
      cert_proof: certProof,
    };
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async subagentSpawn(
    label: string,
    options: SubagentSpawnOptions = {},
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "subagent_spawn",
      label,
      isolated_escrow: options.isolatedEscrow ?? false,
    };
    if (options.parentAgentId !== undefined) {
      req.parent_agent_id = options.parentAgentId;
    }
    if (options.maxActions !== undefined) {
      req.max_actions = options.maxActions;
    }
    if (options.initialPhase !== undefined) {
      req.initial_phase = options.initialPhase;
    }
    if (options.certChain !== undefined) {
      req.cert_chain = options.certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async subagentList(certChain?: Record<string, unknown>): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "subagent_list" };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async subagentRevoke(
    agentId: string,
    options: SubagentRevokeOptions | string = {},
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "subagent_revoke",
      agent_id: agentId,
    };
    const reason = typeof options === "string" ? options : options.reason;
    const effectiveCert =
      typeof options === "string" ? certChain : (options.certChain ?? certChain);
    if (reason !== undefined) {
      req.reason = reason;
    }
    if (effectiveCert !== undefined) {
      req.cert_chain = effectiveCert;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async sendScoped(
    agentId: string,
    request: GuardRequest | Record<string, unknown>,
  ): Promise<GuardResponse> {
    if ((request as Record<string, unknown>).op === "scoped") {
      throw new WardlineError("nested Scoped request wrapper is not allowed");
    }
    const req: Record<string, unknown> = {
      op: "scoped",
      agent_id: agentId,
      request,
    };
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async fsRead(
    path: string,
    maxBytes?: number,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "broker_file_read", path };
    if (maxBytes !== undefined) {
      req.max_bytes = maxBytes;
    }
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async fsReadOpaque(
    path: string,
    allowedHosts: string[] = [],
    allowFsWrite = false,
    maxBytes?: number,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "broker_file_read",
      path,
      as_opaque_handle: true,
      allowed_hosts: allowedHosts,
      allow_fs_write: allowFsWrite,
    };
    if (maxBytes !== undefined) {
      req.max_bytes = maxBytes;
    }
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async fsWrite(
    path: string,
    content: string | Uint8Array,
    options: {
      append?: boolean;
      approvalTicketId?: string;
      certChain?: Record<string, unknown>;
    } = {},
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "broker_file_write",
      path,
      content_b64: encodeContentB64(content),
      append: options.append ?? false,
    };
    if (options.approvalTicketId) {
      req.approval_ticket_id = options.approvalTicketId;
    }
    const effectiveCert = options.certChain ?? certChain;
    if (effectiveCert !== undefined) {
      req.cert_chain = effectiveCert;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async provenanceStatus(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "provenance_status" }));
  }

  async sessionAdvancePhase(targetPhase: "setup" | "run" | string): Promise<GuardResponse> {
    return unwrapCheckedResponse(
      await this.pipeRequest({ op: "session_advance_phase", target_phase: targetPhase }),
    );
  }

  async opaqueMint(
    content: string | Uint8Array,
    allowedHosts: string[] = [],
    allowFsWrite = false,
    ttlSecs?: number,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "opaque_mint",
      content_b64: encodeContentB64(content),
      allowed_hosts: allowedHosts,
      allow_fs_write: allowFsWrite,
    };
    if (ttlSecs !== undefined) {
      req.ttl_secs = ttlSecs;
    }
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async opaqueInspect(handle: string): Promise<GuardResponse> {
    return unwrapCheckedResponse(
      await this.pipeRequest({ op: "opaque_inspect", handle }),
    );
  }

  async escrowBegin(
    label?: string,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "escrow_begin" };
    if (label !== undefined) {
      req.label = label;
    }
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async escrowStatus(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "escrow_status" }));
  }

  async escrowCommit(
    approvalTicketId?: string,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "escrow_commit" };
    if (approvalTicketId !== undefined) {
      req.approval_ticket_id = approvalTicketId;
    }
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
  }

  async escrowRollback(): Promise<GuardResponse> {
    return unwrapCheckedResponse(await this.pipeRequest({ op: "escrow_rollback" }));
  }

  async auditStats(logPath = "wardline_audit.wlog"): Promise<Record<string, unknown>> {
    return this.runJsonCli(["audit", "stats", "--log", logPath, "--json"]);
  }

  async auditEvents(
    logPath = "wardline_audit.wlog",
    options: { sessionId?: string; limit?: number } = {},
  ): Promise<Record<string, unknown>> {
    const cliArgs = ["audit", "events", "--log", logPath, "--json"];
    if (options.sessionId) {
      cliArgs.push("--session-id", options.sessionId);
    }
    if (options.limit !== undefined) {
      cliArgs.push("--limit", String(options.limit));
    }
    return this.runJsonCli(cliArgs);
  }

  async approveList(
    store?: string,
    stateDir = ".wardline",
  ): Promise<Record<string, unknown>> {
    const cliArgs = ["approve", "list", "--state-dir", stateDir, "--json"];
    if (store) {
      cliArgs.push("--store", store);
    }
    return this.runJsonCli(cliArgs);
  }

  async approveTicket(
    ticketId: string,
    store?: string,
    stateDir = ".wardline",
  ): Promise<Record<string, unknown>> {
    const cliArgs = ["approve", "grant", "--state-dir", stateDir, "--ticket", ticketId];
    if (store) {
      cliArgs.push("--store", store);
    }
    return this.runJsonCli(cliArgs);
  }

  async panic(
    reason: string,
    logPath = "wardline_audit.wlog",
  ): Promise<Record<string, unknown>> {
    return this.runJsonCli(["panic", "--log", logPath, "--reason", reason, "--json"]);
  }

  pipeRequest(req: Record<string, unknown>): Promise<GuardResponse> {
    const frame = encodeIpcFrame(req);

    const sendOnce = (attempt: number): Promise<GuardResponse> =>
      new Promise<GuardResponse>((resolve, reject) => {
        const socket = createConnection(this.pipeName);
        let buf = Buffer.alloc(0);
        let settled = false;

        const fail = (err: Error) => {
          if (!settled) {
            settled = true;
            socket.destroy();
            const code = (err as NodeJS.ErrnoException).code;
            const isTransientPipe =
              code === "EBUSY" ||
              code === "EAGAIN" ||
              (process.platform === "win32" &&
                this.pipeName.startsWith("\\\\") &&
                code === "ENOENT");
            if (isTransientPipe && attempt < PIPE_BUSY_MAX_RETRIES) {
              setTimeout(() => {
                sendOnce(attempt + 1).then(resolve, reject);
              }, pipeBusyBackoffMs(attempt));
              return;
            }
            reject(err);
          }
        };

        socket.on("error", fail);
        socket.on("connect", () => {
          socket.write(frame);
        });
        socket.on("data", (chunk: Buffer) => {
          if (settled) return;
          buf = Buffer.concat([buf, chunk]);
          if (buf.length >= 4) {
            const respLen = buf.readUInt32LE(0);
            if (respLen === 0 || respLen > MAX_IPC_FRAME_BYTES) {
              fail(new Error(`invalid IPC response length ${respLen}`));
              return;
            }
            if (buf.length >= 4 + respLen) {
              const jsonBytes = buf.subarray(4, 4 + respLen);
              settled = true;
              socket.destroy();
              try {
                resolve(JSON.parse(jsonBytes.toString("utf8")) as GuardResponse);
              } catch (e) {
                reject(e);
              }
            }
          }
        });
        socket.on("end", () => {
          if (!settled) {
            fail(new Error("EOF reading pipe frame"));
          }
        });
      });

    return sendOnce(0);
  }
}

export interface GuardedToolContext {
  approvalTicketId?: string;
}

export interface GuardedToolOptions<TArgs = unknown> {
  name: string;
  description?: string;
  certChain?: Record<string, unknown>;
  checkGuardState?: boolean;
  preflight?: (
    client: WardlineClient,
    args: TArgs,
    ctx: GuardedToolContext,
  ) => Promise<GuardResponse | void> | GuardResponse | void;
  onApprovalRequired?: (
    err: ApprovalRequiredError,
    args: TArgs,
  ) => Promise<string | null | undefined> | string | null | undefined;
}

export interface GuardedTool<TArgs = unknown, TResult = unknown> {
  readonly name: string;
  readonly description: string;
  readonly wardlineGuarded: true;
  execute(args: TArgs): Promise<TResult>;
}

async function enforceWithOptionalApproval<TArgs, TResult>(
  args: TArgs,
  invoke: (approvalTicketId?: string) => Promise<TResult>,
  onApprovalRequired?: (
    err: ApprovalRequiredError,
    args: TArgs,
  ) => Promise<string | null | undefined> | string | null | undefined,
): Promise<TResult> {
  try {
    return await invoke(undefined);
  } catch (err: unknown) {
    if (err instanceof ApprovalRequiredError && onApprovalRequired) {
      const ticket = await onApprovalRequired(err, args);
      if (typeof ticket === "string" && ticket.trim().length > 0) {
        return await invoke(ticket.trim());
      }
    }
    throw err;
  }
}

/**
 * Wrap any tool handler with fail-closed Wardline enforcement (directly compatible
 * with Vercel AI SDK, OpenAI Agents JS, and Anthropic JS tool definitions).
 */
export function wrapGuardedTool<TArgs, TResult>(
  client: WardlineClient,
  options: GuardedToolOptions<TArgs>,
  handler: (args: TArgs, ctx: GuardedToolContext) => Promise<TResult> | TResult,
): GuardedTool<TArgs, TResult> {
  const description = options.description ?? `Wardline-guarded tool '${options.name}'.`;
  const checkGuardState = options.checkGuardState ?? true;

  return {
    name: options.name,
    description,
    wardlineGuarded: true,
    async execute(args: TArgs): Promise<TResult> {
      return enforceWithOptionalApproval(
        args,
        async (approvalTicketId) => {
          const ctx: GuardedToolContext = { approvalTicketId };
          if (options.preflight) {
            const resp = await options.preflight(client, args, ctx);
            if (resp && typeof resp === "object" && "status" in resp) {
              unwrapCheckedResponse(resp);
            }
          } else if (checkGuardState) {
            const snap = await client.consoleSnapshot(options.certChain);
            const payload = snap.payload as Record<string, unknown> | undefined;
            if (payload && payload.panic_frozen === true) {
              throw new DeniedError(
                `guard panic_frozen: tool '${options.name}' blocked`,
                "Resolve panic freeze before resuming agent tool execution.",
              );
            }
          }
          return await handler(args, ctx);
        },
        options.onApprovalRequired,
      );
    },
  };
}

export interface WardlineToolMiddlewareDefaults {
  workingDir?: string;
  certChain?: Record<string, unknown>;
  onApprovalRequired?: (
    err: ApprovalRequiredError,
    args: unknown,
  ) => Promise<string | null | undefined> | string | null | undefined;
}

/**
 * Create a reusable zero-dependency Wardline tool middleware factory for
 * Vercel AI SDK / OpenAI / Anthropic JS tool handlers.
 */
export function createWardlineToolMiddleware(
  client: WardlineClient,
  defaults: WardlineToolMiddlewareDefaults = {},
) {
  return {
    wrapTool<TArgs, TResult>(
      options: GuardedToolOptions<TArgs>,
      handler: (args: TArgs, ctx: GuardedToolContext) => Promise<TResult> | TResult,
    ): GuardedTool<TArgs, TResult> {
      return wrapGuardedTool(
        client,
        {
          ...options,
          certChain: options.certChain ?? defaults.certChain,
          onApprovalRequired:
            options.onApprovalRequired ??
            (defaults.onApprovalRequired as GuardedToolOptions<TArgs>["onApprovalRequired"]),
        },
        handler,
      );
    },

    wrapExec(
      executable: string,
      options: {
        name?: string;
        description?: string;
        defaultArgs?: string[];
        workingDir?: string;
        envOverrides?: [string, string][];
        certChain?: Record<string, unknown>;
      } = {},
    ): GuardedTool<string[] | undefined, GuardResponse> {
      const name = options.name ?? `wardline_exec_${executable}`;
      const description =
        options.description ?? `Run '${executable}' inside Wardline kernel containment.`;
      const baseArgs = options.defaultArgs ?? [];

      return {
        name,
        description,
        wardlineGuarded: true,
        async execute(extraArgs: string[] = []): Promise<GuardResponse> {
          return enforceWithOptionalApproval(
            extraArgs,
            (approvalTicketId) =>
              client.runToolIpc(executable, [...baseArgs, ...extraArgs], {
                workingDir: options.workingDir ?? defaults.workingDir,
                envOverrides: options.envOverrides,
                approvalTicketId,
                certChain: options.certChain ?? defaults.certChain,
              }),
            defaults.onApprovalRequired,
          );
        },
      };
    },

    wrapFetch(
      method: string,
      url: string,
      options: {
        name?: string;
        description?: string;
        headers?: [string, string][];
        grantId?: string;
        timeoutMs?: number;
        certChain?: Record<string, unknown>;
      } = {},
    ): GuardedTool<string | Uint8Array | undefined, GuardResponse> {
      const upperMethod = method.trim().toUpperCase();
      const name = options.name ?? `wardline_fetch_${upperMethod.toLowerCase()}`;
      const description =
        options.description ?? `Perform a Wardline-brokered ${upperMethod} request to ${url}.`;

      return {
        name,
        description,
        wardlineGuarded: true,
        async execute(body?: string | Uint8Array): Promise<GuardResponse> {
          return enforceWithOptionalApproval(
            body,
            (approvalTicketId) =>
              client.httpFetch(upperMethod, url, {
                headers: options.headers,
                body,
                grantId: options.grantId,
                timeoutMs: options.timeoutMs,
                approvalTicketId,
                certChain: options.certChain ?? defaults.certChain,
              }),
            defaults.onApprovalRequired,
          );
        },
      };
    },
  };
}
