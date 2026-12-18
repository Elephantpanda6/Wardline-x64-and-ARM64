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
