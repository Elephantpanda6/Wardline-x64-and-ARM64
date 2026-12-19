import { execFile } from "node:child_process";
import * as fs from "node:fs";
import { createConnection } from "node:net";
import * as path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const WIN_PIPE_PREFIX = "\\\\.\\pipe\\";
const WIN_PIPE_COMPONENT_RE = /^[A-Za-z0-9._-]+$/;
export const MAX_IPC_FRAME_BYTES = 16 * 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 30_000;
export const MAX_TIMEOUT_MS = 2_147_483_647;
const PIPE_BUSY_MAX_RETRIES = 40;
export const EXIT_RUNTIME_ERROR = 1;
export const EXIT_DENIED = 2;
export const EXIT_APPROVAL_REQUIRED = 3;

const RUN_TOOL_DENIED_STATUSES = new Set([
  "PrismBlocked",
  "PeDisallowedArch",
  "NotSupportedArch",
  "PeInvalid",
]);

export function defaultPipeName(options?: {
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
  euid?: number;
}): string {
  const platform = options?.platform ?? process.platform;
  if (platform === "win32") {
    return "\\\\.\\pipe\\wardline_guard";
  }
  const env = options?.env ?? process.env;
  const xdg = (env.XDG_RUNTIME_DIR ?? "").trim();
  if (xdg.length > 0 && !xdg.includes("\0") && path.posix.isAbsolute(xdg)) {
    return path.posix.join(xdg, "wardline", "guard.sock");
  }
  const uid =
    options?.euid ?? (typeof process.geteuid === "function" ? process.geteuid() : 0);
  return `/tmp/wardline-${uid}/guard.sock`;
}

export const DEFAULT_PIPE_NAME = defaultPipeName();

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

export function validatePipeName(
  pipeName: string,
  platform: NodeJS.Platform = process.platform,
): string {
  if (typeof pipeName !== "string") {
    throw new WardlineError("pipeName must be a string");
  }
  if (platform === "win32") {
    if (pipeName.includes("\0") || !pipeName.startsWith(WIN_PIPE_PREFIX)) {
      throw new WardlineError(
        `invalid Windows named pipe '${pipeName}': must start with '${WIN_PIPE_PREFIX}'`,
      );
    }
    const suffix = pipeName.slice(WIN_PIPE_PREFIX.length);
    if (
      suffix.length === 0 ||
      suffix === "." ||
      suffix.includes("..") ||
      !WIN_PIPE_COMPONENT_RE.test(suffix)
    ) {
      throw new WardlineError(
        `invalid Windows named pipe component in '${pipeName}': must match ^[A-Za-z0-9._-]+$ without '..'`,
      );
    }
    return pipeName;
  }
  if (pipeName.length === 0 || pipeName.trim().length === 0 || pipeName.includes("\0")) {
    throw new WardlineError(`invalid Unix socket path '${pipeName}'`);
  }
  return pipeName;
}

export function validateUnixSocketStat(
  pipeName: string,
  st: Pick<fs.Stats, "isSymbolicLink" | "isSocket" | "uid" | "mode">,
  expectedUid?: number,
): void {
  if (st.isSymbolicLink()) {
    throw new WardlineError(`refusing to connect to symlinked Unix socket: ${pipeName}`);
  }
  if (!st.isSocket()) {
    throw new WardlineError(`refusing to connect to non-socket path: ${pipeName}`);
  }
  if (expectedUid !== undefined && st.uid !== expectedUid) {
    throw new WardlineError(
      `refusing to connect to Unix socket owned by uid ${st.uid} (expected ${expectedUid})`,
    );
  }
  if ((st.mode & 0o077) !== 0) {
    throw new WardlineError(
      `refusing to connect to Unix socket with unsafe permissions 0o${(st.mode & 0o777).toString(8)}`,
    );
  }
}

export function verifyUnixSocketPath(pipeName: string): void {
  const st = fs.lstatSync(pipeName);
  const expectedUid = typeof process.geteuid === "function" ? process.geteuid() : undefined;
  validateUnixSocketStat(pipeName, st, expectedUid);
}

function validateTimeoutMs(timeoutMs: number): number {
  if (
    typeof timeoutMs !== "number" ||
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > MAX_TIMEOUT_MS
  ) {
    throw new WardlineError(
      `timeoutMs must be a positive finite number <= ${MAX_TIMEOUT_MS}, got ${String(timeoutMs)}`,
    );
  }
  return timeoutMs;
}

function readHeaderUInt32LE(chunks: Buffer[]): number {
  const first = chunks[0];
  if (first && first.length >= 4) {
    return first.readUInt32LE(0);
  }
  const hdr = Buffer.allocUnsafe(4);
  let offset = 0;
  for (const chunk of chunks) {
    const take = Math.min(4 - offset, chunk.length);
    chunk.copy(hdr, offset, 0, take);
    offset += take;
    if (offset === 4) break;
  }
  return hdr.readUInt32LE(0);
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

export function unwrapCheckedResponse(resp: unknown): GuardResponse {
  if (!resp || typeof resp !== "object" || Array.isArray(resp)) {
    throw new WardlineError("invalid Wardline response: expected JSON object");
  }
  const obj = resp as Record<string, unknown>;
  const status = obj.status;
  if (status === "ok") {
    return obj as unknown as GuardResponse;
  }
  if (status === "approval_required") {
    throw new ApprovalRequiredError(
      typeof obj.ticket_id === "string" ? obj.ticket_id : "",
      typeof obj.action_digest_hex === "string" ? obj.action_digest_hex : "",
      typeof obj.scope_key === "string" ? obj.scope_key : "",
      typeof obj.reason === "string" ? obj.reason : "",
    );
  }
  if (status === "denied") {
    throw new DeniedError(
      typeof obj.reason === "string" ? obj.reason : "denied",
      typeof obj.remediation === "string" ? obj.remediation : undefined,
    );
  }
  if (status === "error") {
    const code = typeof obj.code === "string" ? obj.code : "error";
    const message = typeof obj.message === "string" ? obj.message : "";
    throw new WardlineError(`${code}: ${message}`);
  }
  throw new WardlineError(
    `unexpected or missing Wardline response status: ${String(status)}`,
  );
}

function checkRunToolPayload(payload: Record<string, unknown>): void {
  const engineStatus = payload.status;
  const detail = typeof payload.detail === "string" ? payload.detail.trim() : "";
  const suffix = detail.length > 0 ? `: ${detail}` : "";
  if (
    (typeof engineStatus === "string" && RUN_TOOL_DENIED_STATUSES.has(engineStatus)) ||
    Boolean(payload.emulation_detected)
  ) {
    throw new DeniedError(`sandbox blocked execution (${String(engineStatus)})${suffix}`);
  }
  if (engineStatus === "TimeoutKilled" || Boolean(payload.timed_out)) {
    throw new WardlineError(`sandbox timed out execution (${String(engineStatus)})${suffix}`);
  }
  if (engineStatus === "MemoryLimit" || Boolean(payload.oom_killed)) {
    throw new WardlineError(
      `sandbox killed execution due to memory limit (${String(engineStatus)})${suffix}`,
    );
  }
  if (engineStatus !== "Ok") {
    throw new WardlineError(
      `sandbox execution failed with status ${String(engineStatus)}${suffix}`,
    );
  }
}

function unwrapRunToolResponse(resp: unknown): Record<string, unknown> {
  if (!resp || typeof resp !== "object" || Array.isArray(resp)) {
    throw new WardlineError("invalid runTool response: expected JSON object");
  }
  const obj = resp as Record<string, unknown>;
  const status = obj.status;
  if (status === "approval_required" || status === "denied" || status === "error") {
    unwrapCheckedResponse(obj);
  }
  if (status === "ok") {
    const inner = obj.payload;
    if (
      inner &&
      typeof inner === "object" &&
      !Array.isArray(inner) &&
      ("status" in inner ||
        "timed_out" in inner ||
        "oom_killed" in inner ||
        "emulation_detected" in inner)
    ) {
      checkRunToolPayload(inner as Record<string, unknown>);
    }
    return obj;
  }
  checkRunToolPayload(obj);
  return obj;
}

function unwrapFetchResponse(resp: unknown): Record<string, unknown> {
  if (!resp || typeof resp !== "object" || Array.isArray(resp)) {
    throw new WardlineError("invalid fetch response: expected JSON object");
  }
  const obj = resp as Record<string, unknown>;
  if ("status" in obj) {
    return unwrapCheckedResponse(obj) as unknown as Record<string, unknown>;
  }
  if (typeof obj.status_code === "number" && typeof obj.bytes_received === "number") {
    return obj;
  }
  return unwrapCheckedResponse(obj) as unknown as Record<string, unknown>;
}

export interface WardlineClientOptions {
  timeoutMs?: number;
}

export class WardlineClient {
  private readonly wardlineBin: string;
  private readonly pipeName: string;
  private readonly timeoutMs: number;

  constructor(
    wardlineBin = "wardline",
    pipeName = defaultPipeName(),
    options: WardlineClientOptions | number = {},
  ) {
    this.wardlineBin = wardlineBin;
    this.pipeName = pipeName;
    const timeoutMs =
      typeof options === "number" ? options : (options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.timeoutMs = validateTimeoutMs(timeoutMs);
  }

  protected async runJsonCli(
    cliArgs: string[],
    options: { allowExitCodes?: readonly number[] } = {},
  ): Promise<Record<string, unknown>> {
    const allowExitCodes = options.allowExitCodes ?? [0];
    try {
      const { stdout } = await execFileAsync(this.wardlineBin, cliArgs, {
        timeout: this.timeoutMs,
      });
      const trimmed = stdout.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        return JSON.parse(trimmed) as Record<string, unknown>;
      }
      return { status: "ok", output: trimmed };
    } catch (err: unknown) {
      const execErr = err as { code?: unknown; stdout?: unknown };
      const exitCode = typeof execErr?.code === "number" ? execErr.code : undefined;
      const stdout = execErr?.stdout;
      if (
        exitCode !== undefined &&
        allowExitCodes.includes(exitCode) &&
        typeof stdout === "string" &&
        stdout.trim().length > 0
      ) {
        try {
          return JSON.parse(stdout) as Record<string, unknown>;
        } catch {
          throw err;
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

  async runToolChecked(
    executable: string,
    args: string[] = [],
    policy = "schemas/wardline.v1.toml",
    options: { isolation?: string; approvalTicket?: string } = {},
  ): Promise<Record<string, unknown>> {
    try {
      const resp = await this.runTool(executable, args, policy, options);
      return unwrapRunToolResponse(resp);
    } catch (err: unknown) {
      const execErr = err as { code?: unknown; stdout?: unknown };
      const exitCode = typeof execErr?.code === "number" ? execErr.code : undefined;
      const stdout = execErr?.stdout;
      if (
        exitCode !== undefined &&
        (exitCode === EXIT_RUNTIME_ERROR ||
          exitCode === EXIT_DENIED ||
          exitCode === EXIT_APPROVAL_REQUIRED ||
          exitCode === 124 ||
          exitCode === 137) &&
        typeof stdout === "string" &&
        stdout.trim().length > 0
      ) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(stdout);
        } catch {
          throw err;
        }
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          unwrapRunToolResponse(parsed);
        }
      }
      throw err;
    }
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

  async fetchChecked(
    url: string,
    options: { method?: string; grant?: string; policy?: string } = {},
  ): Promise<Record<string, unknown>> {
    try {
      const resp = await this.fetch(url, options);
      return unwrapFetchResponse(resp);
    } catch (err: unknown) {
      const execErr = err as { code?: unknown; stdout?: unknown };
      const exitCode = typeof execErr?.code === "number" ? execErr.code : undefined;
      const stdout = execErr?.stdout;
      if (
        exitCode !== undefined &&
        (exitCode === EXIT_RUNTIME_ERROR ||
          exitCode === EXIT_DENIED ||
          exitCode === EXIT_APPROVAL_REQUIRED) &&
        typeof stdout === "string" &&
        stdout.trim().length > 0
      ) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(stdout);
        } catch {
          throw err;
        }
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const status = (parsed as Record<string, unknown>).status;
          if (status === "denied" || status === "approval_required" || status === "error") {
            unwrapCheckedResponse(parsed);
          }
        }
      }
      throw err;
    }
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

  async policyReload(certChain?: Record<string, unknown>): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "policy_reload" };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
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

  async sessionAdvancePhase(
    targetPhase: "setup" | "run" | string,
    certChain?: Record<string, unknown>,
  ): Promise<GuardResponse> {
    const req: Record<string, unknown> = {
      op: "session_advance_phase",
      target_phase: targetPhase,
    };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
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

  async escrowRollback(certChain?: Record<string, unknown>): Promise<GuardResponse> {
    const req: Record<string, unknown> = { op: "escrow_rollback" };
    if (certChain !== undefined) {
      req.cert_chain = certChain;
    }
    return unwrapCheckedResponse(await this.pipeRequest(req));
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

  async pipeRequest(
    req: Record<string, unknown>,
    options?: { timeoutMs?: number } | number,
  ): Promise<GuardResponse> {
    const timeoutMs = validateTimeoutMs(
      typeof options === "number" ? options : (options?.timeoutMs ?? this.timeoutMs),
    );
    validatePipeName(this.pipeName);
    const frame = encodeIpcFrame(req);
    const overallDeadlineMs = Date.now() + timeoutMs;

    const sendOnce = (attempt: number): Promise<GuardResponse> =>
      new Promise<GuardResponse>((resolve, reject) => {
        const remainingMs = overallDeadlineMs - Date.now();
        if (remainingMs <= 0) {
          reject(new WardlineError(`IPC request timed out after ${timeoutMs}ms`));
          return;
        }

        if (process.platform !== "win32") {
          try {
            verifyUnixSocketPath(this.pipeName);
          } catch (err: unknown) {
            reject(err);
            return;
          }
        }

        const socket = createConnection(this.pipeName);
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let frameLen: number | null = null;
        let connected = false;
        let settled = false;

        let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
        const clearDeadline = () => {
          if (deadlineTimer !== undefined) {
            clearTimeout(deadlineTimer);
            deadlineTimer = undefined;
          }
        };

        const rejectNoRetry = (err: Error) => {
          if (!settled) {
            settled = true;
            clearDeadline();
            socket.setTimeout(0);
            socket.destroy();
            reject(err);
          }
        };

        const fail = (err: Error) => {
          if (!settled) {
            settled = true;
            clearDeadline();
            socket.setTimeout(0);
            socket.destroy();
            const code = (err as NodeJS.ErrnoException).code;
            const isTransientPipe =
              !connected &&
              (code === "EBUSY" ||
                code === "EAGAIN" ||
                (process.platform === "win32" &&
                  this.pipeName.startsWith("\\\\") &&
                  code === "ENOENT"));
            if (isTransientPipe && attempt < PIPE_BUSY_MAX_RETRIES) {
              const backoffMs = pipeBusyBackoffMs(attempt);
              if (Date.now() + backoffMs < overallDeadlineMs) {
                setTimeout(() => {
                  sendOnce(attempt + 1).then(resolve, reject);
                }, backoffMs);
                return;
              }
            }
            reject(err);
          }
        };

        socket.setTimeout(remainingMs);
        deadlineTimer = setTimeout(() => {
          rejectNoRetry(new WardlineError(`IPC request timed out after ${timeoutMs}ms`));
        }, remainingMs);

        socket.on("timeout", () => {
          rejectNoRetry(new WardlineError(`IPC request timed out after ${timeoutMs}ms`));
        });

        socket.on("error", fail);
        socket.on("connect", () => {
          connected = true;
          socket.write(frame);
        });
        socket.on("data", (chunk: Buffer) => {
          if (settled) return;
          if (chunk.length === 0) return;
          chunks.push(chunk);
          totalBytes += chunk.length;

          if (frameLen === null && totalBytes >= 4) {
            const parsedLen = readHeaderUInt32LE(chunks);
            if (parsedLen === 0 || parsedLen > MAX_IPC_FRAME_BYTES) {
              rejectNoRetry(new WardlineError(`invalid IPC response length ${parsedLen}`));
              return;
            }
            frameLen = parsedLen;
          }

          if (frameLen !== null) {
            const expectedTotal = 4 + frameLen;
            if (totalBytes > expectedTotal) {
              rejectNoRetry(
                new WardlineError(
                  `IPC response frame exceeded declared length ${frameLen} (received ${totalBytes - 4} bytes)`,
                ),
              );
              return;
            }
            if (totalBytes === expectedTotal) {
              settled = true;
              clearDeadline();
              socket.setTimeout(0);
              socket.destroy();
              try {
                const full = Buffer.concat(chunks, totalBytes);
                const jsonBytes = full.subarray(4, expectedTotal);
                const jsonText = new TextDecoder("utf-8", { fatal: true }).decode(jsonBytes);
                resolve(JSON.parse(jsonText) as GuardResponse);
              } catch (e) {
                reject(e);
              }
            }
          }
        });
        socket.on("end", () => {
          if (!settled) {
            rejectNoRetry(new WardlineError("EOF reading pipe frame"));
          }
        });
        socket.on("close", (hadError: boolean) => {
          if (!settled) {
            rejectNoRetry(
              new WardlineError(
                hadError
                  ? "IPC socket closed with error before response completed"
                  : "IPC socket closed before response completed",
              ),
            );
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
            const payload = snap.payload;
            if (
              !payload ||
              typeof payload !== "object" ||
              Array.isArray(payload) ||
              (payload as Record<string, unknown>).panic_frozen !== false
            ) {
              if (
                payload &&
                typeof payload === "object" &&
                !Array.isArray(payload) &&
                (payload as Record<string, unknown>).panic_frozen === true
              ) {
                throw new DeniedError(
                  `guard panic_frozen: tool '${options.name}' blocked`,
                  "Resolve panic freeze before resuming agent tool execution.",
                );
              }
              throw new DeniedError(
                `guard snapshot invalid or missing explicit panic_frozen=false: tool '${options.name}' blocked`,
                "Verify guard daemon console_snapshot response before resuming execution.",
              );
            }
            const payloadObj = payload as Record<string, unknown>;
            if (
              payloadObj.behavioral_status !== undefined &&
              payloadObj.behavioral_status !== null
            ) {
              const bs = payloadObj.behavioral_status;
              if (
                typeof bs !== "object" ||
                Array.isArray(bs) ||
                (bs as Record<string, unknown>).tripped !== false
              ) {
                throw new DeniedError(
                  `behavioral guard lockdown/tripped: tool '${options.name}' blocked`,
                  "Resolve behavioral anomaly lockdown before resuming agent tool execution.",
                );
              }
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
