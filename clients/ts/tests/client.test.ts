import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import {
  ApprovalRequiredError,
  createWardlineToolMiddleware,
  defaultPipeName,
  DeniedError,
  encodeIpcFrame,
  EXIT_APPROVAL_REQUIRED,
  EXIT_DENIED,
  type GuardRequest,
  type GuardResponse,
  MAX_IPC_FRAME_BYTES,
  MAX_TIMEOUT_MS,
  type SubagentSummary,
  unwrapCheckedResponse,
  validatePipeName,
  validateUnixSocketStat,
  WardlineClient,
  WardlineError,
  wrapGuardedTool,
} from "../src/index.ts";

class RecordingClient extends WardlineClient {
  readonly recorded: Array<Record<string, unknown>> = [];
  readonly cliRecorded: Array<string[]> = [];
  private readonly responses: GuardResponse[];

  constructor(responses: GuardResponse[] = []) {
    super();
    this.responses = [...responses];
  }

  override pipeRequest(req: Record<string, unknown>): Promise<GuardResponse> {
    this.recorded.push(req);
    const next = this.responses.shift();
    if (next) {
      return Promise.resolve(next);
    }
    return Promise.resolve({ status: "ok", payload: req });
  }

  protected override runJsonCli(cliArgs: string[]): Promise<Record<string, unknown>> {
    this.cliRecorded.push(cliArgs);
    return Promise.resolve({ status: "ok", cliArgs });
  }
}

test("encodes IPC frame and unwraps typed errors", () => {
  const frame = encodeIpcFrame({ op: "health" });
  const len = frame.readUInt32LE(0);
  assert.equal(len, frame.length - 4);
  assert.deepEqual(JSON.parse(frame.subarray(4).toString("utf8")), { op: "health" });

  assert.throws(
    () =>
      unwrapCheckedResponse({
        status: "approval_required",
        ticket_id: "t-123",
        action_digest_hex: "deadbeef",
        scope_key: "fs_write:x",
        reason: "needs review",
      }),
    ApprovalRequiredError,
  );

  assert.throws(
    () =>
      unwrapCheckedResponse({
        status: "denied",
        reason: "blocked",
        remediation: "check policy",
      }),
    DeniedError,
  );

  const client = new WardlineClient();
  assert.ok(client);
});

test("wire protocol ops, content_b64, PE-OCH methods, and approveTicket CLI args", async () => {
  const client = new RecordingClient();

  await client.health();
  await client.learn();
  await client.fsRead("notes.txt", 512);
  await client.fsReadOpaque("secret.txt", ["api.github.com"], true);
  await client.fsWrite("out.txt", "foobar", { append: true, approvalTicketId: "t-1" });
  await client.fsWrite("bin.dat", new Uint8Array([0x00, 0xff, 0x80]));
  await client.provenanceStatus();
  await client.sessionAdvancePhase("run");
  await client.opaqueMint("secret", ["api.example.com"], false, 60);
  await client.opaqueInspect("wl://cap/0123456789abcdef0123456789abcdef");
  await client.escrowBegin("tx-ts");
  await client.escrowStatus();
  await client.escrowCommit("t-2");
  await client.escrowRollback();

  assert.deepEqual(client.recorded, [
    { op: "health" },
    { op: "capability_learn" },
    { op: "broker_file_read", path: "notes.txt", max_bytes: 512 },
    {
      op: "broker_file_read",
      path: "secret.txt",
      as_opaque_handle: true,
      allowed_hosts: ["api.github.com"],
      allow_fs_write: true,
    },
    {
      op: "broker_file_write",
      path: "out.txt",
      content_b64: Buffer.from("foobar", "utf8").toString("base64"),
      append: true,
      approval_ticket_id: "t-1",
    },
    {
      op: "broker_file_write",
      path: "bin.dat",
      content_b64: "AP+A",
      append: false,
    },
    { op: "provenance_status" },
    { op: "session_advance_phase", target_phase: "run" },
    {
      op: "opaque_mint",
      content_b64: Buffer.from("secret", "utf8").toString("base64"),
      allowed_hosts: ["api.example.com"],
      allow_fs_write: false,
      ttl_secs: 60,
    },
    {
      op: "opaque_inspect",
      handle: "wl://cap/0123456789abcdef0123456789abcdef",
    },
    { op: "escrow_begin", label: "tx-ts" },
    { op: "escrow_status" },
    { op: "escrow_commit", approval_ticket_id: "t-2" },
    { op: "escrow_rollback" },
  ]);

  await client.approveTicket("11111111-1111-1111-1111-111111111111");
  await client.approveTicket("22222222-2222-2222-2222-222222222222", "custom.json");
  assert.deepEqual(client.cliRecorded, [
    [
      "approve",
      "grant",
      "--state-dir",
      ".wardline",
      "--ticket",
      "11111111-1111-1111-1111-111111111111",
    ],
    [
      "approve",
      "grant",
      "--state-dir",
      ".wardline",
      "--ticket",
      "22222222-2222-2222-2222-222222222222",
      "--store",
      "custom.json",
    ],
  ]);
});

test("consoleSnapshot, approvalDecide, certRevokeList, and sendAuthenticated wire ops", async () => {
  const client = new RecordingClient();
  const cert = { nodes: [] };
  const proof = {
    nonce: Array.from({ length: 16 }, () => 1),
    timestamp_unix: 1750000000,
    signature: Array.from({ length: 64 }, () => 2),
  };

  await client.consoleSnapshot();
  await client.consoleSnapshot(cert);
  await client.approvalDecide("11111111-1111-1111-1111-111111111111", true);
  await client.approvalDecide("22222222-2222-2222-2222-222222222222", false, {
    approver: "secops",
    certChain: cert,
  });
  await client.certRevokeList();
  await client.certRevokeList(cert);
  await client.sendAuthenticated({ op: "console_snapshot", cert_chain: cert }, proof);

  assert.deepEqual(client.recorded, [
    { op: "console_snapshot" },
    { op: "console_snapshot", cert_chain: cert },
    {
      op: "approval_decide",
      ticket_id: "11111111-1111-1111-1111-111111111111",
      approve: true,
    },
    {
      op: "approval_decide",
      ticket_id: "22222222-2222-2222-2222-222222222222",
      approve: false,
      approver: "secops",
      cert_chain: cert,
    },
    { op: "cert_revoke_list" },
    { op: "cert_revoke_list", cert_chain: cert },
    {
      op: "authenticated",
      request: { op: "console_snapshot", cert_chain: cert },
      cert_proof: proof,
    },
  ]);

  await assert.rejects(
    () =>
      client.sendAuthenticated(
        { op: "authenticated", request: { op: "health" }, cert_proof: proof },
        proof,
      ),
    WardlineError,
  );
});

test("subagentSpawn, subagentList, subagentRevoke, and sendScoped wire ops", async () => {
  const client = new RecordingClient();
  const cert = { nodes: [] };
  const innerReq: GuardRequest = { op: "provenance_status" };
  const sampleSummary: SubagentSummary = {
    agent_id: "agent-1",
    label: "worker-a",
    isolated_escrow: false,
  };
  assert.equal(sampleSummary.agent_id, "agent-1");

  await client.subagentSpawn("worker-a");
  await client.subagentSpawn("worker-b", {
    parentAgentId: "parent-1",
    maxActions: 10,
    initialPhase: "run",
    isolatedEscrow: true,
    certChain: cert,
  });
  await client.subagentList();
  await client.subagentList(cert);
  await client.sendScoped("agent-1", innerReq);
  await client.subagentRevoke("agent-1");
  await client.subagentRevoke("agent-1", { reason: "task finished", certChain: cert });
  await client.subagentRevoke("agent-2", "quick stop", cert);

  assert.deepEqual(client.recorded, [
    {
      op: "subagent_spawn",
      label: "worker-a",
      isolated_escrow: false,
    },
    {
      op: "subagent_spawn",
      label: "worker-b",
      parent_agent_id: "parent-1",
      max_actions: 10,
      initial_phase: "run",
      isolated_escrow: true,
      cert_chain: cert,
    },
    { op: "subagent_list" },
    { op: "subagent_list", cert_chain: cert },
    {
      op: "scoped",
      agent_id: "agent-1",
      request: { op: "provenance_status" },
    },
    { op: "subagent_revoke", agent_id: "agent-1" },
    {
      op: "subagent_revoke",
      agent_id: "agent-1",
      reason: "task finished",
      cert_chain: cert,
    },
    {
      op: "subagent_revoke",
      agent_id: "agent-2",
      reason: "quick stop",
      cert_chain: cert,
    },
  ]);

  await assert.rejects(
    () =>
      client.sendScoped("agent-1", {
        op: "scoped",
        agent_id: "agent-2",
        request: { op: "health" },
      }),
    WardlineError,
  );
});

test("wrapGuardedTool and createWardlineToolMiddleware enforce fail-closed behavior", async () => {
  const client = new RecordingClient();
  const mw = createWardlineToolMiddleware(client, { workingDir: "." });

  const gitTool = mw.wrapExec("git", { name: "git_status", defaultArgs: ["status"] });
  assert.equal(gitTool.name, "git_status");
  const execRes = await gitTool.execute(["--short"]);
  assert.equal(execRes.status, "ok");

  const fetchTool = mw.wrapFetch("post", "https://api.github.com/issues", {
    grantId: "gh",
    timeoutMs: 2500,
  });
  const fetchRes = await fetchTool.execute("hello");
  assert.equal(fetchRes.status, "ok");

  assert.deepEqual(client.recorded, [
    {
      op: "run_tool",
      executable: "git",
      args: ["status", "--short"],
      env_overrides: [],
      working_dir: ".",
    },
    {
      op: "http_fetch",
      method: "POST",
      url: "https://api.github.com/issues",
      headers: [],
      body_b64: Buffer.from("hello", "utf8").toString("base64"),
      grant_id: "gh",
      timeout_ms: 2500,
    },
  ]);

  // Panic-frozen snapshot fails closed and never invokes handler
  let invoked = false;
  const frozenClient = new RecordingClient([
    { status: "ok", payload: { policy_name: "p", panic_frozen: true } },
  ]);
  const frozenTool = wrapGuardedTool(
    frozenClient,
    { name: "calc" },
    (n: number) => {
      invoked = true;
      return n + 1;
    },
  );
  await assert.rejects(() => frozenTool.execute(41), DeniedError);
  assert.equal(invoked, false);

  // ApprovalRequired fails closed by default
  const hitlClient = new RecordingClient([
    {
      status: "approval_required",
      ticket_id: "33333333-3333-3333-3333-333333333333",
      action_digest_hex: "deadbeef",
      scope_key: "exec:cargo",
      reason: "requires approval",
    },
  ]);
  const blockedExec = createWardlineToolMiddleware(hitlClient).wrapExec("cargo");
  await assert.rejects(() => blockedExec.execute(["build"]), ApprovalRequiredError);

  // Approval callback retries once with approved ticket
  const retryClient = new RecordingClient([
    {
      status: "approval_required",
      ticket_id: "44444444-4444-4444-4444-444444444444",
      action_digest_hex: "cafebabe",
      scope_key: "exec:cargo",
      reason: "requires approval",
    },
    { status: "ok", payload: { exit_code: 0 } },
  ]);
  const retryMw = createWardlineToolMiddleware(retryClient, {
    onApprovalRequired: (err) => err.ticketId,
  });
  const okExec = await retryMw.wrapExec("cargo").execute(["test"]);
  assert.equal(okExec.status, "ok");
  assert.equal(
    retryClient.recorded[1]?.approval_ticket_id,
    "44444444-4444-4444-4444-444444444444",
  );

  // Healthy guard permits wrapped handler
  const okClient = new RecordingClient([
    { status: "ok", payload: { policy_name: "p", panic_frozen: false } },
  ]);
  const okTool = wrapGuardedTool(okClient, { name: "calc" }, (n: number) => {
    invoked = true;
    return n + 1;
  });
  assert.equal(await okTool.execute(41), 42);
  assert.equal(invoked, true);
});

let testPipeSeq = 0;
function allocateTestPipe(): { pipePath: string; cleanup: () => void } {
  testPipeSeq += 1;
  if (process.platform === "win32") {
    return {
      pipePath: `\\\\.\\pipe\\wardline_ts_unit_${process.pid}_${Date.now()}_${testPipeSeq}`,
      cleanup: () => {},
    };
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wardline-ts-unit-"));
  const pipePath = path.join(dir, "guard.sock");
  return {
    pipePath,
    cleanup: () => {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

function startPipeServer(
  pipePath: string,
  onConn: (socket: net.Socket) => void,
): Promise<net.Server> {
  return new Promise((resolve, reject) => {
    const server = net.createServer(onConn);
    server.once("error", reject);
    server.listen(pipePath, () => {
      if (process.platform !== "win32") {
        fs.chmodSync(pipePath, 0o600);
      }
      resolve(server);
    });
  });
}

function closeServer(server: net.Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

test("S5D-H1: defaultPipeName and Unix socket stat verification", () => {
  assert.equal(
    defaultPipeName({ platform: "win32" }),
    "\\\\.\\pipe\\wardline_guard",
  );
  assert.equal(
    defaultPipeName({
      platform: "linux",
      env: { XDG_RUNTIME_DIR: "/run/user/1000" },
      euid: 1000,
    }),
    "/run/user/1000/wardline/guard.sock",
  );
  assert.equal(
    defaultPipeName({
      platform: "linux",
      env: { XDG_RUNTIME_DIR: "relative/runtime" },
      euid: 1000,
    }),
    "/tmp/wardline-1000/guard.sock",
  );
  assert.equal(
    defaultPipeName({ platform: "darwin", env: {}, euid: 501 }),
    "/tmp/wardline-501/guard.sock",
  );

  // Symlink rejected
  assert.throws(
    () =>
      validateUnixSocketStat(
        "/tmp/wardline-1000/guard.sock",
        { isSymbolicLink: () => true, isSocket: () => false, uid: 1000, mode: 0o120600 },
        1000,
      ),
    WardlineError,
  );
  // Non-socket rejected
  assert.throws(
    () =>
      validateUnixSocketStat(
        "/tmp/wardline-1000/guard.sock",
        { isSymbolicLink: () => false, isSocket: () => false, uid: 1000, mode: 0o100600 },
        1000,
      ),
    WardlineError,
  );
  // Wrong UID rejected
  assert.throws(
    () =>
      validateUnixSocketStat(
        "/tmp/wardline-1000/guard.sock",
        { isSymbolicLink: () => false, isSocket: () => true, uid: 2000, mode: 0o140600 },
        1000,
      ),
    WardlineError,
  );
  // Group/other permissions rejected
  assert.throws(
    () =>
      validateUnixSocketStat(
        "/tmp/wardline-1000/guard.sock",
        { isSymbolicLink: () => false, isSocket: () => true, uid: 1000, mode: 0o140660 },
        1000,
      ),
    WardlineError,
  );
  // Owner-only 0o600 socket with matching UID accepted
  validateUnixSocketStat(
    "/tmp/wardline-1000/guard.sock",
    { isSymbolicLink: () => false, isSocket: () => true, uid: 1000, mode: 0o140600 },
    1000,
  );
});

test("S5D-H3: validatePipeName blocks UNC leaks and local file overwrite", async () => {
  assert.equal(
    validatePipeName("\\\\.\\pipe\\wardline_guard", "win32"),
    "\\\\.\\pipe\\wardline_guard",
  );
  assert.equal(
    validatePipeName("\\\\.\\pipe\\wardline.v1-test_0", "win32"),
    "\\\\.\\pipe\\wardline.v1-test_0",
  );

  const badWinPipes = [
    "\\\\attacker\\pipe\\x",
    "\\\\192.0.2.10\\pipe\\wardline",
    "\\\\?\\pipe\\wardline_guard",
    "C:\\Users\\victim\\important.txt",
    "/tmp/wardline_guard.sock",
    "\\\\.\\pipe\\",
    "\\\\.\\pipe\\..",
    "\\\\.\\pipe\\.",
    "\\\\.\\pipe\\foo..bar",
    "\\\\.\\pipe\\sub\\pipe",
    "\\\\.\\pipe\\sub/pipe",
    "\\\\.\\pipe\\foo:bar",
    "\\\\.\\pipe\\foo\0bar",
    "",
  ];
  for (const bad of badWinPipes) {
    assert.throws(() => validatePipeName(bad, "win32"), WardlineError, `expected rejection: ${bad}`);
  }

  for (const badUnix of ["", "   ", "/tmp/bad\0.sock"]) {
    assert.throws(
      () => validatePipeName(badUnix, "linux"),
      WardlineError,
      `expected rejection: ${badUnix}`,
    );
  }

  if (process.platform === "win32") {
    const uncClient = new WardlineClient("wardline", "\\\\attacker\\pipe\\x");
    await assert.rejects(() => uncClient.pipeRequest({ op: "health" }), WardlineError);
    const fileClient = new WardlineClient("wardline", "C:\\Windows\\Temp\\overwrite.txt");
    await assert.rejects(() => fileClient.pipeRequest({ op: "health" }), WardlineError);
  }
});

test("S5D-H2: fail-closed response unwrapping, runToolChecked, and behavioral lockdown", async () => {
  for (const bad of [
    null,
    undefined,
    "ok",
    [],
    {},
    { payload: {} },
    { status: "unknown" },
    { status: "Ok" },
    { status: 200 },
  ]) {
    assert.throws(() => unwrapCheckedResponse(bad), WardlineError);
  }

  // Behavioral lockdown & missing/non-bool panic_frozen fail closed in wrapGuardedTool
  let invoked = false;
  const lockdownSnaps: GuardResponse[] = [
    { status: "ok", payload: null },
    { status: "ok", payload: { policy_name: "p" } },
    { status: "ok", payload: { policy_name: "p", panic_frozen: 0 } },
    {
      status: "ok",
      payload: {
        policy_name: "p",
        panic_frozen: false,
        behavioral_status: { tripped: true },
      },
    },
    {
      status: "ok",
      payload: {
        policy_name: "p",
        panic_frozen: false,
        behavioral_status: {},
      },
    },
    {
      status: "ok",
      payload: {
        policy_name: "p",
        panic_frozen: false,
        behavioral_status: "invalid",
      },
    },
  ];
  for (const snap of lockdownSnaps) {
    invoked = false;
    const tool = wrapGuardedTool(
      new RecordingClient([snap]),
      { name: "calc" },
      (x: number) => {
        invoked = true;
        return x + 1;
      },
    );
    await assert.rejects(() => tool.execute(1), DeniedError);
    assert.equal(invoked, false);
  }

  // Explicit panic_frozen === false and behavioral_status.tripped === false succeeds
  const armedClient = new RecordingClient([
    {
      status: "ok",
      payload: {
        policy_name: "p",
        panic_frozen: false,
        behavioral_status: { tripped: false },
      },
    },
  ]);
  const armedTool = wrapGuardedTool(armedClient, { name: "calc" }, (x: number) => {
    invoked = true;
    return x + 1;
  });
  assert.equal(await armedTool.execute(41), 42);
  assert.equal(invoked, true);

  // runToolChecked sandbox kills and CLI error unwrapping
  class StubCliClient extends WardlineClient {
    nextResult: Record<string, unknown> | Error = { status: "Ok" };
    protected override runJsonCli(): Promise<Record<string, unknown>> {
      if (this.nextResult instanceof Error) {
        return Promise.reject(this.nextResult);
      }
      return Promise.resolve(this.nextResult);
    }
  }

  const stub = new StubCliClient();
  stub.nextResult = {
    status: "Ok",
    exit_code: 0,
    timed_out: false,
    oom_killed: false,
    emulation_detected: false,
  };
  const okRun = await stub.runToolChecked("echo", ["hi"]);
  assert.equal(okRun.status, "Ok");

  const sandboxFailCases: Array<[Record<string, unknown>, typeof WardlineError]> = [
    [{ status: "TimeoutKilled", timed_out: true }, WardlineError],
    [{ status: "MemoryLimit", oom_killed: true }, WardlineError],
    [{ status: "PrismBlocked", emulation_detected: true }, DeniedError],
    [{ status: "IsolationUnavailable" }, WardlineError],
    [{ status: "Ok", timed_out: true }, WardlineError],
    [{ status: "Ok", oom_killed: true }, WardlineError],
    [{ status: "Ok", emulation_detected: true }, DeniedError],
  ];
  for (const [payload, errCtor] of sandboxFailCases) {
    stub.nextResult = payload;
    await assert.rejects(() => stub.runToolChecked("tool"), errCtor);
  }

  // Simulated non-zero CLI error with JSON stdout in runToolChecked and fetchChecked
  const makeCliErr = (code: number, stdout: string) =>
    Object.assign(new Error(`exit ${code}`), { code, stdout });

  stub.nextResult = makeCliErr(
    EXIT_DENIED,
    JSON.stringify({ status: "denied", reason: "blocked by policy" }),
  );
  await assert.rejects(() => stub.runToolChecked("tool"), DeniedError);
  await assert.rejects(() => stub.fetchChecked("https://example.com/"), DeniedError);

  stub.nextResult = makeCliErr(
    EXIT_APPROVAL_REQUIRED,
    JSON.stringify({
      status: "approval_required",
      ticket_id: "t-77",
      action_digest_hex: "ab",
      scope_key: "net:example",
      reason: "gate",
    }),
  );
  await assert.rejects(() => stub.fetchChecked("https://example.com/"), ApprovalRequiredError);

  stub.nextResult = { status_code: 200, bytes_received: 2, body_utf8_lossy: "ok", headers: [] };
  const okFetch = await stub.fetchChecked("https://example.com/");
  assert.equal(okFetch.status_code, 200);

  stub.nextResult = { unexpected: true };
  await assert.rejects(() => stub.fetchChecked("https://example.com/"), WardlineError);
});

test("S5D-M3: certChain parity on policyReload, escrowRollback, sessionAdvancePhase", async () => {
  const client = new RecordingClient();
  const cert = { nodes: [{ id: "c-ts-1" }] };

  await client.policyReload();
  await client.policyReload(cert);
  await client.escrowRollback();
  await client.escrowRollback(cert);
  await client.sessionAdvancePhase("run");
  await client.sessionAdvancePhase("run", cert);

  assert.deepEqual(client.recorded, [
    { op: "policy_reload" },
    { op: "policy_reload", cert_chain: cert },
    { op: "escrow_rollback" },
    { op: "escrow_rollback", cert_chain: cert },
    { op: "session_advance_phase", target_phase: "run" },
    { op: "session_advance_phase", target_phase: "run", cert_chain: cert },
  ]);
});

test("S5D-M1 & S5D-M2: chunked frame assembly, oversized/trailing rejection, timeout, close, and no post-connect retry", async () => {
  // Invalid timeoutMs rejected (<= 0, non-finite, or > 32-bit signed int max 2_147_483_647)
  assert.throws(() => new WardlineClient("wardline", undefined, { timeoutMs: 0 }), WardlineError);
  assert.throws(() => new WardlineClient("wardline", undefined, { timeoutMs: -5 }), WardlineError);
  assert.throws(
    () => new WardlineClient("wardline", undefined, { timeoutMs: MAX_TIMEOUT_MS + 1 }),
    WardlineError,
  );
  assert.throws(
    () => new WardlineClient("wardline", undefined, { timeoutMs: Number.MAX_SAFE_INTEGER }),
    WardlineError,
  );
  assert.ok(new WardlineClient("wardline", undefined, { timeoutMs: MAX_TIMEOUT_MS }));
  await assert.rejects(
    () => new WardlineClient().pipeRequest({ op: "health" }, { timeoutMs: MAX_TIMEOUT_MS + 1 }),
    WardlineError,
  );

  // 0. Invalid UTF-8 bytes in IPC response payload must fail closed (never silently insert U+FFFD)
  {
    const { pipePath, cleanup } = allocateTestPipe();
    const badBody = Buffer.concat([
      Buffer.from('{"status":"ok","payload":{"s":"', "utf8"),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('"}}', "utf8"),
    ]);
    const hdr = Buffer.alloc(4);
    hdr.writeUInt32LE(badBody.length, 0);
    const badFrame = Buffer.concat([hdr, badBody]);
    const server = await startPipeServer(pipePath, (sock) => {
      sock.once("data", () => {
        sock.write(badFrame);
      });
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 5000 });
      await assert.rejects(() => client.pipeRequest({ op: "health" }), TypeError);
    } finally {
      await closeServer(server);
      cleanup();
    }
  }

  // 1. Chunked frame assembly (header split byte-by-byte + payload split across small chunks)
  {
    const { pipePath, cleanup } = allocateTestPipe();
    const expected = { status: "ok" as const, payload: { chunked: true, n: 42 } };
    const respFrame = encodeIpcFrame(expected as unknown as Record<string, unknown>);
    const server = await startPipeServer(pipePath, (sock) => {
      sock.once("data", () => {
        // Trickle 1 byte at a time across header and payload
        let idx = 0;
        const pushNext = () => {
          if (idx >= respFrame.length) return;
          const end = idx < 4 ? idx + 1 : Math.min(idx + 5, respFrame.length);
          sock.write(respFrame.subarray(idx, end));
          idx = end;
          if (idx < respFrame.length) {
            setTimeout(pushNext, 2);
          }
        };
        pushNext();
      });
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 5000 });
      const res = await client.pipeRequest({ op: "health" });
      assert.deepEqual(res, expected);
    } finally {
      await closeServer(server);
      cleanup();
    }
  }

  // 2. Zero-length and oversized frameLen (> MAX_IPC_FRAME_BYTES) rejected immediately on header
  for (const badLen of [0, MAX_IPC_FRAME_BYTES + 1]) {
    const { pipePath, cleanup } = allocateTestPipe();
    const server = await startPipeServer(pipePath, (sock) => {
      sock.once("data", () => {
        const hdr = Buffer.alloc(4);
        hdr.writeUInt32LE(badLen, 0);
        sock.write(hdr);
      });
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 5000 });
      await assert.rejects(() => client.pipeRequest({ op: "health" }), WardlineError);
    } finally {
      await closeServer(server);
      cleanup();
    }
  }

  // 3. Trailing extra bytes (totalBytes > 4 + frameLen) rejected immediately
  {
    const { pipePath, cleanup } = allocateTestPipe();
    const valid = encodeIpcFrame({ status: "ok", payload: {} });
    const withTrailing = Buffer.concat([valid, Buffer.from("EXTRA")]);
    const server = await startPipeServer(pipePath, (sock) => {
      sock.once("data", () => {
        sock.write(withTrailing);
      });
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 5000 });
      await assert.rejects(() => client.pipeRequest({ op: "health" }), WardlineError);
    } finally {
      await closeServer(server);
      cleanup();
    }
  }

  // 4. Abrupt close before complete frame rejects cleanly without hanging & does NOT retry after connect
  {
    const { pipePath, cleanup } = allocateTestPipe();
    let connections = 0;
    const server = await startPipeServer(pipePath, (sock) => {
      connections += 1;
      sock.once("data", () => {
        // Send partial header only and reset/destroy immediately
        sock.write(Buffer.from([0x10, 0x00]));
        sock.destroy();
      });
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 5000 });
      await assert.rejects(() => client.pipeRequest({ op: "escrow_commit" }), Error);
      assert.equal(connections, 1, "must NOT retry after connect/write");
    } finally {
      await closeServer(server);
      cleanup();
    }
  }

  // 5. Timeout rejects cleanly on silent server without hanging
  {
    const { pipePath, cleanup } = allocateTestPipe();
    const openSockets: net.Socket[] = [];
    const server = await startPipeServer(pipePath, (sock) => {
      openSockets.push(sock);
      // Intentionally never respond
    });
    try {
      const client = new WardlineClient("wardline", pipePath, { timeoutMs: 120 });
      await assert.rejects(() => client.pipeRequest({ op: "health" }), WardlineError);
    } finally {
      for (const s of openSockets) s.destroy();
      await closeServer(server);
      cleanup();
    }
  }
});

test("S5D-M5: runJsonCli does not swallow non-zero exit with JSON stdout", async () => {
  // Use current Node binary to emit JSON and exit with code 2 (EXIT_DENIED)
  class ExposedCliClient extends WardlineClient {
    callCli(args: string[], allowExitCodes?: number[]) {
      return this.runJsonCli(args, allowExitCodes ? { allowExitCodes } : {});
    }
  }

  const client = new ExposedCliClient(process.execPath, undefined, { timeoutMs: 5000 });
  const cliArgs = [
    "-e",
    'process.stdout.write(JSON.stringify({status:"denied",reason:"nope"})); process.exit(2);',
  ];

  // Default allowExitCodes=[0] rejects instead of swallowing exit code 2
  await assert.rejects(() => client.callCli(cliArgs));

  // Explicit allowExitCodes=[0, 2] parses the structured JSON
  const parsed = await client.callCli(cliArgs, [0, EXIT_DENIED]);
  assert.equal(parsed.status, "denied");
});
