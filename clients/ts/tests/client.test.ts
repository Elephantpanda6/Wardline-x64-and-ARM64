import assert from "node:assert/strict";
import test from "node:test";
import {
  ApprovalRequiredError,
  createWardlineToolMiddleware,
  DeniedError,
  encodeIpcFrame,
  type GuardRequest,
  type GuardResponse,
  type SubagentSummary,
  unwrapCheckedResponse,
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
