import assert from "node:assert/strict";
import test from "node:test";
import {
  ApprovalRequiredError,
  DeniedError,
  encodeIpcFrame,
  type GuardResponse,
  unwrapCheckedResponse,
  WardlineClient,
} from "../src/index.ts";

class RecordingClient extends WardlineClient {
  readonly recorded: Array<Record<string, unknown>> = [];
  readonly cliRecorded: Array<string[]> = [];

  override pipeRequest(req: Record<string, unknown>): Promise<GuardResponse> {
    this.recorded.push(req);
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
