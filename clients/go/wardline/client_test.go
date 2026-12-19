package wardline

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestIPCFrameAndCheckedResponse(t *testing.T) {
	frame, err := EncodeIPCFrame(buildHealthRequest())
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}
	if len(frame) <= 4 {
		t.Fatalf("frame unexpectedly short: %d", len(frame))
	}

	okBytes, err := EncodeIPCFrame(&GuardResponse{Status: "ok"})
	if err != nil {
		t.Fatalf("encode ok response failed: %v", err)
	}
	decoded, err := DecodeIPCFrame(bytes.NewReader(okBytes))
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, err := CheckResponse(decoded); err != nil {
		t.Fatalf("unexpected error checking ok response: %v", err)
	}

	var appErr *ApprovalRequiredError
	_, err = CheckResponse(&GuardResponse{
		Status:   "approval_required",
		TicketID: "t-1",
		ScopeKey: "exec:cargo",
		Reason:   "human confirm",
	})
	if !errors.As(err, &appErr) {
		t.Fatalf("expected ApprovalRequiredError, got %v", err)
	}
}

func TestDecodeIPCFrameTruncatedMaxLenAndLargePayload(t *testing.T) {
	// 4-byte 16 MiB header with 0 payload bytes must return io.ErrUnexpectedEOF without 16 MiB upfront alloc.
	var maxHdr [4]byte
	binary.LittleEndian.PutUint32(maxHdr[:], MaxIPCFrameBytes)
	if _, err := DecodeIPCFrame(bytes.NewReader(maxHdr[:])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for truncated 16 MiB frame, got %v", err)
	}

	// Partial payload after 16 MiB header also returns io.ErrUnexpectedEOF.
	partial := append(append([]byte(nil), maxHdr[:]...), []byte(`{"status":"ok"`)...)
	if _, err := DecodeIPCFrame(bytes.NewReader(partial)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for partial 16 MiB frame, got %v", err)
	}

	// Zero-length and oversized frame headers fail closed.
	var zeroHdr [4]byte
	if _, err := DecodeIPCFrame(bytes.NewReader(zeroHdr[:])); err == nil {
		t.Fatal("expected zero-length IPC frame to be rejected")
	}
	var overHdr [4]byte
	binary.LittleEndian.PutUint32(overHdr[:], MaxIPCFrameBytes+1)
	if _, err := DecodeIPCFrame(bytes.NewReader(overHdr[:])); err == nil {
		t.Fatal("expected >MaxIPCFrameBytes IPC frame to be rejected")
	}

	// Valid >64 KiB payload roundtrips cleanly through incremental LimitReader decode.
	largeVal := strings.Repeat("x", 100*1024)
	encoded, err := EncodeIPCFrame(&GuardResponse{
		Status:  "ok",
		Payload: map[string]any{"blob": largeVal},
	})
	if err != nil {
		t.Fatalf("encode large frame failed: %v", err)
	}
	decoded, err := DecodeIPCFrame(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode large frame failed: %v", err)
	}
	if decoded.Status != "ok" {
		t.Fatalf("unexpected decoded status: %q", decoded.Status)
	}
	payloadMap, ok := decoded.Payload.(map[string]any)
	if !ok || payloadMap["blob"] != largeVal {
		t.Fatalf("large payload mismatch after roundtrip")
	}
}

func FuzzDecodeIPCFrame(f *testing.F) {
	if okFrame, err := EncodeIPCFrame(&GuardResponse{Status: "ok", Payload: map[string]any{"pong": true}}); err == nil {
		f.Add(okFrame)
	}
	var maxHdr [4]byte
	binary.LittleEndian.PutUint32(maxHdr[:], MaxIPCFrameBytes)
	f.Add(maxHdr[:])
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 0, 0, 1})
	f.Add([]byte{2, 0, 0, 0, '{', '}'})
	f.Add([]byte{5, 0, 0, 0, 'n', 'o', 't', '-', 'j'})

	f.Fuzz(func(t *testing.T, data []byte) {
		resp, err := DecodeIPCFrame(bytes.NewReader(data))
		if err != nil {
			return
		}
		if resp == nil {
			t.Fatal("DecodeIPCFrame returned nil response with nil error")
		}
		reencoded, encErr := EncodeIPCFrame(resp)
		if encErr != nil {
			return
		}
		roundtrip, decErr := DecodeIPCFrame(bytes.NewReader(reencoded))
		if decErr != nil {
			t.Fatalf("roundtrip DecodeIPCFrame failed: %v", decErr)
		}
		if roundtrip.Status != resp.Status {
			t.Fatalf("roundtrip status mismatch: got %q want %q", roundtrip.Status, resp.Status)
		}
	})
}

func TestCheckResponseFailsClosedOnUnknownOrMissingStatus(t *testing.T) {
	if _, err := CheckResponse(nil); err == nil {
		t.Fatal("expected nil GuardResponse to fail closed")
	}

	for _, status := range []string{"", "unknown", "OK", "pending"} {
		resp, err := CheckResponse(&GuardResponse{Status: status})
		if err == nil || resp != nil {
			t.Fatalf("expected status %q to fail closed, got resp=%#v err=%v", status, resp, err)
		}
		if !strings.Contains(err.Error(), "unexpected or missing guard response status") {
			t.Fatalf("unexpected error message for status %q: %v", status, err)
		}
	}

	var deniedErr *DeniedError
	if _, err := CheckResponse(&GuardResponse{
		Status:      "denied",
		Reason:      "blocked by policy",
		Remediation: "allow host",
	}); !errors.As(err, &deniedErr) {
		t.Fatalf("expected *DeniedError, got %v", err)
	}

	if _, err := CheckResponse(&GuardResponse{
		Status:  "error",
		Code:    "invalid_request",
		Message: "bad field",
	}); err == nil || err.Error() != "invalid_request: bad field" {
		t.Fatalf("expected formatted error response, got %v", err)
	}
}

func TestValidatePipeNameRejectsUNCAndLocalFiles(t *testing.T) {
	validWin := []string{
		`\\.\pipe\wardline_guard`,
		`\\.\pipe\wardline-test_1.0`,
		`\\.\pipe\A.B_C-9`,
	}
	for _, p := range validWin {
		if err := validateWindowsPipeName(p); err != nil {
			t.Fatalf("expected valid Windows pipe %q, got error: %v", p, err)
		}
	}

	invalidWin := []string{
		"",
		`\\.\pipe\`,
		`\\evil.example\pipe\wardline_guard`,
		`\\127.0.0.1\pipe\wardline_guard`,
		`\\?\pipe\wardline_guard`,
		`\\.\PIPE\wardline_guard`,
		`\\.\pipe\sub\wardline_guard`,
		`\\.\pipe\sub/wardline_guard`,
		`\\.\pipe\..`,
		`\\.\pipe\foo..bar`,
		`\\.\pipe\.`,
		`\\.\pipe\foo:bar`,
		"\\\\.\\pipe\\foo\x00bar",
		`\\.\pipe\has space`,
		`C:\Windows\Temp\overwrite.txt`,
		`relative_local_file.txt`,
	}
	for _, p := range invalidWin {
		if err := validateWindowsPipeName(p); err == nil {
			t.Fatalf("expected Windows pipe %q to be rejected", p)
		}
	}

	validUnix := []string{
		"/tmp/wardline-1000/guard.sock",
		"/run/user/1000/wardline/guard.sock",
	}
	for _, p := range validUnix {
		if err := validateUnixPipeName(p); err != nil {
			t.Fatalf("expected valid Unix socket path %q, got error: %v", p, err)
		}
	}

	invalidUnix := []string{
		"",
		"/tmp/bad\x00.sock",
	}
	for _, p := range invalidUnix {
		if err := validateUnixPipeName(p); err == nil {
			t.Fatalf("expected Unix socket path %q to be rejected", p)
		}
	}

	// Ensure PipeRequest fails closed BEFORE opening/creating any local file.
	tmpFile := filepath.Join(t.TempDir(), "must_not_exist.txt")
	if runtime.GOOS == "windows" {
		client := NewClient("wardline", tmpFile)
		if _, err := client.Health(); err == nil {
			t.Fatalf("expected local file path %q to be rejected on Windows", tmpFile)
		}
		if _, err := os.Stat(tmpFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected local file %q not to be created, stat err=%v", tmpFile, err)
		}
		uncClient := NewClient("wardline", `\\evil.example\pipe\wardline_guard`)
		if _, err := uncClient.Health(); err == nil {
			t.Fatal("expected remote UNC pipe path to be rejected on Windows")
		}
	}

	emptyClient := &Client{WardlineBin: "wardline", PipeName: ""}
	if _, err := emptyClient.Health(); err == nil {
		t.Fatal("expected empty PipeName to be rejected")
	}
}

func TestDefaultPipeNameAndTimeoutDefaults(t *testing.T) {
	def := DefaultPipeName()
	if def == "" {
		t.Fatal("DefaultPipeName must not be empty")
	}
	if def == "/tmp/wardline_guard.sock" {
		t.Fatalf("DefaultPipeName must not use shared world-writable path %q", def)
	}
	if err := ValidatePipeName(def); err != nil {
		t.Fatalf("DefaultPipeName %q failed ValidatePipeName: %v", def, err)
	}
	if runtime.GOOS == "windows" && def != `\\.\pipe\wardline_guard` {
		t.Fatalf("unexpected Windows DefaultPipeName: %q", def)
	}

	c := NewClient("", "")
	if DefaultIPCTimeout != 30*time.Second || c.Timeout != DefaultIPCTimeout {
		t.Fatalf("expected 30s default timeout, got %v", c.Timeout)
	}
	if got := (&Client{}).effectiveTimeout(); got != 30*time.Second {
		t.Fatalf("expected zero-value Client effectiveTimeout=30s, got %v", got)
	}
	if got := (&Client{Timeout: -5 * time.Second}).effectiveTimeout(); got != 30*time.Second {
		t.Fatalf("expected negative Timeout to fall back to 30s, got %v", got)
	}
	if got := (&Client{Timeout: 7 * time.Second}).effectiveTimeout(); got != 7*time.Second {
		t.Fatalf("expected explicit Timeout 7s, got %v", got)
	}
}

func TestWireProtocolPayloadsAndBusyDetection(t *testing.T) {
	maxBytes := 256
	ttl := uint64(60)
	timeoutMs := uint64(5000)
	maxActions := uint64(10)
	cert := map[string]any{"nodes": []any{}}

	cases := []struct {
		name string
		got  map[string]any
		want map[string]any
	}{
		{"health", buildHealthRequest(), map[string]any{"op": "health"}},
		{"learn", buildLearnRequest(), map[string]any{"op": "capability_learn"}},
		{
			"fs_read",
			buildFsReadRequest("notes.txt", &maxBytes, nil),
			map[string]any{"op": "broker_file_read", "path": "notes.txt", "max_bytes": 256},
		},
		{
			"fs_read_cert",
			buildFsReadRequest("notes.txt", &maxBytes, cert),
			map[string]any{
				"op":         "broker_file_read",
				"path":       "notes.txt",
				"max_bytes":  256,
				"cert_chain": cert,
			},
		},
		{
			"fs_read_opaque",
			buildFsReadOpaqueRequest("secret.txt", nil, true, nil, nil),
			map[string]any{
				"op":               "broker_file_read",
				"path":             "secret.txt",
				"as_opaque_handle": true,
				"allowed_hosts":    []string{},
				"allow_fs_write":   true,
			},
		},
		{
			"fs_read_opaque_options",
			buildFsReadOpaqueRequest("secret.txt", []string{"api.example.com"}, false, &maxBytes, cert),
			map[string]any{
				"op":               "broker_file_read",
				"path":             "secret.txt",
				"as_opaque_handle": true,
				"allowed_hosts":    []string{"api.example.com"},
				"allow_fs_write":   false,
				"max_bytes":        256,
				"cert_chain":       cert,
			},
		},
		{
			"fs_write",
			buildFsWriteRequest("out.txt", []byte("foobar"), true, "t-1", nil),
			map[string]any{
				"op":                 "broker_file_write",
				"path":               "out.txt",
				"content_b64":        "Zm9vYmFy",
				"append":             true,
				"approval_ticket_id": "t-1",
			},
		},
		{
			"fs_write_cert",
			buildFsWriteRequest("out.txt", []byte("foobar"), false, "t-1", cert),
			map[string]any{
				"op":                 "broker_file_write",
				"path":               "out.txt",
				"content_b64":        "Zm9vYmFy",
				"append":             false,
				"approval_ticket_id": "t-1",
				"cert_chain":         cert,
			},
		},
		{"provenance_status", buildProvenanceStatusRequest(), map[string]any{"op": "provenance_status"}},
		{
			"session_advance_phase",
			buildSessionAdvancePhaseRequest("run", nil),
			map[string]any{"op": "session_advance_phase", "target_phase": "run"},
		},
		{
			"session_advance_phase_cert",
			buildSessionAdvancePhaseRequest("run", cert),
			map[string]any{
				"op":           "session_advance_phase",
				"target_phase": "run",
				"cert_chain":   cert,
			},
		},
		{
			"opaque_mint",
			buildOpaqueMintRequest([]byte("secret"), []string{"api.github.com"}, false, &ttl, nil),
			map[string]any{
				"op":             "opaque_mint",
				"content_b64":    "c2VjcmV0",
				"allowed_hosts":  []string{"api.github.com"},
				"allow_fs_write": false,
				"ttl_secs":       uint64(60),
			},
		},
		{
			"opaque_mint_cert",
			buildOpaqueMintRequest([]byte("secret"), []string{"api.github.com"}, true, &ttl, cert),
			map[string]any{
				"op":             "opaque_mint",
				"content_b64":    "c2VjcmV0",
				"allowed_hosts":  []string{"api.github.com"},
				"allow_fs_write": true,
				"ttl_secs":       uint64(60),
				"cert_chain":     cert,
			},
		},
		{
			"opaque_inspect",
			buildOpaqueInspectRequest("wl://cap/0123456789abcdef0123456789abcdef"),
			map[string]any{
				"op":     "opaque_inspect",
				"handle": "wl://cap/0123456789abcdef0123456789abcdef",
			},
		},
		{"escrow_begin", buildEscrowBeginRequest("tx-go", nil), map[string]any{"op": "escrow_begin", "label": "tx-go"}},
		{
			"escrow_begin_cert",
			buildEscrowBeginRequest("tx-go", cert),
			map[string]any{"op": "escrow_begin", "label": "tx-go", "cert_chain": cert},
		},
		{"escrow_status", buildEscrowStatusRequest(), map[string]any{"op": "escrow_status"}},
		{
			"escrow_commit",
			buildEscrowCommitRequest("t-2", nil),
			map[string]any{"op": "escrow_commit", "approval_ticket_id": "t-2"},
		},
		{
			"escrow_commit_cert",
			buildEscrowCommitRequest("t-2", cert),
			map[string]any{"op": "escrow_commit", "approval_ticket_id": "t-2", "cert_chain": cert},
		},
		{"escrow_rollback", buildEscrowRollbackRequest(nil), map[string]any{"op": "escrow_rollback"}},
		{
			"escrow_rollback_cert",
			buildEscrowRollbackRequest(cert),
			map[string]any{"op": "escrow_rollback", "cert_chain": cert},
		},
		{
			"run_tool",
			buildRunToolRequest(
				"git",
				[]string{"status", "--short"},
				".",
				[][2]string{{"RUST_LOG", "info"}},
				"t-3",
				cert,
			),
			map[string]any{
				"op":                 "run_tool",
				"executable":         "git",
				"args":               []string{"status", "--short"},
				"working_dir":        ".",
				"env_overrides":      [][2]string{{"RUST_LOG", "info"}},
				"approval_ticket_id": "t-3",
				"cert_chain":         cert,
			},
		},
		{
			"http_fetch",
			buildHttpFetchRequest(
				"post",
				"https://api.example.com/v1/items",
				[][2]string{{"Accept", "application/json"}},
				[]byte("foobar"),
				"grant-1",
				&timeoutMs,
				"t-4",
				cert,
			),
			map[string]any{
				"op":                 "http_fetch",
				"method":             "POST",
				"url":                "https://api.example.com/v1/items",
				"headers":            [][2]string{{"Accept", "application/json"}},
				"body_b64":           "Zm9vYmFy",
				"grant_id":           "grant-1",
				"timeout_ms":         uint64(5000),
				"approval_ticket_id": "t-4",
				"cert_chain":         cert,
			},
		},
		{"policy_reload", buildPolicyReloadRequest(nil), map[string]any{"op": "policy_reload"}},
		{"policy_reload_cert", buildPolicyReloadRequest(cert), map[string]any{"op": "policy_reload", "cert_chain": cert}},
		{"console_snapshot_bare", buildConsoleSnapshotRequest(nil), map[string]any{"op": "console_snapshot"}},
		{"console_snapshot_cert", buildConsoleSnapshotRequest(cert), map[string]any{"op": "console_snapshot", "cert_chain": cert}},
		{
			"approval_decide_bare",
			buildApprovalDecideRequest("11111111-1111-1111-1111-111111111111", true, "", nil),
			map[string]any{
				"op":        "approval_decide",
				"ticket_id": "11111111-1111-1111-1111-111111111111",
				"approve":   true,
			},
		},
		{
			"approval_decide_full",
			buildApprovalDecideRequest("22222222-2222-2222-2222-222222222222", false, "secops", cert),
			map[string]any{
				"op":         "approval_decide",
				"ticket_id":  "22222222-2222-2222-2222-222222222222",
				"approve":    false,
				"approver":   "secops",
				"cert_chain": cert,
			},
		},
		{"cert_revoke_list_bare", buildCertRevokeListRequest(nil), map[string]any{"op": "cert_revoke_list"}},
		{"cert_revoke_list_cert", buildCertRevokeListRequest(cert), map[string]any{"op": "cert_revoke_list", "cert_chain": cert}},
		{
			"subagent_spawn_bare",
			buildSubagentSpawnRequest("worker-a", "", nil, "", false, nil),
			map[string]any{
				"op":              "subagent_spawn",
				"label":           "worker-a",
				"isolated_escrow": false,
			},
		},
		{
			"subagent_spawn_full",
			buildSubagentSpawnRequest("worker-b", "parent-1", &maxActions, "run", true, cert),
			map[string]any{
				"op":              "subagent_spawn",
				"label":           "worker-b",
				"parent_agent_id": "parent-1",
				"max_actions":     uint64(10),
				"initial_phase":   "run",
				"isolated_escrow": true,
				"cert_chain":      cert,
			},
		},
		{"subagent_list_bare", buildSubagentListRequest(nil), map[string]any{"op": "subagent_list"}},
		{"subagent_list_cert", buildSubagentListRequest(cert), map[string]any{"op": "subagent_list", "cert_chain": cert}},
		{
			"subagent_revoke_bare",
			buildSubagentRevokeRequest("agent-1", "", nil),
			map[string]any{"op": "subagent_revoke", "agent_id": "agent-1"},
		},
		{
			"subagent_revoke_full",
			buildSubagentRevokeRequest("agent-1", "done", cert),
			map[string]any{
				"op":         "subagent_revoke",
				"agent_id":   "agent-1",
				"reason":     "done",
				"cert_chain": cert,
			},
		},
	}

	for _, tc := range cases {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Fatalf("%s: got %#v, want %#v", tc.name, tc.got, tc.want)
		}
		encoded, err := json.Marshal(tc.got)
		if err != nil {
			t.Fatalf("%s: marshal failed: %v", tc.name, err)
		}
		if !strings.Contains(string(encoded), `"op":`) {
			t.Fatalf("%s: missing op field in %s", tc.name, string(encoded))
		}
	}

	baseReq := buildEscrowBeginRequest("tx-cert", nil)
	attached := withCertChain(baseReq, cert)
	if _, mutated := baseReq["cert_chain"]; mutated {
		t.Fatal("withCertChain must not mutate caller request map")
	}
	if !reflect.DeepEqual(attached["cert_chain"], cert) {
		t.Fatalf("expected attached cert_chain %#v, got %#v", cert, attached["cert_chain"])
	}
	if !reflect.DeepEqual(withCertChain(baseReq, nil), baseReq) {
		t.Fatal("withCertChain with nil cert should return original request unchanged")
	}

	if !isPipeBusyError(syscall.Errno(231)) {
		t.Fatal("expected ERROR_PIPE_BUSY (231) to be detected as busy")
	}
	if isPipeBusyError(errors.New("permission denied")) {
		t.Fatal("did not expect permission denied to be detected as busy")
	}
	if pipeBusyBackoff(0) != 25*time.Millisecond ||
		pipeBusyBackoff(15) != 50*time.Millisecond ||
		pipeBusyBackoff(30) != 100*time.Millisecond {
		t.Fatalf("unexpected stepped backoff values: %v, %v, %v",
			pipeBusyBackoff(0), pipeBusyBackoff(15), pipeBusyBackoff(30))
	}

	proof := CertProof{
		Nonce:         [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		TimestampUnix: 1750000000,
		Signature:     []byte{9, 8, 7, 6},
	}
	authReq, err := buildAuthenticatedRequest(buildConsoleSnapshotRequest(cert), proof)
	if err != nil {
		t.Fatalf("buildAuthenticatedRequest failed: %v", err)
	}
	authJSON, err := json.Marshal(authReq)
	if err != nil {
		t.Fatalf("marshal authenticated request failed: %v", err)
	}
	authStr := string(authJSON)
	if !strings.Contains(authStr, `"op":"authenticated"`) ||
		!strings.Contains(authStr, `"nonce":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]`) ||
		!strings.Contains(authStr, `"signature":[9,8,7,6]`) {
		t.Fatalf("unexpected authenticated JSON wire format: %s", authStr)
	}
	if _, err := buildAuthenticatedRequest(authReq, proof); err == nil {
		t.Fatal("expected nested Authenticated request to be rejected")
	}

	scopedReq, err := buildScopedRequest("agent-1", buildProvenanceStatusRequest())
	if err != nil {
		t.Fatalf("buildScopedRequest failed: %v", err)
	}
	wantScoped := map[string]any{
		"op":       "scoped",
		"agent_id": "agent-1",
		"request":  map[string]any{"op": "provenance_status"},
	}
	if !reflect.DeepEqual(scopedReq, wantScoped) {
		t.Fatalf("scoped: got %#v, want %#v", scopedReq, wantScoped)
	}
	if _, err := buildScopedRequest("agent-2", scopedReq); err == nil {
		t.Fatal("expected nested Scoped request to be rejected")
	}
}

func TestLiveContractPipe(t *testing.T) {
	pipe := os.Getenv("WARDLINE_LIVE_TEST_PIPE")
	if pipe == "" {
		t.Skip("WARDLINE_LIVE_TEST_PIPE not set")
	}

	client := NewClient("wardline", pipe)

	healthResp, err := client.Health()
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if healthResp.Status != "ok" {
		t.Fatalf("unexpected health status: %s", healthResp.Status)
	}

	if _, err := client.Learn(); err != nil {
		t.Fatalf("Learn failed: %v", err)
	}

	if _, err := client.ProvenanceStatus(); err != nil {
		t.Fatalf("ProvenanceStatus failed: %v", err)
	}

	mintResp, err := client.OpaqueMint([]byte("GO_LIVE_SECRET_77"), nil, true, nil)
	if err != nil {
		t.Fatalf("OpaqueMint failed: %v", err)
	}
	payloadMap, ok := mintResp.Payload.(map[string]any)
	if !ok {
		t.Fatalf("unexpected mint payload: %#v", mintResp.Payload)
	}
	handle, _ := payloadMap["handle"].(string)
	if handle == "" {
		handle, _ = payloadMap["opaque_handle"].(string)
	}
	if !strings.HasPrefix(handle, "wl://cap/") {
		t.Fatalf("expected wl://cap/ handle, got %q (payload=%#v)", handle, payloadMap)
	}

	inspectResp, err := client.OpaqueInspect(handle)
	if err != nil {
		t.Fatalf("OpaqueInspect failed: %v", err)
	}
	rawInspect, _ := json.Marshal(inspectResp.Payload)
	if strings.Contains(string(rawInspect), "GO_LIVE_SECRET_77") {
		t.Fatalf("raw secret leaked in OpaqueInspect: %s", string(rawInspect))
	}

	if _, err := client.EscrowBegin("go-live"); err != nil {
		t.Fatalf("EscrowBegin failed: %v", err)
	}
	if _, err := client.EscrowStatus(); err != nil {
		t.Fatalf("EscrowStatus failed: %v", err)
	}
	if _, err := client.EscrowRollback(); err != nil {
		t.Fatalf("EscrowRollback failed: %v", err)
	}

	reloadResp, err := client.PolicyReload()
	if err != nil {
		t.Fatalf("PolicyReload failed: %v", err)
	}
	if reloadResp.Status != "ok" {
		t.Fatalf("unexpected PolicyReload status: %s", reloadResp.Status)
	}

	snapResp, err := client.ConsoleSnapshot(nil)
	if err != nil {
		t.Fatalf("ConsoleSnapshot failed: %v", err)
	}
	if snapResp.Status != "ok" {
		t.Fatalf("unexpected ConsoleSnapshot status: %s", snapResp.Status)
	}
	snapMap, ok := snapResp.Payload.(map[string]any)
	if !ok || snapMap["policy_name"] == nil {
		t.Fatalf("unexpected ConsoleSnapshot payload: %#v", snapResp.Payload)
	}

	crlResp, err := client.CertRevokeList(nil)
	if err != nil {
		t.Fatalf("CertRevokeList failed: %v", err)
	}
	if crlResp.Status != "ok" {
		t.Fatalf("unexpected CertRevokeList status: %s", crlResp.Status)
	}
	crlMap, ok := crlResp.Payload.(map[string]any)
	if !ok || crlMap["revoked_certs"] == nil {
		t.Fatalf("unexpected CertRevokeList payload: %#v", crlResp.Payload)
	}

	fetchTimeout := uint64(2000)
	_, fetchErr := client.HttpFetch("get", "https://example.com/", nil, nil, "", &fetchTimeout, "", nil)
	var deniedErr *DeniedError
	if !errors.As(fetchErr, &deniedErr) {
		t.Fatalf("expected *DeniedError from blocked HttpFetch, got: %v", fetchErr)
	}

	spawnMax := uint64(10)
	spawnResp, err := client.SubagentSpawn("go-live-worker", "", &spawnMax, "", false, nil)
	if err != nil {
		t.Fatalf("SubagentSpawn failed: %v", err)
	}
	spawnMap, ok := spawnResp.Payload.(map[string]any)
	if !ok {
		t.Fatalf("unexpected SubagentSpawn payload: %#v", spawnResp.Payload)
	}
	agentID, _ := spawnMap["agent_id"].(string)
	if agentID == "" {
		if sub, ok := spawnMap["subagent"].(map[string]any); ok {
			agentID, _ = sub["agent_id"].(string)
		}
	}
	if agentID == "" {
		t.Fatalf("missing agent_id in SubagentSpawn payload: %#v", spawnMap)
	}

	listResp, err := client.SubagentList(nil)
	if err != nil {
		t.Fatalf("SubagentList failed: %v", err)
	}
	rawList, _ := json.Marshal(listResp.Payload)
	if !strings.Contains(string(rawList), agentID) {
		t.Fatalf("spawned subagent %q missing from SubagentList payload: %s", agentID, string(rawList))
	}

	scopedResp, err := client.SendScoped(agentID, map[string]any{"op": "provenance_status"})
	if err != nil {
		t.Fatalf("SendScoped(provenance_status) failed: %v", err)
	}
	if scopedResp.Status != "ok" {
		t.Fatalf("unexpected SendScoped status: %s", scopedResp.Status)
	}

	revokeResp, err := client.SubagentRevoke(agentID, "go contract cleanup", nil)
	if err != nil {
		t.Fatalf("SubagentRevoke failed: %v", err)
	}
	if revokeResp.Status != "ok" {
		t.Fatalf("unexpected SubagentRevoke status: %s", revokeResp.Status)
	}

	if _, postRevokeErr := client.SendScoped(agentID, map[string]any{"op": "provenance_status"}); postRevokeErr == nil {
		t.Fatalf("expected revoked subagent %q scoped call to fail closed", agentID)
	}
}
