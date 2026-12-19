package wardline

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	MaxIPCFrameBytes     = 16 * 1024 * 1024
	ExitApprovalRequired = 3
	winErrorPipeBusy     = syscall.Errno(231)
	pipeBusyMaxRetries   = 40
)

func pipeBusyBackoff(attempt int) time.Duration {
	switch {
	case attempt < 10:
		return 25 * time.Millisecond
	case attempt < 25:
		return 50 * time.Millisecond
	default:
		return 100 * time.Millisecond
	}
}

func DefaultPipeName() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\wardline_guard`
	}
	return "/tmp/wardline_guard.sock"
}

type GuardResponse struct {
	Status          string `json:"status"`
	Payload         any    `json:"payload,omitempty"`
	TicketID        string `json:"ticket_id,omitempty"`
	ActionDigestHex string `json:"action_digest_hex,omitempty"`
	ScopeKey        string `json:"scope_key,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Remediation     string `json:"remediation,omitempty"`
	Code            string `json:"code,omitempty"`
	Message         string `json:"message,omitempty"`
}

// CertProof carries an Ed25519 Holder Proof-of-Possession signature matching
// wardline_cert::CertProof's JSON wire format (nonce and signature as byte arrays).
type CertProof struct {
	Nonce         [16]byte
	TimestampUnix uint64
	Signature     []byte
}

func (p CertProof) MarshalJSON() ([]byte, error) {
	nonceInts := make([]int, len(p.Nonce))
	for i, b := range p.Nonce {
		nonceInts[i] = int(b)
	}
	sigInts := make([]int, len(p.Signature))
	for i, b := range p.Signature {
		sigInts[i] = int(b)
	}
	return json.Marshal(struct {
		Nonce         []int  `json:"nonce"`
		TimestampUnix uint64 `json:"timestamp_unix"`
		Signature     []int  `json:"signature"`
	}{
		Nonce:         nonceInts,
		TimestampUnix: p.TimestampUnix,
		Signature:     sigInts,
	})
}

type ApprovalRequiredError struct {
	TicketID        string
	ActionDigestHex string
	ScopeKey        string
	Reason          string
}

func (e *ApprovalRequiredError) Error() string {
	return fmt.Sprintf("approval required (%s): %s", e.TicketID, e.Reason)
}

type DeniedError struct {
	Reason      string
	Remediation string
}

func (e *DeniedError) Error() string {
	if e.Remediation != "" {
		return fmt.Sprintf("denied: %s (%s)", e.Reason, e.Remediation)
	}
	return fmt.Sprintf("denied: %s", e.Reason)
}

type Client struct {
	WardlineBin string
	PipeName    string
}

func NewClient(wardlineBin, pipeName string) *Client {
	if wardlineBin == "" {
		wardlineBin = "wardline"
	}
	if pipeName == "" {
		pipeName = DefaultPipeName()
	}
	return &Client{
		WardlineBin: wardlineBin,
		PipeName:    pipeName,
	}
}

func EncodeIPCFrame(payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxIPCFrameBytes {
		return nil, fmt.Errorf("IPC frame %d exceeds limit %d", len(body), MaxIPCFrameBytes)
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(body)))
	out := make([]byte, 0, 4+len(body))
	out = append(out, hdr[:]...)
	out = append(out, body...)
	return out, nil
}

func DecodeIPCFrame(r io.Reader) (*GuardResponse, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || n > MaxIPCFrameBytes {
		return nil, fmt.Errorf("invalid IPC frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var resp GuardResponse
	if err := json.Unmarshal(buf, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func CheckResponse(resp *GuardResponse) (*GuardResponse, error) {
	if resp == nil {
		return nil, errors.New("nil GuardResponse")
	}
	switch resp.Status {
	case "ok":
		return resp, nil
	case "approval_required":
		return nil, &ApprovalRequiredError{
			TicketID:        resp.TicketID,
			ActionDigestHex: resp.ActionDigestHex,
			ScopeKey:        resp.ScopeKey,
			Reason:          resp.Reason,
		}
	case "denied":
		return nil, &DeniedError{
			Reason:      resp.Reason,
			Remediation: resp.Remediation,
		}
	case "error":
		return nil, fmt.Errorf("%s: %s", resp.Code, resp.Message)
	default:
		return resp, nil
	}
}

func isPipeBusyError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == winErrorPipeBusy {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "pipe instances are busy") || strings.Contains(msg, "busy")
}

func (c *Client) PipeRequest(req any) (*GuardResponse, error) {
	frame, err := EncodeIPCFrame(req)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(c.PipeName, `\\`) {
		conn, err := net.Dial("unix", c.PipeName)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
		return DecodeIPCFrame(conn)
	}

	var fh *os.File
	var openErr error
	for attempt := 0; attempt <= pipeBusyMaxRetries; attempt++ {
		fh, openErr = os.OpenFile(c.PipeName, os.O_RDWR, 0)
		if openErr == nil {
			break
		}
		if isPipeBusyError(openErr) && attempt < pipeBusyMaxRetries {
			time.Sleep(pipeBusyBackoff(attempt))
			continue
		}
		return nil, openErr
	}
	defer fh.Close()
	if _, err := fh.Write(frame); err != nil {
		return nil, err
	}
	return DecodeIPCFrame(fh)
}

func withCertChain(req map[string]any, certChain map[string]any) map[string]any {
	if certChain == nil {
		return req
	}
	out := make(map[string]any, len(req)+1)
	for k, v := range req {
		out[k] = v
	}
	out["cert_chain"] = certChain
	return out
}

func (c *Client) PipeRequestWithCert(req map[string]any, certChain map[string]any) (*GuardResponse, error) {
	return c.PipeRequest(withCertChain(req, certChain))
}

func (c *Client) checkedPipeRequest(req any) (*GuardResponse, error) {
	resp, err := c.PipeRequest(req)
	if err != nil {
		return nil, err
	}
	return CheckResponse(resp)
}

func nonNilHosts(hosts []string) []string {
	if hosts == nil {
		return []string{}
	}
	return hosts
}

func nonNilPairs(pairs [][2]string) [][2]string {
	if pairs == nil {
		return [][2]string{}
	}
	return pairs
}

func buildHealthRequest() map[string]any {
	return map[string]any{"op": "health"}
}

func buildLearnRequest() map[string]any {
	return map[string]any{"op": "capability_learn"}
}

func buildRunToolRequest(
	executable string,
	args []string,
	workingDir string,
	envOverrides [][2]string,
	approvalTicketID string,
	certChain map[string]any,
) map[string]any {
	req := map[string]any{
		"op":            "run_tool",
		"executable":    executable,
		"args":          nonNilHosts(args),
		"env_overrides": nonNilPairs(envOverrides),
	}
	if workingDir != "" {
		req["working_dir"] = workingDir
	}
	if approvalTicketID != "" {
		req["approval_ticket_id"] = approvalTicketID
	}
	if certChain != nil {
		req["cert_chain"] = certChain
	}
	return req
}

func buildHttpFetchRequest(
	method, url string,
	headers [][2]string,
	body []byte,
	grantID string,
	timeoutMs *uint64,
	approvalTicketID string,
	certChain map[string]any,
) map[string]any {
	req := map[string]any{
		"op":      "http_fetch",
		"method":  strings.ToUpper(strings.TrimSpace(method)),
		"url":     url,
		"headers": nonNilPairs(headers),
	}
	if body != nil {
		req["body_b64"] = base64.StdEncoding.EncodeToString(body)
	}
	if grantID != "" {
		req["grant_id"] = grantID
	}
	if timeoutMs != nil {
		req["timeout_ms"] = *timeoutMs
	}
	if approvalTicketID != "" {
		req["approval_ticket_id"] = approvalTicketID
	}
	if certChain != nil {
		req["cert_chain"] = certChain
	}
	return req
}

func buildPolicyReloadRequest() map[string]any {
	return map[string]any{"op": "policy_reload"}
}

func buildConsoleSnapshotRequest(certChain map[string]any) map[string]any {
	return withCertChain(map[string]any{"op": "console_snapshot"}, certChain)
}

func buildApprovalDecideRequest(
	ticketID string,
	approve bool,
	approver string,
	certChain map[string]any,
) map[string]any {
	req := map[string]any{
		"op":        "approval_decide",
		"ticket_id": ticketID,
		"approve":   approve,
	}
	if approver != "" {
		req["approver"] = approver
	}
	if certChain != nil {
		req["cert_chain"] = certChain
	}
	return req
}

func buildCertRevokeListRequest(certChain map[string]any) map[string]any {
	return withCertChain(map[string]any{"op": "cert_revoke_list"}, certChain)
}

func buildAuthenticatedRequest(innerRequest map[string]any, certProof any) (map[string]any, error) {
	if op, ok := innerRequest["op"].(string); ok && op == "authenticated" {
		return nil, errors.New("nested Authenticated request wrapper is not allowed")
	}
	return map[string]any{
		"op":         "authenticated",
		"request":    innerRequest,
		"cert_proof": certProof,
	}, nil
}

func buildSubagentSpawnRequest(
	label string,
	parentAgentID string,
	maxActions *uint64,
	initialPhase string,
	isolatedEscrow bool,
	certChain map[string]any,
) map[string]any {
	req := map[string]any{
		"op":              "subagent_spawn",
		"label":           label,
		"isolated_escrow": isolatedEscrow,
	}
	if parentAgentID != "" {
		req["parent_agent_id"] = parentAgentID
	}
	if maxActions != nil {
		req["max_actions"] = *maxActions
	}
	if initialPhase != "" {
		req["initial_phase"] = initialPhase
	}
	if certChain != nil {
		req["cert_chain"] = certChain
	}
	return req
}

func buildSubagentListRequest(certChain map[string]any) map[string]any {
	return withCertChain(map[string]any{"op": "subagent_list"}, certChain)
}

func buildSubagentRevokeRequest(agentID, reason string, certChain map[string]any) map[string]any {
	req := map[string]any{
		"op":       "subagent_revoke",
		"agent_id": agentID,
	}
	if reason != "" {
		req["reason"] = reason
	}
	if certChain != nil {
		req["cert_chain"] = certChain
	}
	return req
}

func buildScopedRequest(agentID string, inner map[string]any) (map[string]any, error) {
	if op, ok := inner["op"].(string); ok && op == "scoped" {
		return nil, errors.New("nested Scoped request wrapper is not allowed")
	}
	return map[string]any{
		"op":       "scoped",
		"agent_id": agentID,
		"request":  inner,
	}, nil
}

func buildFsReadRequest(path string, maxBytes *int) map[string]any {
	req := map[string]any{
		"op":   "broker_file_read",
		"path": path,
	}
	if maxBytes != nil {
		req["max_bytes"] = *maxBytes
	}
	return req
}

func buildFsReadOpaqueRequest(path string, allowedHosts []string, allowFsWrite bool) map[string]any {
	return map[string]any{
		"op":               "broker_file_read",
		"path":             path,
		"as_opaque_handle": true,
		"allowed_hosts":    nonNilHosts(allowedHosts),
		"allow_fs_write":   allowFsWrite,
	}
}

func buildFsWriteRequest(path string, content []byte, appendMode bool, approvalTicketID string) map[string]any {
	req := map[string]any{
		"op":          "broker_file_write",
		"path":        path,
		"content_b64": base64.StdEncoding.EncodeToString(content),
		"append":      appendMode,
	}
	if approvalTicketID != "" {
		req["approval_ticket_id"] = approvalTicketID
	}
	return req
}

func buildProvenanceStatusRequest() map[string]any {
	return map[string]any{"op": "provenance_status"}
}

func buildSessionAdvancePhaseRequest(targetPhase string) map[string]any {
	return map[string]any{
		"op":           "session_advance_phase",
		"target_phase": targetPhase,
	}
}

func buildOpaqueMintRequest(content []byte, allowedHosts []string, allowFsWrite bool, ttlSecs *uint64) map[string]any {
	req := map[string]any{
		"op":             "opaque_mint",
		"content_b64":    base64.StdEncoding.EncodeToString(content),
		"allowed_hosts":  nonNilHosts(allowedHosts),
		"allow_fs_write": allowFsWrite,
	}
	if ttlSecs != nil {
		req["ttl_secs"] = *ttlSecs
	}
	return req
}

func buildOpaqueInspectRequest(handle string) map[string]any {
	return map[string]any{
		"op":     "opaque_inspect",
		"handle": handle,
	}
}

func buildEscrowBeginRequest(label string) map[string]any {
	req := map[string]any{"op": "escrow_begin"}
	if label != "" {
		req["label"] = label
	}
	return req
}

func buildEscrowStatusRequest() map[string]any {
	return map[string]any{"op": "escrow_status"}
}

func buildEscrowCommitRequest(approvalTicketID string) map[string]any {
	req := map[string]any{"op": "escrow_commit"}
	if approvalTicketID != "" {
		req["approval_ticket_id"] = approvalTicketID
	}
	return req
}

func buildEscrowRollbackRequest() map[string]any {
	return map[string]any{"op": "escrow_rollback"}
}

func (c *Client) Health() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildHealthRequest())
}

func (c *Client) Learn() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildLearnRequest())
}

func (c *Client) FsRead(path string, maxBytes *int) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildFsReadRequest(path, maxBytes))
}

func (c *Client) FsReadOpaque(path string, allowedHosts []string, allowFsWrite bool) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildFsReadOpaqueRequest(path, allowedHosts, allowFsWrite))
}

func (c *Client) FsWrite(path string, content []byte, appendMode bool, approvalTicketID string) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildFsWriteRequest(path, content, appendMode, approvalTicketID))
}

func (c *Client) ProvenanceStatus() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildProvenanceStatusRequest())
}

func (c *Client) SessionAdvancePhase(targetPhase string) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildSessionAdvancePhaseRequest(targetPhase))
}

func (c *Client) OpaqueMint(content []byte, allowedHosts []string, allowFsWrite bool, ttlSecs *uint64) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildOpaqueMintRequest(content, allowedHosts, allowFsWrite, ttlSecs))
}

func (c *Client) OpaqueInspect(handle string) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildOpaqueInspectRequest(handle))
}

func (c *Client) EscrowBegin(label string) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildEscrowBeginRequest(label))
}

func (c *Client) EscrowStatus() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildEscrowStatusRequest())
}

func (c *Client) EscrowCommit(approvalTicketID string) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildEscrowCommitRequest(approvalTicketID))
}

func (c *Client) EscrowRollback() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildEscrowRollbackRequest())
}

func (c *Client) RunTool(
	executable string,
	args []string,
	workingDir string,
	envOverrides [][2]string,
	approvalTicketID string,
	certChain map[string]any,
) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildRunToolRequest(executable, args, workingDir, envOverrides, approvalTicketID, certChain))
}

func (c *Client) HttpFetch(
	method, url string,
	headers [][2]string,
	body []byte,
	grantID string,
	timeoutMs *uint64,
	approvalTicketID string,
	certChain map[string]any,
) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildHttpFetchRequest(method, url, headers, body, grantID, timeoutMs, approvalTicketID, certChain))
}

func (c *Client) PolicyReload() (*GuardResponse, error) {
	return c.checkedPipeRequest(buildPolicyReloadRequest())
}

func (c *Client) ConsoleSnapshot(certChain map[string]any) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildConsoleSnapshotRequest(certChain))
}

func (c *Client) ApprovalDecide(
	ticketID string,
	approve bool,
	approver string,
	certChain map[string]any,
) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildApprovalDecideRequest(ticketID, approve, approver, certChain))
}

func (c *Client) CertRevokeList(certChain map[string]any) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildCertRevokeListRequest(certChain))
}

func (c *Client) SendAuthenticated(innerRequest map[string]any, certProof any) (*GuardResponse, error) {
	req, err := buildAuthenticatedRequest(innerRequest, certProof)
	if err != nil {
		return nil, err
	}
	return c.checkedPipeRequest(req)
}

func (c *Client) SubagentSpawn(
	label string,
	parentAgentID string,
	maxActions *uint64,
	initialPhase string,
	isolatedEscrow bool,
	certChain map[string]any,
) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildSubagentSpawnRequest(label, parentAgentID, maxActions, initialPhase, isolatedEscrow, certChain))
}

func (c *Client) SubagentList(certChain map[string]any) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildSubagentListRequest(certChain))
}

func (c *Client) SubagentRevoke(agentID, reason string, certChain map[string]any) (*GuardResponse, error) {
	return c.checkedPipeRequest(buildSubagentRevokeRequest(agentID, reason, certChain))
}

func (c *Client) SendScoped(agentID string, inner map[string]any) (*GuardResponse, error) {
	req, err := buildScopedRequest(agentID, inner)
	if err != nil {
		return nil, err
	}
	return c.checkedPipeRequest(req)
}

func (c *Client) RunCLIJSON(args ...string) (map[string]any, error) {
	cmd := exec.Command(c.WardlineBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.Len() > 0 {
		var parsed map[string]any
		if jErr := json.Unmarshal(stdout.Bytes(), &parsed); jErr == nil {
			return parsed, err
		}
	}
	if err != nil {
		return nil, fmt.Errorf("wardline CLI failed (%w): %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil, errors.New("empty JSON output from wardline")
}

func (c *Client) Doctor() (map[string]any, error) {
	return c.RunCLIJSON("doctor", "--json")
}

func (c *Client) PolicyShow(policy string) (map[string]any, error) {
	if policy == "" {
		policy = "schemas/wardline.v1.toml"
	}
	return c.RunCLIJSON("policy", "show", "--policy", policy, "--json")
}

func (c *Client) CheckNet(url, method, grant, policy string) (map[string]any, error) {
	if policy == "" {
		policy = "schemas/wardline.v1.toml"
	}
	if method == "" {
		method = "get"
	}
	args := []string{"check-net", "--policy", policy, "--method", method, "--json"}
	if grant != "" {
		args = append(args, "--grant", grant)
	}
	args = append(args, "--", url)
	return c.RunCLIJSON(args...)
}

func (c *Client) ApproveList(store, stateDir string) (any, error) {
	if stateDir == "" {
		stateDir = ".wardline"
	}
	args := []string{"approve", "list", "--state-dir", stateDir, "--json"}
	if store != "" {
		args = append(args, "--store", store)
	}
	cmd := exec.Command(c.WardlineBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.Len() > 0 {
		var parsed any
		if jErr := json.Unmarshal(stdout.Bytes(), &parsed); jErr == nil {
			return parsed, err
		}
	}
	if err != nil {
		return nil, fmt.Errorf("wardline CLI failed (%w): %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil, errors.New("empty JSON output from wardline")
}

func (c *Client) ApproveTicket(ticketID, store, stateDir string) (map[string]any, error) {
	if stateDir == "" {
		stateDir = ".wardline"
	}
	args := []string{"approve", "grant", "--state-dir", stateDir, "--ticket", ticketID}
	if store != "" {
		args = append(args, "--store", store)
	}
	cmd := exec.Command(c.WardlineBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	trimmed := strings.TrimSpace(stdout.String())
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if jErr := json.Unmarshal([]byte(trimmed), &parsed); jErr == nil {
			return parsed, err
		}
	}
	if err != nil {
		return nil, fmt.Errorf("wardline CLI failed (%w): %s", err, strings.TrimSpace(stderr.String()))
	}
	return map[string]any{"status": "ok", "output": trimmed}, nil
}

func (c *Client) Panic(reason, logPath string) (map[string]any, error) {
	if logPath == "" {
		logPath = "wardline_audit.wlog"
	}
	return c.RunCLIJSON("panic", "--log", logPath, "--reason", reason, "--json")
}

func (c *Client) AuditStats(logPath string) (map[string]any, error) {
	return c.RunCLIJSON("audit", "stats", "--log", logPath, "--json")
}
