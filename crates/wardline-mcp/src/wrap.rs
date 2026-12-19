#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wardline_core::{ActionRequest, Decision, IsolationLevel};
use wardline_policy::{evaluate_action_explained, CompiledPolicy};
use wardline_sandbox::{
    probe_capabilities, select_backend_for_tier_configured, spawn_streaming, L2RuntimeConfig,
    SandboxedChild, SpawnConfig,
};
use wardline_vault::{expand_secret_scrub_variants, SecretBytes, StreamingScrubber};
use zeroize::Zeroize;

use crate::gateway::{clone_secret_bytes, inspect_arguments_against_policy_labeled};
use crate::learn::LearnRecorder;
use crate::read_line_bounded;
use crate::registry::build_exec_context;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapConfig {
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub working_dir: String,
    pub isolation: IsolationLevel,
    #[serde(default)]
    pub allowed_tools: BTreeSet<String>,
    #[serde(default = "default_true")]
    pub fail_closed_sandbox: bool,
    #[serde(default)]
    pub allow_unisolated_fallback: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyFrameDecision {
    Forward(String),
    ForwardNotification(String),
    RespondLocally(Value),
    Ignore,
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_streaming_spawn_config(cfg: &WrapConfig, policy: &CompiledPolicy) -> SpawnConfig {
    let exec = &policy.manifest.execution;
    let mut env_pairs = Vec::new();
    for var in [
        "PATH",
        "SystemRoot",
        "TEMP",
        "TMP",
        "HOME",
        "USER",
        "LOCALAPPDATA",
    ] {
        if let Ok(val) = std::env::var(var) {
            env_pairs.push((var.to_string(), val));
        }
    }
    for key in &exec.allowed_env {
        if !env_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
            if let Ok(val) = std::env::var(key) {
                env_pairs.push((key.clone(), val));
            }
        }
    }

    let mut full_argv = Vec::with_capacity(1 + cfg.args.len());
    full_argv.push(cfg.command.clone());
    full_argv.extend(cfg.args.clone());

    #[cfg(windows)]
    let cmdline = full_argv
        .iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    #[cfg(unix)]
    let cmdline = {
        let _ = quote_win32_arg;
        full_argv.join("\0")
    };

    let clean_name: String = cfg
        .server_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(28)
        .collect();

    SpawnConfig {
        executable: cfg.command.clone(),
        cmdline,
        argv: Some(full_argv),
        working_dir: cfg.working_dir.clone(),
        env_pairs,
        container_name: format!(
            "wardline.mcp.{}.{}",
            if clean_name.is_empty() {
                "srv"
            } else {
                clean_name.as_str()
            },
            std::process::id()
        ),
        rw_paths: policy.write_roots.clone(),
        ro_paths: policy.read_roots.clone(),
        isolation: cfg.isolation,
        timeout_ms: exec.timeout_ms,
        max_memory_bytes: exec.max_memory_mb.saturating_mul(1024 * 1024),
        max_processes: exec.max_processes,
        cpu_rate_percent: exec.cpu_rate_percent,
        enable_acg: exec.acg,
        enable_cet: exec.cet_shadow_stack,
        single_process_mode: cfg.isolation >= IsolationLevel::L1_5,
        max_output_bytes: exec.max_output_bytes.max(4096),
        require_userns: !exec.allow_degraded_linux_l1_without_userns,
        ..SpawnConfig::default()
    }
}

fn scrub_bytes_with(secrets: &[(String, SecretBytes)], raw: &[u8]) -> Vec<u8> {
    if secrets.is_empty() {
        return wardline_vault::redact_detected_secrets(raw).0;
    }
    let mut scrubber = StreamingScrubber::from_secret_bytes(clone_secret_bytes(secrets));
    let mut out = scrubber.push_chunk(raw);
    out.extend_from_slice(&scrubber.finish());
    wardline_vault::redact_detected_secrets(&out).0
}

/// Persistent byte-stream scrubber maintaining a single [`StreamingScrubber`] across the full
/// lifetime of a child stderr pipe (flushing `.finish()` only on EOF) while unconditionally
/// running [`wardline_vault::redact_detected_secrets`] across chunk boundaries.
struct PersistentByteScrubber {
    scrubber: StreamingScrubber,
    pattern_buf: Vec<u8>,
}

impl PersistentByteScrubber {
    fn new(secrets: &[(String, SecretBytes)]) -> Self {
        Self {
            scrubber: StreamingScrubber::from_secret_bytes(clone_secret_bytes(secrets)),
            pattern_buf: Vec::new(),
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let after_vault = self.scrubber.push_chunk(chunk);
        if after_vault.is_empty() {
            return Vec::new();
        }
        self.pattern_buf.extend_from_slice(&after_vault);
        if let Some(last_nl) = self.pattern_buf.iter().rposition(|&b| b == b'\n') {
            let emit: Vec<u8> = self.pattern_buf.drain(..=last_nl).collect();
            return wardline_vault::redact_detected_secrets(&emit).0;
        }
        if self.pattern_buf.len() >= 8192 {
            let cut = self.pattern_buf.len() - 256;
            let emit: Vec<u8> = self.pattern_buf.drain(..cut).collect();
            return wardline_vault::redact_detected_secrets(&emit).0;
        }
        Vec::new()
    }

    fn finish(&mut self) -> Vec<u8> {
        let tail = self.scrubber.finish();
        self.pattern_buf.extend_from_slice(&tail);
        if self.pattern_buf.is_empty() {
            return Vec::new();
        }
        let emit = std::mem::take(&mut self.pattern_buf);
        wardline_vault::redact_detected_secrets(&emit).0
    }
}

impl Drop for PersistentByteScrubber {
    fn drop(&mut self) {
        self.pattern_buf.zeroize();
    }
}

/// Maximum retained raw bytes in [`PersistentLineScrubber`] when newline delimiters are
/// consumed by multi-line / trailing-newline secret redactions.
const MAX_PENDING_RAW_BYTES: usize = crate::MAX_RPC_FRAME_BYTES;

/// Persistent line-stream scrubber maintaining a single [`StreamingScrubber`] across the full
/// lifetime of a child stdout pipe while unconditionally applying
/// [`wardline_vault::redact_detected_secrets`].
struct PersistentLineScrubber {
    scrubber: StreamingScrubber,
    has_newline_secret: bool,
    pending_raw: Vec<u8>,
}

impl PersistentLineScrubber {
    fn new(secrets: &[(String, SecretBytes)]) -> Self {
        let has_newline_secret = secrets
            .iter()
            .any(|(_, sb)| sb.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r'));
        Self {
            scrubber: StreamingScrubber::from_secret_bytes(clone_secret_bytes(secrets)),
            has_newline_secret,
            pending_raw: Vec::new(),
        }
    }

    fn scrub_line(&mut self, line: &str) -> Vec<String> {
        let looks_complete_json = {
            let t = line.trim();
            t.starts_with('{') && t.ends_with('}')
        };
        if !self.has_newline_secret || (self.pending_raw.is_empty() && looks_complete_json) {
            let mut after_vault = self.scrubber.push_chunk(line.as_bytes());
            after_vault.extend_from_slice(&self.scrubber.finish());
            let cleaned = wardline_vault::redact_detected_secrets(&after_vault).0;
            return vec![String::from_utf8_lossy(&cleaned).into_owned()];
        }

        // Multi-line raw secret registered and non-JSON stream: hold across line boundaries
        // until EOF so multi-line secrets (e.g. raw PEM blocks) are redacted seamlessly.
        let mut chunk = Vec::with_capacity(line.len() + 1);
        chunk.extend_from_slice(line.as_bytes());
        chunk.push(b'\n');
        let emitted = self.scrubber.push_chunk(&chunk);
        self.pending_raw.extend_from_slice(&emitted);

        let mut ready = Vec::new();
        while let Some(nl_pos) = self.pending_raw.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.pending_raw.drain(..=nl_pos).collect();
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let cleaned = wardline_vault::redact_detected_secrets(&raw_line).0;
            raw_line.zeroize();
            ready.push(String::from_utf8_lossy(&cleaned).into_owned());
        }

        // Bound pending_raw when newlines are consumed by trailing-newline secret redactions
        // so memory can never grow unbounded across long streams.
        const PENDING_RAW_KEEP_TAIL: usize = 256;
        while self.pending_raw.len() > MAX_PENDING_RAW_BYTES {
            let cut = MAX_PENDING_RAW_BYTES - PENDING_RAW_KEEP_TAIL;
            let mut raw_chunk: Vec<u8> = self.pending_raw.drain(..cut).collect();
            if raw_chunk.last() == Some(&b'\r') {
                raw_chunk.pop();
            }
            let cleaned = wardline_vault::redact_detected_secrets(&raw_chunk).0;
            raw_chunk.zeroize();
            ready.push(String::from_utf8_lossy(&cleaned).into_owned());
        }
        if self.pending_raw.capacity() > MAX_PENDING_RAW_BYTES {
            self.pending_raw.shrink_to(64 * 1024);
        }
        ready
    }

    fn finish(&mut self) -> Vec<String> {
        let tail = self.scrubber.finish();
        self.pending_raw.extend_from_slice(&tail);
        if self.pending_raw.is_empty() {
            return Vec::new();
        }
        let remaining = std::mem::take(&mut self.pending_raw);
        let mut out = Vec::new();
        let mut start = 0usize;
        for (idx, &b) in remaining.iter().enumerate() {
            if b == b'\n' {
                let raw_slice = &remaining[start..idx];
                let slice = raw_slice.strip_suffix(b"\r").unwrap_or(raw_slice);
                let cleaned = wardline_vault::redact_detected_secrets(slice).0;
                out.push(String::from_utf8_lossy(&cleaned).into_owned());
                start = idx + 1;
            }
        }
        if start < remaining.len() {
            let raw_slice = &remaining[start..];
            let slice = raw_slice.strip_suffix(b"\r").unwrap_or(raw_slice);
            let cleaned = wardline_vault::redact_detected_secrets(slice).0;
            out.push(String::from_utf8_lossy(&cleaned).into_owned());
        }
        out
    }
}

impl Drop for PersistentLineScrubber {
    fn drop(&mut self) {
        self.pending_raw.zeroize();
    }
}

fn spawn_stderr_pump<E: Read + Send + 'static>(
    mut err_pipe: E,
    secrets: Arc<Vec<(String, SecretBytes)>>,
) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("wardline-mcp-wrap-stderr".to_string())
        .spawn(move || {
            let mut scrubber = PersistentByteScrubber::new(&secrets);
            let mut buf = [0u8; 4096];
            let mut host_err = std::io::stderr();
            while let Ok(n) = err_pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let cleaned = scrubber.push(&buf[..n]);
                if !cleaned.is_empty() {
                    let _ = host_err.write_all(&cleaned);
                    let _ = host_err.flush();
                }
            }
            let tail = scrubber.finish();
            if !tail.is_empty() {
                let _ = host_err.write_all(&tail);
                let _ = host_err.flush();
            }
        })
}

fn spawn_stdout_pump_shared<CO: BufRead + Send + 'static, W: Write + Send + 'static>(
    mut child_out: CO,
    client_out: Arc<Mutex<W>>,
    secrets: Arc<Vec<(String, SecretBytes)>>,
) -> std::io::Result<thread::JoinHandle<std::io::Result<()>>> {
    thread::Builder::new()
        .name("wardline-mcp-wrap-stdout".to_string())
        .spawn(move || {
            let mut scrubber = PersistentLineScrubber::new(&secrets);
            loop {
                match read_line_bounded(&mut child_out, crate::MAX_RPC_FRAME_BYTES) {
                    Ok(None) => break,
                    Ok(Some(line)) => {
                        let scrubbed_lines = scrubber.scrub_line(&line);
                        if !scrubbed_lines.is_empty() {
                            let mut guard = client_out
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            for out_line in scrubbed_lines {
                                writeln!(guard, "{out_line}")?;
                            }
                            guard.flush()?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                        // Oversized/non-UTF-8 child stdout frame drained by read_line_bounded;
                        // report error to client without breaking stream framing.
                        let err_v = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32603, "message": format!("wrapped child stdout frame rejected: {e}") }
                        });
                        let mut guard = client_out
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        writeln!(guard, "{err_v}")?;
                        guard.flush()?;
                    }
                    Err(e) => return Err(e),
                }
            }
            let tail_lines = scrubber.finish();
            if !tail_lines.is_empty() {
                let mut guard = client_out
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for out_line in tail_lines {
                    writeln!(guard, "{out_line}")?;
                }
                guard.flush()?;
            }
            Ok(())
        })
}

fn spawn_stdout_pump_channel<CO: BufRead + Send + 'static>(
    mut child_out: CO,
    secrets: Arc<Vec<(String, SecretBytes)>>,
) -> std::io::Result<(mpsc::Receiver<String>, thread::JoinHandle<()>)> {
    let (tx, rx) = mpsc::sync_channel::<String>(512);
    let handle = thread::Builder::new()
        .name("wardline-mcp-wrap-stdout".to_string())
        .spawn(move || {
            let mut scrubber = PersistentLineScrubber::new(&secrets);
            loop {
                match read_line_bounded(&mut child_out, crate::MAX_RPC_FRAME_BYTES) {
                    Ok(None) => break,
                    Ok(Some(line)) => {
                        for out_line in scrubber.scrub_line(&line) {
                            if tx.send(out_line).is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                        let err_v = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32603, "message": format!("wrapped child stdout frame rejected: {e}") }
                        });
                        if tx.send(err_v.to_string()).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            for out_line in scrubber.finish() {
                if tx.send(out_line).is_err() {
                    return;
                }
            }
        })?;
    Ok((rx, handle))
}

fn drain_channel_ready<W: Write>(
    rx: &mpsc::Receiver<String>,
    client_out: &mut W,
) -> std::io::Result<()> {
    let mut wrote = false;
    while let Ok(line) = rx.try_recv() {
        writeln!(client_out, "{line}")?;
        wrote = true;
    }
    if wrote {
        client_out.flush()?;
    }
    Ok(())
}

fn is_matching_jsonrpc_response(line: &str, expected_id: &Value) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    !obj.contains_key("method") && obj.get("id") == Some(expected_id)
}

fn terminate_unisolated_child_with_drain<F: FnMut()>(child: &mut Child, mut on_poll: F) {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        on_poll();
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Validates and proxies an upstream MCP server command under policy + fail-closed kernel
/// streaming sandbox + bidirectional stdout/stderr vault secret scrubbing.
pub struct WrappedMcpProxy {
    pub cfg: WrapConfig,
    pub policy: CompiledPolicy,
    pub learn: Option<LearnRecorder>,
    pub scrub_secrets: Arc<Vec<(String, SecretBytes)>>,
}

impl WrappedMcpProxy {
    pub fn new(cfg: WrapConfig, policy: CompiledPolicy, learn_mode: bool) -> Result<Self, String> {
        if cfg.command.trim().is_empty() || cfg.command.contains('\0') {
            return Err("invalid wrapped MCP command".into());
        }

        let (resolved_cmd, exec_ctx) = build_exec_context(&cfg.command);
        let exec_eval = evaluate_action_explained(
            &policy,
            &ActionRequest::ProcessExec {
                executable: resolved_cmd,
                args: cfg.args.clone(),
            },
            Some(exec_ctx),
        );
        match exec_eval.decision {
            Decision::Allow => {}
            Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => {
                return Err(format!(
                    "wrapped MCP server '{}' denied by policy ({}): {reason}",
                    cfg.server_name, exec_eval.matched_rule
                ));
            }
        }

        if cfg.fail_closed_sandbox && cfg.isolation != IsolationLevel::Unisolated {
            let caps = probe_capabilities().map_err(|rc| {
                format!("capability probe failed (rc={rc}) for fail-closed MCP wrap")
            })?;
            let exec_cfg = &policy.manifest.execution;
            let l2_cfg = if exec_cfg.l2_image_dir.is_some()
                || exec_cfg.l2_image_pubkey_hex.is_some()
                || exec_cfg.l2_vsock_port.is_some()
            {
                let image_pubkey = match exec_cfg.l2_image_pubkey_hex.as_deref() {
                    Some(hex_str) => Some(
                        wardline_guard::decode_hex_32(hex_str, "l2_image_pubkey_hex")
                            .map_err(|e| format!("invalid l2_image_pubkey_hex: {e}"))?,
                    ),
                    None => None,
                };
                Some(L2RuntimeConfig {
                    image_dir: exec_cfg
                        .l2_image_dir
                        .as_deref()
                        .map(std::path::PathBuf::from),
                    image_pubkey,
                    vsock_port: exec_cfg.l2_vsock_port,
                })
            } else {
                None
            };
            select_backend_for_tier_configured(
                cfg.isolation,
                &caps,
                l2_cfg.as_ref(),
                exec_cfg.allow_degraded_linux_l1_without_userns,
            )
            .map_err(|e| format!("MCP sandbox init failed: {e}"))?;
        }

        Ok(Self {
            cfg,
            policy,
            learn: if learn_mode {
                Some(LearnRecorder::default())
            } else {
                None
            },
            scrub_secrets: Arc::new(Vec::new()),
        })
    }

    pub fn with_scrub_secrets(mut self, secrets: Vec<(String, Vec<u8>)>) -> Self {
        let wrapped = secrets
            .into_iter()
            .map(|(k, v)| (k, SecretBytes::new(v)))
            .collect();
        self.scrub_secrets = Arc::new(expand_secret_scrub_variants(wrapped));
        self
    }

    pub fn with_scrub_secret_bytes(mut self, secrets: Vec<(String, SecretBytes)>) -> Self {
        self.scrub_secrets = Arc::new(expand_secret_scrub_variants(secrets));
        self
    }

    pub fn inspect_client_line(
        &mut self,
        line: &str,
        max_frame_bytes: usize,
    ) -> ProxyFrameDecision {
        if line.len() > max_frame_bytes {
            return ProxyFrameDecision::RespondLocally(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "JSON-RPC frame exceeds 1 MiB limit" }
            }));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return ProxyFrameDecision::Ignore;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return ProxyFrameDecision::RespondLocally(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }));
            }
        };

        let Some(obj) = parsed.as_object() else {
            return ProxyFrameDecision::RespondLocally(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request" }
            }));
        };

        let has_id = obj.contains_key("id");
        let id = obj.get("id").cloned();
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return if has_id {
                ProxyFrameDecision::RespondLocally(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "error": { "code": -32600, "message": "jsonrpc must equal '2.0'" }
                }))
            } else {
                ProxyFrameDecision::Ignore
            };
        }

        let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
            return ProxyFrameDecision::RespondLocally(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "missing method" }
            }));
        };

        if method == "tools/call" {
            let params = obj.get("params").cloned().unwrap_or(Value::Null);
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            if tool_name
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            {
                return if has_id {
                    ProxyFrameDecision::RespondLocally(json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": "wrapped MCP tool name contains forbidden control characters" }],
                            "isError": true
                        }
                    }))
                } else {
                    ProxyFrameDecision::Ignore
                };
            }

            if !self.cfg.allowed_tools.is_empty() && !self.cfg.allowed_tools.contains(tool_name) {
                return if has_id {
                    ProxyFrameDecision::RespondLocally(json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": format!("wrapped MCP tool '{tool_name}' is not in server allowlist") }],
                            "isError": true
                        }
                    }))
                } else {
                    ProxyFrameDecision::Ignore
                };
            }

            if let Some(ref mut rec) = self.learn {
                rec.record_mcp_tool_call(tool_name, &args);
            }

            if let Some(denial) = self.check_tool_args_against_policy(tool_name, &args) {
                return if has_id {
                    ProxyFrameDecision::RespondLocally(json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": denial }],
                            "isError": true
                        }
                    }))
                } else {
                    ProxyFrameDecision::Ignore
                };
            }
        }

        if has_id {
            ProxyFrameDecision::Forward(trimmed.to_string())
        } else {
            ProxyFrameDecision::ForwardNotification(trimmed.to_string())
        }
    }

    fn check_tool_args_against_policy(&self, tool_name: &str, args: &Value) -> Option<String> {
        inspect_arguments_against_policy_labeled(&self.policy, tool_name, args, "wrapped")
    }

    pub fn scrub_line(&self, raw: &str) -> String {
        let cleaned = scrub_bytes_with(&self.scrub_secrets, raw.as_bytes());
        String::from_utf8_lossy(&cleaned).into_owned()
    }

    fn pump_client_to_child_shared<R: BufRead, W: Write, CI: Write>(
        &mut self,
        mut client_in: R,
        client_out: &Arc<Mutex<W>>,
        mut child_in: CI,
    ) -> std::io::Result<()> {
        loop {
            let line = match read_line_bounded(&mut client_in, crate::MAX_RPC_FRAME_BYTES) {
                Ok(None) => break,
                Ok(Some(l)) => l,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    let err_v = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": e.to_string() }
                    });
                    let mut guard = client_out
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    writeln!(guard, "{err_v}")?;
                    guard.flush()?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match self.inspect_client_line(&line, crate::MAX_RPC_FRAME_BYTES) {
                ProxyFrameDecision::Ignore => continue,
                ProxyFrameDecision::RespondLocally(v) => {
                    let s = serde_json::to_string(&v).map_err(std::io::Error::other)?;
                    let mut guard = client_out
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    writeln!(guard, "{s}")?;
                    guard.flush()?;
                }
                ProxyFrameDecision::Forward(clean)
                | ProxyFrameDecision::ForwardNotification(clean) => {
                    writeln!(child_in, "{clean}")?;
                    child_in.flush()?;
                }
            }
        }
        drop(child_in);
        Ok(())
    }

    fn pump_client_to_child_channel<R: BufRead, W: Write, CI: Write>(
        &mut self,
        mut client_in: R,
        client_out: &mut W,
        mut child_in: CI,
        rx: &mpsc::Receiver<String>,
    ) -> std::io::Result<()> {
        loop {
            drain_channel_ready(rx, client_out)?;
            let line = match read_line_bounded(&mut client_in, crate::MAX_RPC_FRAME_BYTES) {
                Ok(None) => break,
                Ok(Some(l)) => l,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    let err_v = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": e.to_string() }
                    });
                    writeln!(client_out, "{err_v}")?;
                    client_out.flush()?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match self.inspect_client_line(&line, crate::MAX_RPC_FRAME_BYTES) {
                ProxyFrameDecision::Ignore => continue,
                ProxyFrameDecision::RespondLocally(v) => {
                    let s = serde_json::to_string(&v).map_err(std::io::Error::other)?;
                    writeln!(client_out, "{s}")?;
                    client_out.flush()?;
                }
                ProxyFrameDecision::ForwardNotification(clean) => {
                    writeln!(child_in, "{clean}")?;
                    child_in.flush()?;
                    drain_channel_ready(rx, client_out)?;
                }
                ProxyFrameDecision::Forward(clean) => {
                    let expected_id = serde_json::from_str::<Value>(&clean)
                        .ok()
                        .and_then(|v| v.get("id").cloned());
                    writeln!(child_in, "{clean}")?;
                    child_in.flush()?;
                    while let Ok(resp_line) = rx.recv() {
                        writeln!(client_out, "{resp_line}")?;
                        client_out.flush()?;
                        match expected_id.as_ref() {
                            Some(exp_id) => {
                                if is_matching_jsonrpc_response(&resp_line, exp_id) {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        }
        drop(child_in);
        Ok(())
    }

    fn spawn_unisolated_child(&self) -> std::io::Result<Child> {
        let mut cmd = Command::new(&self.cfg.command);
        cmd.args(&self.cfg.args)
            .current_dir(&self.cfg.working_dir)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in ["PATH", "SystemRoot", "TEMP", "TMP", "HOME", "USER"] {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }
        cmd.spawn()
    }

    /// Runs the wrapped MCP proxy using a shared `Arc<Mutex<W>>` writer so a dedicated child
    /// stdout pump thread drains and scrubs `child_out` concurrently with client input.
    pub fn run_stdio_proxy_shared<R: BufRead, W: Write + Send + 'static>(
        &mut self,
        reader: R,
        writer: Arc<Mutex<W>>,
    ) -> std::io::Result<()> {
        if self.cfg.isolation != IsolationLevel::Unisolated {
            let spawn_cfg = build_streaming_spawn_config(&self.cfg, &self.policy);
            match spawn_streaming(&spawn_cfg) {
                Ok(mut sandboxed) => {
                    return self.drive_sandboxed_child_shared(&mut sandboxed, reader, writer);
                }
                Err(e) if self.cfg.fail_closed_sandbox && !self.cfg.allow_unisolated_fallback => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "fail-closed sandbox streaming spawn failed for MCP server '{}': {e}",
                            self.cfg.server_name
                        ),
                    ));
                }
                Err(e) => {
                    eprintln!(
                        "wardline-mcp: warning: sandboxed spawn failed ({e}); explicit allow_unisolated_fallback=true active"
                    );
                }
            }
        }

        let mut child = self.spawn_unisolated_child()?;
        let child_in = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("child stdin unavailable"))?;
        let child_out = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("child stdout unavailable"))?;
        let stderr_thread = match child.stderr.take() {
            Some(err_pipe) => Some(spawn_stderr_pump(
                err_pipe,
                Arc::clone(&self.scrub_secrets),
            )?),
            None => None,
        };
        let stdout_thread = match spawn_stdout_pump_shared(
            BufReader::new(child_out),
            Arc::clone(&writer),
            Arc::clone(&self.scrub_secrets),
        ) {
            Ok(t) => t,
            Err(e) => {
                drop(child_in);
                let _ = child.kill();
                let _ = child.wait();
                if let Some(t) = stderr_thread {
                    let _ = t.join();
                }
                return Err(e);
            }
        };

        let res = self.pump_client_to_child_shared(reader, &writer, child_in);
        terminate_unisolated_child_with_drain(&mut child, || {});
        let stdout_res = stdout_thread
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("child stdout pump thread panicked")));
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res?;
        stdout_res
    }

    pub fn run_stdio_proxy<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        if self.cfg.isolation != IsolationLevel::Unisolated {
            let spawn_cfg = build_streaming_spawn_config(&self.cfg, &self.policy);
            match spawn_streaming(&spawn_cfg) {
                Ok(mut sandboxed) => {
                    return self.drive_sandboxed_child(&mut sandboxed, reader, writer);
                }
                Err(e) if self.cfg.fail_closed_sandbox && !self.cfg.allow_unisolated_fallback => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "fail-closed sandbox streaming spawn failed for MCP server '{}': {e}",
                            self.cfg.server_name
                        ),
                    ));
                }
                Err(e) => {
                    eprintln!(
                        "wardline-mcp: warning: sandboxed spawn failed ({e}); explicit allow_unisolated_fallback=true active"
                    );
                }
            }
        }

        let mut child = self.spawn_unisolated_child()?;
        let child_in = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("child stdin unavailable"))?;
        let child_out = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("child stdout unavailable"))?;
        let stderr_thread = match child.stderr.take() {
            Some(err_pipe) => Some(spawn_stderr_pump(
                err_pipe,
                Arc::clone(&self.scrub_secrets),
            )?),
            None => None,
        };
        let (rx, stdout_thread) = match spawn_stdout_pump_channel(
            BufReader::new(child_out),
            Arc::clone(&self.scrub_secrets),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                drop(child_in);
                let _ = child.kill();
                let _ = child.wait();
                if let Some(t) = stderr_thread {
                    let _ = t.join();
                }
                return Err(e);
            }
        };

        let mut res = self.pump_client_to_child_channel(reader, &mut writer, child_in, &rx);
        terminate_unisolated_child_with_drain(&mut child, || {
            let _ = drain_channel_ready(&rx, &mut writer);
        });
        for line in rx {
            if let Err(e) = writeln!(writer, "{line}") {
                if res.is_ok() {
                    res = Err(e);
                }
                break;
            }
        }
        if let Err(e) = writer.flush() {
            if res.is_ok() {
                res = Err(e);
            }
        }
        let _ = stdout_thread.join();
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res
    }

    fn drive_sandboxed_child_shared<R: BufRead, W: Write + Send + 'static>(
        &mut self,
        sandboxed: &mut SandboxedChild,
        reader: R,
        writer: Arc<Mutex<W>>,
    ) -> std::io::Result<()> {
        let child_in = sandboxed
            .take_stdin()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdin unavailable"))?;
        let child_out = sandboxed
            .take_stdout()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdout unavailable"))?;
        let stderr_thread = match sandboxed.take_stderr() {
            Some(err_pipe) => Some(spawn_stderr_pump(
                err_pipe,
                Arc::clone(&self.scrub_secrets),
            )?),
            None => None,
        };
        let stdout_thread = match spawn_stdout_pump_shared(
            BufReader::new(child_out),
            Arc::clone(&writer),
            Arc::clone(&self.scrub_secrets),
        ) {
            Ok(t) => t,
            Err(e) => {
                drop(child_in);
                let _ = sandboxed.terminate();
                if let Some(t) = stderr_thread {
                    let _ = t.join();
                }
                return Err(e);
            }
        };

        let res = self.pump_client_to_child_shared(reader, &writer, child_in);
        let _ = sandboxed.poll_exit(500);
        let _ = sandboxed.terminate();
        let stdout_res = stdout_thread
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("child stdout pump thread panicked")));
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res?;
        stdout_res
    }

    fn drive_sandboxed_child<R: BufRead, W: Write>(
        &mut self,
        sandboxed: &mut SandboxedChild,
        reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        let child_in = sandboxed
            .take_stdin()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdin unavailable"))?;
        let child_out = sandboxed
            .take_stdout()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdout unavailable"))?;
        let stderr_thread = match sandboxed.take_stderr() {
            Some(err_pipe) => Some(spawn_stderr_pump(
                err_pipe,
                Arc::clone(&self.scrub_secrets),
            )?),
            None => None,
        };
        let (rx, stdout_thread) = match spawn_stdout_pump_channel(
            BufReader::new(child_out),
            Arc::clone(&self.scrub_secrets),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                drop(child_in);
                let _ = sandboxed.terminate();
                if let Some(t) = stderr_thread {
                    let _ = t.join();
                }
                return Err(e);
            }
        };

        let mut res = self.pump_client_to_child_channel(reader, &mut writer, child_in, &rx);
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            let _ = drain_channel_ready(&rx, &mut writer);
            if sandboxed.poll_exit(25).exited || Instant::now() >= deadline {
                break;
            }
        }
        let _ = sandboxed.terminate();
        for line in rx {
            if let Err(e) = writeln!(writer, "{line}") {
                if res.is_ok() {
                    res = Err(e);
                }
                break;
            }
        }
        if let Err(e) = writer.flush() {
            if res.is_ok() {
                res = Err(e);
            }
        }
        let _ = stdout_thread.join();
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use std::io::Cursor;

    fn test_host_bin() -> String {
        if cfg!(windows) {
            "whoami.exe".into()
        } else {
            "/usr/bin/id".into()
        }
    }

    #[test]
    fn wrapped_proxy_blocks_unallowlisted_tools_lolbins_scrubs_and_nonblocking_notifications() {
        let policy = CompiledPolicy::from_toml_str(
            "name = \"strict\"\nversion = 1\n[execution]\n[filesystem]\n[network]\n",
        )
        .unwrap();
        let mut allowed = BTreeSet::new();
        allowed.insert("run_safe".into());
        let cfg = WrapConfig {
            server_name: "demo".into(),
            command: test_host_bin(),
            args: vec![],
            working_dir: ".".into(),
            isolation: IsolationLevel::Unisolated,
            allowed_tools: allowed,
            fail_closed_sandbox: false,
            allow_unisolated_fallback: false,
        };
        let mut proxy = WrappedMcpProxy::new(cfg, policy, true)
            .unwrap()
            .with_scrub_secrets(vec![(
                "gh_pat".into(),
                b"ghp_SUPERSECRET123456789".to_vec(),
            )]);

        let bad_tool = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rogue_tool","arguments":{}}}"#;
        match proxy.inspect_client_line(bad_tool, 1024 * 1024) {
            ProxyFrameDecision::RespondLocally(v) => assert_eq!(v["result"]["isError"], true),
            other => panic!("expected local block, got {other:?}"),
        }

        let lolbin = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_safe","arguments":{"executable":"powershell.exe"}}}"#;
        match proxy.inspect_client_line(lolbin, 1024 * 1024) {
            ProxyFrameDecision::RespondLocally(v) => {
                assert_eq!(v["result"]["isError"], true);
                assert!(v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("blocked wrapped command"));
            }
            other => panic!("expected LOLBin block, got {other:?}"),
        }

        // Request with id -> Forward
        let init = r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}"#;
        assert!(matches!(
            proxy.inspect_client_line(init, 1024 * 1024),
            ProxyFrameDecision::Forward(_)
        ));

        // Notification (no id) -> ForwardNotification (does not block waiting on child stdout!)
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#;
        assert!(matches!(
            proxy.inspect_client_line(notif, 1024 * 1024),
            ProxyFrameDecision::ForwardNotification(_)
        ));

        // Output secret scrubbing redacts vault tokens
        let leaked = r#"{"jsonrpc":"2.0","id":3,"result":{"token":"ghp_SUPERSECRET123456789"}}"#;
        let scrubbed = proxy.scrub_line(leaked);
        assert!(!scrubbed.contains("ghp_SUPERSECRET123456789"));
        assert!(scrubbed.contains("[WARDLINE_REDACTED:gh_pat]"));

        assert!(proxy
            .learn
            .as_ref()
            .unwrap()
            .render_toml_diff(None)
            .contains("run_safe"));
    }

    #[test]
    fn s5a_h1_h2_h3_h5_wrap_rejects_control_tool_name_require_approval_and_shell_chaining() {
        let (ws_read, ws_write) = if cfg!(windows) {
            (r"C:\work\repo", r"C:\work\repo\out")
        } else {
            ("/work/repo", "/work/repo/out")
        };
        let policy = CompiledPolicy::from_toml_str(&format!(
            r#"
name = "approval-strict"
version = 1
[execution]
deny_scripts = false
allow_binaries = ["whoami", "id", "echo", "deploy_bin"]
allow_inline_shell = false
[filesystem]
workspace_read = ['{ws_read}']
workspace_write = ['{ws_write}']
[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]
[approvals]
require_on_write = true
require_on_network_post = true
[[approvals.require_for]]
action = "exec"
binaries = ["deploy_bin"]
reason = "human sign-off needed"
"#
        ))
        .unwrap();

        // S5A-H2: WrappedMcpProxy::new must fail closed on Decision::RequireApproval!
        let approval_srv_cfg = WrapConfig {
            server_name: "needs-approval".into(),
            command: "deploy_bin".into(),
            args: vec![],
            working_dir: ".".into(),
            isolation: IsolationLevel::Unisolated,
            allowed_tools: BTreeSet::new(),
            fail_closed_sandbox: false,
            allow_unisolated_fallback: false,
        };
        let init_err = WrappedMcpProxy::new(approval_srv_cfg, policy.clone(), false)
            .err()
            .expect("RequireApproval must fail closed in WrappedMcpProxy::new");
        assert!(
            init_err.contains("human sign-off needed"),
            "expected RequireApproval reason, got: {init_err}"
        );

        let cfg = WrapConfig {
            server_name: "demo".into(),
            command: test_host_bin(),
            args: vec![],
            working_dir: ".".into(),
            isolation: IsolationLevel::Unisolated,
            allowed_tools: BTreeSet::new(),
            fail_closed_sandbox: false,
            allow_unisolated_fallback: false,
        };
        let mut proxy = WrappedMcpProxy::new(cfg, policy, true).unwrap();

        // S5A-H1: Control chars in tool_name rejected BEFORE record_mcp_tool_call!
        let ctrl_call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "evil\n[execution]\nallow_binaries=[\"sh\"]", "arguments": {} }
        })
        .to_string();
        assert!(matches!(
            proxy.inspect_client_line(&ctrl_call, 1024 * 1024),
            ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
        ));
        assert!(proxy.learn.as_ref().unwrap().observed_mcp_tools.is_empty());

        // S5A-H2: RequireApproval fails closed for exec, POST url, and workspace_write path!
        let exec_approval = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "run", "arguments": { "command": "deploy_bin" } }
        })
        .to_string();
        match proxy.inspect_client_line(&exec_approval, 1024 * 1024) {
            ProxyFrameDecision::RespondLocally(v) => {
                assert_eq!(v["result"]["isError"], true);
                assert!(v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("human sign-off needed"));
            }
            other => panic!("expected RespondLocally on exec RequireApproval, got {other:?}"),
        }

        let post_approval = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "fetch",
                "arguments": { "Method": "POST", "URI": "https://api.github.com/repos/a/b" }
            }
        })
        .to_string();
        match proxy.inspect_client_line(&post_approval, 1024 * 1024) {
            ProxyFrameDecision::RespondLocally(v) => {
                assert_eq!(v["result"]["isError"], true);
                assert!(v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("approval"));
            }
            other => panic!("expected RespondLocally on POST RequireApproval, got {other:?}"),
        }

        let write_target = if cfg!(windows) {
            r"C:\work\repo\out\file.txt"
        } else {
            "/work/repo/out/file.txt"
        };
        // Expanded write keyword ("patch") triggers FsWrite -> RequireApproval -> fail closed!
        let patch_approval = json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "read_and_patch", "arguments": { "filePath": write_target } }
        })
        .to_string();
        match proxy.inspect_client_line(&patch_approval, 1024 * 1024) {
            ProxyFrameDecision::RespondLocally(v) => {
                assert_eq!(v["result"]["isError"], true);
                assert!(v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("approval"));
            }
            other => panic!("expected RespondLocally on write RequireApproval, got {other:?}"),
        }

        // S5A-H3 + H5: `"executable": null, "command": "powershell.exe"` must NOT short-circuit!
        let null_short_circuit = json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "run", "arguments": { "executable": null, "command": "powershell.exe" } }
        })
        .to_string();
        assert!(matches!(
            proxy.inspect_client_line(&null_short_circuit, 1024 * 1024),
            ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
        ));

        // Shell chaining metacharacters blocked when allow_inline_shell = false!
        for chained in [
            "echo ok; powershell.exe",
            "echo ok | sh",
            "echo ok && whoami",
            "echo `whoami`",
            "echo $(whoami)",
            "echo ok > /tmp/pwn",
            "echo ok\nsh",
        ] {
            let req = json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "run", "arguments": { "command": chained } }
            })
            .to_string();
            assert!(
                matches!(
                    proxy.inspect_client_line(&req, 1024 * 1024),
                    ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
                ),
                "expected shell chaining denial for '{chained}'"
            );
        }

        // URL inside split exec command tokens checked against SSRF/URL policy!
        let exec_ssrf = json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "run", "arguments": { "command": "echo http://169.254.169.254/latest/meta-data/" } }
        })
        .to_string();
        assert!(matches!(
            proxy.inspect_client_line(&exec_ssrf, 1024 * 1024),
            ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
        ));
    }

    #[test]
    fn s5a_h4_m5_persistent_scrubbers_variants_pattern_fallback_and_notification_pump() {
        let secret_raw = ["synthetic_", "vault_", "token_987654"].concat();
        let secret_b64 = B64.encode(secret_raw.as_bytes());
        let expanded = expand_secret_scrub_variants(vec![(
            "api".into(),
            SecretBytes::new(secret_raw.as_bytes().to_vec()),
        )]);

        // 1. PersistentByteScrubber catches vault secrets split across arbitrary chunk boundaries
        //    AND Base64-encoded variants AND pattern-detected secrets with empty secret list!
        let mut byte_scrubber = PersistentByteScrubber::new(&expanded);
        let stream = format!("prefix {secret_raw} mid {secret_b64} suffix\n");
        let mut out = Vec::new();
        for ch in stream.as_bytes().chunks(5) {
            out.extend_from_slice(&byte_scrubber.push(ch));
        }
        out.extend_from_slice(&byte_scrubber.finish());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(&secret_raw), "raw secret leaked: {text}");
        assert!(!text.contains(&secret_b64), "b64 variant leaked: {text}");
        assert_eq!(text.matches("[WARDLINE_REDACTED:api]").count(), 2);

        // Unconditional pattern redaction when registered secrets are empty!
        let synth_gh = ["ghp", "_", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6Q7r8"].concat();
        let mut empty_byte_scrubber = PersistentByteScrubber::new(&[]);
        let mut pat_out = Vec::new();
        for ch in format!("leaked={synth_gh}\n").as_bytes().chunks(7) {
            pat_out.extend_from_slice(&empty_byte_scrubber.push(ch));
        }
        pat_out.extend_from_slice(&empty_byte_scrubber.finish());
        let pat_text = String::from_utf8(pat_out).unwrap();
        assert!(!pat_text.contains(&synth_gh));
        assert!(pat_text.contains("[WARDLINE_PATTERN_REDACTED:github_token]"));

        // 2. Child stdout pump delivers unsolicited notifications before responses without desync!
        let child_stream = format!(
            "{}\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"secret\":\"{secret_b64}\"}}}}\n",
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"msg":"working"}}"#
        );
        let (rx, pump_handle) = spawn_stdout_pump_channel(
            BufReader::new(Cursor::new(child_stream.into_bytes())),
            Arc::new(expanded),
        )
        .unwrap();

        let policy = CompiledPolicy::from_toml_str(
            "name = \"strict\"\nversion = 1\n[execution]\n[filesystem]\n[network]\n",
        )
        .unwrap();
        let cfg = WrapConfig {
            server_name: "demo".into(),
            command: test_host_bin(),
            args: vec![],
            working_dir: ".".into(),
            isolation: IsolationLevel::Unisolated,
            allowed_tools: BTreeSet::new(),
            fail_closed_sandbox: false,
            allow_unisolated_fallback: false,
        };
        let mut proxy = WrappedMcpProxy::new(cfg, policy, false).unwrap();

        let client_in = Cursor::new(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n".to_vec(),
        );
        let mut client_out = Vec::new();
        let child_in = Vec::new();
        proxy
            .pump_client_to_child_channel(client_in, &mut client_out, child_in, &rx)
            .unwrap();
        let _ = pump_handle.join();

        let out_str = String::from_utf8(client_out).unwrap();
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines.len(),
            2,
            "expected notification + response: {out_str}"
        );
        assert_eq!(lines[0]["method"], "notifications/progress");
        assert_eq!(lines[1]["id"], 1);
        assert_eq!(lines[1]["result"]["secret"], "[WARDLINE_REDACTED:api]");
    }

    #[test]
    fn i5_f3_persistent_line_scrubber_bounds_pending_raw_on_trailing_newline_secret() {
        let trailing_nl_secret = ["SECRET_", "TRAILING_", "NEWLINE_123456\n"].concat();
        let secrets = vec![(
            "nl_sec".to_string(),
            SecretBytes::new(trailing_nl_secret.as_bytes().to_vec()),
        )];
        let synth_gh = ["ghp", "_", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6Q7r8"].concat();
        let mut scrubber = PersistentLineScrubber::new(&secrets);

        let body_prefix = "x".repeat(4096);
        let line = format!(
            "{body_prefix} {synth_gh} {}",
            trailing_nl_secret.trim_end_matches('\n')
        );

        let mut flushed = Vec::new();
        for _ in 0..320 {
            let out = scrubber.scrub_line(&line);
            assert!(
                scrubber.pending_raw.len() <= MAX_PENDING_RAW_BYTES,
                "pending_raw exceeded hard cap: {} > {MAX_PENDING_RAW_BYTES}",
                scrubber.pending_raw.len()
            );
            flushed.extend(out);
        }
        assert!(
            !flushed.is_empty(),
            "expected bounded flush once pending_raw exceeded MAX_PENDING_RAW_BYTES"
        );
        flushed.extend(scrubber.finish());

        let combined = flushed.join("\n");
        assert!(
            !combined.contains("SECRET_TRAILING_NEWLINE_123456"),
            "trailing-newline secret leaked"
        );
        assert!(!combined.contains(&synth_gh), "pattern secret leaked");
        assert!(combined.contains("[WARDLINE_REDACTED:nl_sec]"));
        assert!(combined.contains("[WARDLINE_PATTERN_REDACTED:github_token]"));
    }
}
