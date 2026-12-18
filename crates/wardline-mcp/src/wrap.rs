use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wardline_core::{ActionRequest, Decision, IsolationLevel, NetMethod};
use wardline_policy::{evaluate_action_explained, CompiledPolicy};
use wardline_sandbox::{
    probe_capabilities, select_backend_for_tier_configured, spawn_streaming, L2RuntimeConfig,
    SandboxedChild, SpawnConfig,
};
use wardline_vault::{SecretBytes, StreamingScrubber};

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

fn scrub_bytes_with(secrets: &[(String, Vec<u8>)], raw: &[u8]) -> Vec<u8> {
    if secrets.is_empty() {
        return raw.to_vec();
    }
    let pairs: Vec<(String, SecretBytes)> = secrets
        .iter()
        .map(|(k, v)| (k.clone(), SecretBytes::new(v.clone())))
        .collect();
    let mut scrubber = StreamingScrubber::from_secret_bytes(pairs);
    let mut out = scrubber.push_chunk(raw);
    out.extend_from_slice(&scrubber.finish());
    out
}

/// Validates and proxies an upstream MCP server command under policy + fail-closed kernel
/// streaming sandbox + bidirectional stdout/stderr vault secret scrubbing.
pub struct WrappedMcpProxy {
    pub cfg: WrapConfig,
    pub policy: CompiledPolicy,
    pub learn: Option<LearnRecorder>,
    pub scrub_secrets: Arc<Vec<(String, Vec<u8>)>>,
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
        if let Decision::Deny { reason } = exec_eval.decision {
            return Err(format!(
                "wrapped MCP server '{}' denied by policy ({}): {reason}",
                cfg.server_name, exec_eval.matched_rule
            ));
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
        self.scrub_secrets = Arc::new(secrets);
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
        if let Some(exe) = args
            .get("executable")
            .or_else(|| args.get("command"))
            .and_then(|v| v.as_str())
        {
            let cmd_args = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let (resolved_exe, exec_ctx) = build_exec_context(exe);
            let ev = evaluate_action_explained(
                &self.policy,
                &ActionRequest::ProcessExec {
                    executable: resolved_exe,
                    args: cmd_args,
                },
                Some(exec_ctx),
            );
            if let Decision::Deny { reason } = ev.decision {
                return Some(format!("blocked wrapped command '{exe}': {reason}"));
            }
        }

        if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
            let method = match args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET")
                .to_ascii_uppercase()
                .as_str()
            {
                "HEAD" => NetMethod::Head,
                "POST" => NetMethod::Post,
                "PUT" => NetMethod::Put,
                "PATCH" => NetMethod::Patch,
                "DELETE" => NetMethod::Delete,
                _ => NetMethod::Get,
            };
            let ev = evaluate_action_explained(
                &self.policy,
                &ActionRequest::NetworkRequest {
                    method,
                    url: url.to_string(),
                    grant_id: None,
                },
                None,
            );
            if let Decision::Deny { reason } = ev.decision {
                return Some(format!("blocked wrapped URL '{url}': {reason}"));
            }
        }

        if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
            let tl = tool_name.to_ascii_lowercase();
            let is_read = ["read", "get", "list", "stat", "search"]
                .iter()
                .any(|kw| tl.contains(kw))
                && !["write", "edit", "delete", "rm", "put", "create"]
                    .iter()
                    .any(|kw| tl.contains(kw));
            let action = if is_read {
                ActionRequest::FsRead {
                    path: path.to_string(),
                }
            } else {
                ActionRequest::FsWrite {
                    path: path.to_string(),
                }
            };
            let ev = evaluate_action_explained(&self.policy, &action, None);
            if let Decision::Deny { reason } = ev.decision {
                return Some(format!("blocked wrapped path '{path}': {reason}"));
            }
        }

        None
    }

    pub fn scrub_line(&self, raw: &str) -> String {
        let cleaned = scrub_bytes_with(&self.scrub_secrets, raw.as_bytes());
        String::from_utf8_lossy(&cleaned).into_owned()
    }

    fn proxy_io_loop<R: BufRead, W: Write, CI: Write, CO: BufRead>(
        &mut self,
        mut client_in: R,
        mut client_out: W,
        mut child_in: CI,
        mut child_out: CO,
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
                    // Notifications MUST NOT wait for a child stdout response (prevents deadlock!).
                    writeln!(child_in, "{clean}")?;
                    child_in.flush()?;
                }
                ProxyFrameDecision::Forward(clean) => {
                    writeln!(child_in, "{clean}")?;
                    child_in.flush()?;
                    if let Some(resp_line) =
                        read_line_bounded(&mut child_out, crate::MAX_RPC_FRAME_BYTES)?
                    {
                        let scrubbed = self.scrub_line(&resp_line);
                        writeln!(client_out, "{scrubbed}")?;
                        client_out.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn run_stdio_proxy<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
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
        let mut child = cmd.spawn()?;

        let child_in = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("child stdin unavailable"))?;
        let child_out = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("child stdout unavailable"))?;
        let stderr_thread = child.stderr.take().map(|mut err_pipe| {
            let secrets = Arc::clone(&self.scrub_secrets);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut host_err = std::io::stderr();
                while let Ok(n) = err_pipe.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let cleaned = scrub_bytes_with(&secrets, &buf[..n]);
                    let _ = host_err.write_all(&cleaned);
                    let _ = host_err.flush();
                }
            })
        });

        let res = self.proxy_io_loop(reader, writer, child_in, BufReader::new(child_out));
        let _ = child.wait();
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res
    }

    fn drive_sandboxed_child<R: BufRead, W: Write>(
        &mut self,
        sandboxed: &mut SandboxedChild,
        reader: R,
        writer: W,
    ) -> std::io::Result<()> {
        let child_in = sandboxed
            .take_stdin()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdin unavailable"))?;
        let child_out = sandboxed
            .take_stdout()
            .ok_or_else(|| std::io::Error::other("sandboxed child stdout unavailable"))?;
        let stderr_thread = sandboxed.take_stderr().map(|mut err_pipe| {
            let secrets = Arc::clone(&self.scrub_secrets);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut host_err = std::io::stderr();
                while let Ok(n) = err_pipe.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let cleaned = scrub_bytes_with(&secrets, &buf[..n]);
                    let _ = host_err.write_all(&cleaned);
                    let _ = host_err.flush();
                }
            })
        });

        let res = self.proxy_io_loop(reader, writer, child_in, BufReader::new(child_out));
        let _ = sandboxed.poll_exit(500);
        let _ = sandboxed.terminate();
        if let Some(t) = stderr_thread {
            let _ = t.join();
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            command: if cfg!(windows) {
                "whoami.exe".into()
            } else {
                "/usr/bin/id".into()
            },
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
}
