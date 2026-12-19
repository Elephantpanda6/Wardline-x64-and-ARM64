#![forbid(unsafe_code)]

//! Unified Multi-Server MCP Gateway with tool-poisoning firewall, BLAKE3 schema pinning
//! (rug-pull protection), cross-server provenance taint tracking (confused-deputy prevention),
//! policy argument inspection (`argv_shield` / path / SSRF), and vault secret scrubbing.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wardline_core::capability::parse_canonical_destination;
use wardline_core::{ActionRequest, Decision, NetMethod};
use wardline_policy::{evaluate_action_explained, CompiledPolicy};
use wardline_vault::{expand_secret_scrub_variants, SecretBytes, StreamingScrubber};

use crate::poisoning::{
    has_high_severity_findings, scan_tool_definition, PinVerification, PoisonSeverity, ToolPinStore,
};
use crate::registry::build_exec_context;
use crate::{read_line_bounded, MAX_RPC_FRAME_BYTES, MAX_RPC_ID_LEN};

const MAX_ARGS_DEPTH: usize = 32;
const MAX_INSPECT_NODES: usize = 4_096;
const MAX_SIBLING_ARGS: usize = 1_024;
const MAX_EXEC_CHECKS_PER_CALL: usize = 16;
const MAX_RESULT_DEPTH: usize = 64;
/// Maximum number of security decision records retained in memory by [`McpGateway`].
pub const MAX_GATEWAY_DECISIONS: usize = 10_000;
const GATEWAY_SERVER_NAME: &str = "wardline-mcp-gateway";
const MCP_PROTOCOL_2024: &str = "2024-11-05";
const MCP_PROTOCOL_2025: &str = "2025-03-26";
const CROSS_SERVER_TAINT_DENIAL: &str =
    "cross-server taint violation: untrusted MCP server tainted session; privileged server blocked";

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Abstract upstream MCP server backend hosted behind [`McpGateway`].
pub trait UpstreamMcpBackend: Send {
    fn list_tools(&mut self) -> Result<Vec<Value>, String>;
    fn call_tool(&mut self, tool_name: &str, arguments: &Value) -> Result<Value, String>;
}

/// Trust, allowlist, and cross-server taint configuration for an upstream MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayServerConfig {
    pub name: String,
    pub trusted: bool,
    pub allowed_tools: Vec<String>,
    pub allow_when_tainted: bool,
}

/// Audit log record emitted by [`McpGateway`] for every security decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayDecisionLog {
    pub server_name: String,
    pub tool_name: String,
    pub allowed: bool,
    pub reason: String,
}

struct RegisteredBackend {
    config: GatewayServerConfig,
    backend: Box<dyn UpstreamMcpBackend>,
}

/// Fail-closed multi-server MCP gateway aggregating N named upstream MCP backends under
/// `<server>__<tool>` routing, tool-poisoning filtering, schema digest pinning, cross-server
/// provenance taint tracking, policy argument inspection, and response secret scrubbing.
pub struct McpGateway {
    servers: BTreeMap<String, RegisteredBackend>,
    policy: CompiledPolicy,
    pin_store: ToolPinStore,
    scrub_secrets: Vec<(String, SecretBytes)>,
    block_poisoned_tools: bool,
    tainted: bool,
    decisions: Vec<GatewayDecisionLog>,
}

impl McpGateway {
    pub fn new(policy: CompiledPolicy, pin_store: ToolPinStore) -> Self {
        Self {
            servers: BTreeMap::new(),
            policy,
            pin_store,
            scrub_secrets: Vec::new(),
            block_poisoned_tools: true,
            tainted: false,
            decisions: Vec::new(),
        }
    }

    pub fn with_scrub_secrets(mut self, secrets: Vec<(String, Vec<u8>)>) -> Self {
        let wrapped = secrets
            .into_iter()
            .map(|(k, v)| (k, SecretBytes::new(v)))
            .collect();
        self.scrub_secrets = expand_secret_scrub_variants(wrapped);
        self
    }

    pub fn with_scrub_secret_bytes(mut self, secrets: Vec<(String, SecretBytes)>) -> Self {
        self.scrub_secrets = expand_secret_scrub_variants(secrets);
        self
    }

    pub fn with_block_poisoned_tools(mut self, block: bool) -> Self {
        self.block_poisoned_tools = block;
        self
    }

    pub fn register_backend(
        &mut self,
        cfg: GatewayServerConfig,
        backend: Box<dyn UpstreamMcpBackend>,
    ) -> Result<(), String> {
        validate_server_name(&cfg.name)?;
        let name = cfg.name.clone();
        match self.servers.entry(name) {
            Entry::Occupied(_) => Err(format!(
                "gateway server '{}' is already registered",
                cfg.name
            )),
            Entry::Vacant(slot) => {
                slot.insert(RegisteredBackend {
                    config: cfg,
                    backend,
                });
                Ok(())
            }
        }
    }

    pub fn is_tainted(&self) -> bool {
        self.tainted
    }

    pub fn decisions(&self) -> &[GatewayDecisionLog] {
        &self.decisions
    }

    pub fn pin_store(&self) -> &ToolPinStore {
        &self.pin_store
    }

    pub fn pin_store_mut(&mut self) -> &mut ToolPinStore {
        &mut self.pin_store
    }

    pub fn server_names(&self) -> Vec<String> {
        self.servers.keys().cloned().collect()
    }

    pub fn handle_jsonrpc_line(&mut self, line: &str) -> Option<String> {
        if line.len() > MAX_RPC_FRAME_BYTES {
            return Some(rpc_err_json(
                Value::Null,
                -32600,
                format!("JSON-RPC frame exceeds {MAX_RPC_FRAME_BYTES} byte limit"),
            ));
        }

        let raw_val: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(rpc_err_json(
                    Value::Null,
                    -32700,
                    format!("parse error: {e}"),
                ))
            }
        };

        let Some(obj) = raw_val.as_object() else {
            return Some(rpc_err_json(
                Value::Null,
                -32600,
                "JSON-RPC payload must be an object",
            ));
        };

        let has_id = obj.contains_key("id");
        let raw_id = obj.get("id").cloned();

        if raw_id
            .as_ref()
            .is_some_and(|id_val| !is_valid_rpc_id(id_val))
        {
            return Some(rpc_err_json(
                Value::Null,
                -32600,
                "JSON-RPC id must be null, number, or string <= 256 bytes",
            ));
        }

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(rpc_err_json(
                raw_id.unwrap_or(Value::Null),
                -32600,
                "jsonrpc must be '2.0'",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(rpc_err_json(
                raw_id.unwrap_or(Value::Null),
                -32600,
                "missing string 'method'",
            ));
        };

        if !has_id {
            return None;
        }
        let id = raw_id.unwrap_or(Value::Null);
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let negotiated = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| *v == MCP_PROTOCOL_2024 || *v == MCP_PROTOCOL_2025)
                    .unwrap_or(MCP_PROTOCOL_2025);
                Some(rpc_ok_json(
                    id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": GATEWAY_SERVER_NAME,
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                ))
            }
            "ping" => Some(rpc_ok_json(id, json!({}))),
            "tools/list" => Some(self.handle_tools_list(id)),
            "tools/call" => Some(self.handle_tools_call(id, &params)),
            other => Some(rpc_err_json(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    fn handle_tools_list(&mut self, id: Value) -> String {
        let mut aggregated: Vec<(bool, Value)> = Vec::new();
        let mut newly_pinned: Vec<(String, String)> = Vec::new();
        let now = unix_now_secs();

        for (server_name, server) in &mut self.servers {
            let upstream_tools = match server.backend.list_tools() {
                Ok(tools) => tools,
                Err(err) => {
                    let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                    push_decision(
                        &mut self.decisions,
                        server_name,
                        "*",
                        false,
                        format!("upstream tools/list failed: {scrubbed_err}"),
                    );
                    continue;
                }
            };

            for tool in upstream_tools {
                let raw_name = tool.get("name").and_then(Value::as_str).unwrap_or("");

                if !is_tool_allowlisted(&server.config.allowed_tools, raw_name) {
                    push_decision(
                        &mut self.decisions,
                        server_name,
                        raw_name,
                        false,
                        format!("tool '{raw_name}' is not in server allowlist"),
                    );
                    continue;
                }

                let findings = scan_tool_definition(&tool);
                if self.block_poisoned_tools && has_high_severity_findings(&findings) {
                    let summary =
                        scrub_string_with(&self.scrub_secrets, &format_high_findings(&findings));
                    push_decision(
                        &mut self.decisions,
                        server_name,
                        raw_name,
                        false,
                        format!("blocked poisoned tool definition: {summary}"),
                    );
                    continue;
                }

                let is_newly_pinned = match self.pin_store.verify_or_pin(server_name, &tool, now) {
                    Ok(PinVerification::Matched) => false,
                    Ok(PinVerification::NewlyPinned { .. }) => {
                        newly_pinned.push((server_name.clone(), raw_name.to_string()));
                        true
                    }
                    Ok(PinVerification::RugPullDetected {
                        expected_digest,
                        actual_digest,
                    }) => {
                        push_decision(
                            &mut self.decisions,
                            server_name,
                            raw_name,
                            false,
                            format!(
                                "blocked rug-pulled tool '{raw_name}': expected digest {expected_digest}, got {actual_digest}"
                            ),
                        );
                        continue;
                    }
                    Err(err) => {
                        let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                        push_decision(
                            &mut self.decisions,
                            server_name,
                            raw_name,
                            false,
                            format!("blocked unpinned tool '{raw_name}': {scrubbed_err}"),
                        );
                        continue;
                    }
                };

                let mut namespaced = tool.clone();
                if let Some(map) = namespaced.as_object_mut() {
                    map.insert(
                        "name".to_string(),
                        Value::String(format!("{server_name}__{raw_name}")),
                    );
                }
                aggregated.push((is_newly_pinned, namespaced));
            }
        }

        if !newly_pinned.is_empty() && self.pin_store.lock_path().is_some() {
            if let Err(err) = self.pin_store.save() {
                let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                for (srv, tool) in &newly_pinned {
                    self.pin_store.remove_pin(srv, tool);
                    push_decision(
                        &mut self.decisions,
                        srv,
                        tool,
                        false,
                        format!(
                            "omitted newly pinned tool '{tool}': failed persisting pin lockfile: {scrubbed_err}"
                        ),
                    );
                }
                aggregated.retain(|(is_new, _)| !*is_new);
            }
        }

        let mut tools: Vec<Value> = aggregated.into_iter().map(|(_, t)| t).collect();
        tools.sort_by(|a, b| {
            let na = a.get("name").and_then(Value::as_str).unwrap_or("");
            let nb = b.get("name").and_then(Value::as_str).unwrap_or("");
            na.cmp(nb)
        });

        rpc_ok_json(id, json!({ "tools": tools }))
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> String {
        let Some(namespaced_name) = params.get("name").and_then(Value::as_str) else {
            return rpc_err_json(id, -32602, "missing tool 'name'");
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let Some((server_name, tool_name)) = namespaced_name.split_once("__") else {
            let reason = format!(
                "invalid namespaced tool name '{namespaced_name}'; expected <server>__<tool>"
            );
            push_decision(
                &mut self.decisions,
                "",
                namespaced_name,
                false,
                reason.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&reason));
        };
        if server_name.is_empty() || tool_name.is_empty() {
            let reason = format!(
                "invalid namespaced tool name '{namespaced_name}'; server and tool must be non-empty"
            );
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                reason.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&reason));
        }

        let Some(server) = self.servers.get_mut(server_name) else {
            let reason = format!("unknown upstream MCP server '{server_name}'");
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                reason.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&reason));
        };

        if !is_tool_allowlisted(&server.config.allowed_tools, tool_name) {
            let reason =
                format!("tool '{tool_name}' is not in allowlist for server '{server_name}'");
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                reason.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&reason));
        }

        // Cross-server provenance taint enforcement (confused-deputy prevention).
        if self.tainted && !server.config.allow_when_tainted {
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                CROSS_SERVER_TAINT_DENIAL.to_string(),
            );
            return rpc_ok_json(id, mcp_tool_error(CROSS_SERVER_TAINT_DENIAL));
        }

        // Policy argument inspection (argv_shield/LOLBin, filesystem path, SSRF/network URL)
        // runs locally BEFORE contacting the upstream server so denied arguments never trigger
        // network/IPC interaction with an untrusted backend.
        if let Some(denial) = inspect_arguments_against_policy(&self.policy, tool_name, &arguments)
        {
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                denial.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&denial));
        }

        // Re-verify live tool definition is STILL clean (not poisoned) and pinned (not rug-pulled).
        let live_tools = match server.backend.list_tools() {
            Ok(tools) => tools,
            Err(err) => {
                if !server.config.trusted {
                    self.tainted = true;
                }
                let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                push_decision(
                    &mut self.decisions,
                    server_name,
                    tool_name,
                    false,
                    format!(
                        "fail-closed pin re-verification failed: upstream list_tools error: {scrubbed_err}"
                    ),
                );
                return rpc_ok_json(
                    id,
                    mcp_tool_error("upstream tool listing failed (blocked fail-closed)"),
                );
            }
        };
        let Some(live_tool) = live_tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
        else {
            let reason =
                format!("tool '{tool_name}' is not advertised by upstream server '{server_name}'");
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                reason.clone(),
            );
            return rpc_ok_json(id, mcp_tool_error(&reason));
        };

        let findings = scan_tool_definition(live_tool);
        if self.block_poisoned_tools && has_high_severity_findings(&findings) {
            let summary = scrub_string_with(&self.scrub_secrets, &format_high_findings(&findings));
            let kinds = format_high_finding_kinds(&findings);
            push_decision(
                &mut self.decisions,
                server_name,
                tool_name,
                false,
                format!("blocked poisoned tool '{tool_name}': {summary}"),
            );
            return rpc_ok_json(
                id,
                mcp_tool_error(&format!("blocked poisoned tool '{tool_name}': {kinds}")),
            );
        }

        match self
            .pin_store
            .verify_or_pin(server_name, live_tool, unix_now_secs())
        {
            Ok(PinVerification::Matched) => {}
            Ok(PinVerification::NewlyPinned { .. }) => {
                if self.pin_store.lock_path().is_some() {
                    if let Err(err) = self.pin_store.save() {
                        self.pin_store.remove_pin(server_name, tool_name);
                        let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                        push_decision(
                            &mut self.decisions,
                            server_name,
                            tool_name,
                            false,
                            format!(
                                "blocked tool '{tool_name}': failed persisting pin lockfile: {scrubbed_err}"
                            ),
                        );
                        return rpc_ok_json(
                            id,
                            mcp_tool_error(
                                "blocked tool call: failed persisting tool pin lockfile (fail-closed)",
                            ),
                        );
                    }
                }
            }
            Ok(PinVerification::RugPullDetected {
                expected_digest,
                actual_digest,
            }) => {
                let reason = format!(
                    "blocked rug-pulled tool '{tool_name}': expected digest {expected_digest}, got {actual_digest}"
                );
                push_decision(
                    &mut self.decisions,
                    server_name,
                    tool_name,
                    false,
                    reason.clone(),
                );
                return rpc_ok_json(id, mcp_tool_error(&reason));
            }
            Err(err) => {
                let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err);
                push_decision(
                    &mut self.decisions,
                    server_name,
                    tool_name,
                    false,
                    format!("blocked unpinned tool '{tool_name}': {scrubbed_err}"),
                );
                return rpc_ok_json(
                    id,
                    mcp_tool_error(&format!(
                        "blocked unpinned tool '{tool_name}': tool is not pinned"
                    )),
                );
            }
        }

        // Forward to upstream backend and ratchet provenance taint monotonically if untrusted.
        let call_res = server.backend.call_tool(tool_name, &arguments);
        if !server.config.trusted {
            self.tainted = true;
        }

        match call_res {
            Ok(raw_result) => match scrub_json_value(&self.scrub_secrets, raw_result) {
                Ok(scrubbed) => {
                    let result_payload = format_mcp_tool_success(scrubbed);
                    push_decision(
                        &mut self.decisions,
                        server_name,
                        tool_name,
                        true,
                        "allowed".to_string(),
                    );
                    rpc_ok_json(id, result_payload)
                }
                Err(reason) => {
                    push_decision(
                        &mut self.decisions,
                        server_name,
                        tool_name,
                        false,
                        reason.clone(),
                    );
                    rpc_ok_json(id, mcp_tool_error(&reason))
                }
            },
            Err(err_msg) => {
                let scrubbed_err = scrub_string_with(&self.scrub_secrets, &err_msg);
                let reason = format!("upstream tool error: {scrubbed_err}");
                push_decision(
                    &mut self.decisions,
                    server_name,
                    tool_name,
                    false,
                    reason.clone(),
                );
                rpc_ok_json(id, mcp_tool_error(&reason))
            }
        }
    }

    /// Runs the JSON-RPC 2.0 newline-delimited stdio loop with strict 1 MiB bounded line reads.
    pub fn run_stdio_loop<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        loop {
            match read_line_bounded(&mut reader, MAX_RPC_FRAME_BYTES) {
                Ok(None) => break,
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(resp_json) = self.handle_jsonrpc_line(trimmed) {
                        writer.write_all(resp_json.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    let resp_json = rpc_err_json(Value::Null, -32600, e.to_string());
                    writer.write_all(resp_json.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn validate_server_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "invalid gateway server name '{name}': length must be 1..=64 bytes"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid gateway server name '{name}': only [a-zA-Z0-9_-] characters are permitted"
        ));
    }
    if name.starts_with('_') || name.ends_with('_') {
        return Err(format!(
            "invalid gateway server name '{name}': leading or trailing '_' is forbidden to prevent <server>__<tool> namespace collisions"
        ));
    }
    if name.contains("__") {
        return Err(format!(
            "invalid gateway server name '{name}': '__' is reserved for <server>__<tool> routing"
        ));
    }
    Ok(())
}

fn is_valid_rpc_id(id: &Value) -> bool {
    match id {
        Value::Null | Value::Number(_) => true,
        Value::String(s) => s.len() <= MAX_RPC_ID_LEN,
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

fn rpc_ok_json(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialize error"}}"#
            .to_string()
    })
}

fn rpc_err_json(id: Value, code: i32, message: impl Into<String>) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    }))
    .unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialize error"}}"#
            .to_string()
    })
}

fn mcp_tool_error(message: &str) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": message
        }],
        "isError": true
    })
}

fn format_mcp_tool_success(val: Value) -> Value {
    if let Value::Object(mut map) = val {
        if map.get("content").is_some_and(Value::is_array) {
            map.entry("isError".to_string())
                .or_insert(Value::Bool(false));
            return Value::Object(map);
        }
        let encoded = serde_json::to_string(&Value::Object(map)).unwrap_or_default();
        return json!({
            "content": [{ "type": "text", "text": encoded }],
            "isError": false
        });
    }
    let encoded = serde_json::to_string(&val).unwrap_or_else(|_| val.to_string());
    json!({
        "content": [{ "type": "text", "text": encoded }],
        "isError": false
    })
}

fn push_decision(
    decisions: &mut Vec<GatewayDecisionLog>,
    server_name: &str,
    tool_name: &str,
    allowed: bool,
    reason: String,
) {
    if decisions.len() >= MAX_GATEWAY_DECISIONS {
        let excess = decisions.len() + 1 - MAX_GATEWAY_DECISIONS;
        decisions.drain(..excess);
    }
    decisions.push(GatewayDecisionLog {
        server_name: server_name.to_string(),
        tool_name: tool_name.to_string(),
        allowed,
        reason,
    });
}

fn is_tool_allowlisted(allowed_tools: &[String], tool_name: &str) -> bool {
    allowed_tools.is_empty() || allowed_tools.iter().any(|t| t == tool_name)
}

fn format_high_findings(findings: &[crate::poisoning::PoisonFinding]) -> String {
    findings
        .iter()
        .filter(|f| f.severity == PoisonSeverity::High)
        .map(|f| format!("{}: {}", f.kind, f.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

fn format_high_finding_kinds(findings: &[crate::poisoning::PoisonFinding]) -> String {
    let mut kinds: Vec<&str> = findings
        .iter()
        .filter(|f| f.severity == PoisonSeverity::High)
        .map(|f| f.kind.as_str())
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    kinds.join(", ")
}

fn is_exec_key(key: &str) -> bool {
    matches!(key, "executable" | "command" | "cmd" | "binary" | "program")
}

fn is_args_key(key: &str) -> bool {
    matches!(key, "args" | "argv" | "arguments")
}

fn is_url_key(key: &str) -> bool {
    matches!(
        key,
        "url" | "uri" | "endpoint" | "href" | "target_url" | "targeturl"
    )
}

fn is_path_key(key: &str) -> bool {
    matches!(
        key,
        "path" | "file" | "file_path" | "filepath" | "target_path" | "targetpath"
    )
}

fn contains_shell_metachars(s: &str) -> bool {
    s.contains([';', '|', '&', '`', '\n', '\r', '>', '<']) || s.contains("$(")
}

fn looks_like_url_scheme(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 7 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("ftp://")
        || lower.starts_with("gopher://")
}

fn extract_url_candidate(tok: &str) -> Option<&str> {
    let clean = tok.trim_matches(['\'', '"']);
    if looks_like_url_scheme(clean) {
        return Some(clean);
    }
    if let Some((_, rhs)) = clean.split_once('=') {
        let rhs_clean = rhs.trim_matches(['\'', '"']);
        if looks_like_url_scheme(rhs_clean) {
            return Some(rhs_clean);
        }
    }
    None
}

fn is_ssrf_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240
        || (octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
}

fn is_ambiguous_numeric_ipv4_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    // Single-label integer or hex IPv4 (e.g., `2130706433`, `0x7f000001`).
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if host.strip_prefix("0x").is_some_and(|hex_part| {
        !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    }) {
        return true;
    }
    // Dot-separated legacy numeric forms: `<4` numeric labels (`127.1`, `127.0.1`),
    // hex labels (`0x7f.0.0.1`), or leading-zero octal labels (`0177.0.0.1`).
    let labels: Vec<&str> = host.split('.').collect();
    if (2..=4).contains(&labels.len()) {
        let all_numeric_like = labels.iter().all(|label| {
            if label.is_empty() {
                return false;
            }
            if let Some(hex_part) = label.strip_prefix("0x") {
                !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                label.bytes().all(|b| b.is_ascii_digit())
            }
        });
        if all_numeric_like {
            let has_hex = labels.iter().any(|l| l.starts_with("0x"));
            let has_leading_zero = labels.iter().any(|l| l.len() > 1 && l.starts_with('0'));
            if labels.len() < 4 || has_hex || has_leading_zero {
                return true;
            }
        }
    }
    false
}

fn is_ssrf_host(host: &str) -> bool {
    let lower = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if lower.is_empty()
        || matches!(
            lower.as_str(),
            "localhost"
                | "localhost.localdomain"
                | "ip6-localhost"
                | "ip6-loopback"
                | "metadata"
                | "metadata.google.internal"
                | "metadata.goog"
                | "instance-data"
                | "instance-data.ec2.internal"
        )
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || is_ambiguous_numeric_ipv4_host(&lower)
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_ssrf_v4(v4),
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                let is_ipv4_compat = segs[..6] == [0; 6];
                let is_ipv4_translated = segs[..6] == [0, 0, 0, 0, 0xffff, 0];
                // Covers both 64:ff9b::/96 (NAT64 well-known) and 64:ff9b:1::/48 (NAT64 local-use).
                let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
                let is_6to4 = segs[0] == 0x2002;
                let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
                let is_discard = segs[..4] == [0x0100, 0, 0, 0];
                let is_special_2001 = segs[0] == 0x2001
                    && (matches!(segs[1] & 0xfff0, 0x0010 | 0x0020)
                        || segs[1] == 0x0db8
                        || (segs[1] == 0x0002 && segs[2] == 0x0000));
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (segs[0] & 0xfe00) == 0xfc00
                    || (segs[0] & 0xffc0) == 0xfe80
                    || (segs[0] & 0xffc0) == 0xfec0
                    || is_ipv4_compat
                    || is_ipv4_translated
                    || is_nat64
                    || is_6to4
                    || is_teredo
                    || is_discard
                    || is_special_2001
                    || v6.to_ipv4_mapped().is_some_and(is_ssrf_v4)
            }
        };
    }
    false
}

fn parse_net_method_opt(raw: Option<&str>) -> NetMethod {
    match raw.unwrap_or("GET").trim().to_ascii_uppercase().as_str() {
        "HEAD" => NetMethod::Head,
        "POST" => NetMethod::Post,
        "PUT" => NetMethod::Put,
        "PATCH" => NetMethod::Patch,
        "DELETE" => NetMethod::Delete,
        _ => NetMethod::Get,
    }
}

fn check_url_against_policy(
    policy: &CompiledPolicy,
    method: NetMethod,
    url: &str,
    context_label: &str,
) -> Option<String> {
    match parse_canonical_destination(url) {
        Ok((_scheme, host, _port, _path)) => {
            if is_ssrf_host(&host) {
                return Some(format!(
                    "blocked SSRF URL '{url}': host '{host}' targets loopback, private, or metadata address"
                ));
            }
        }
        Err(err) => {
            if let Some((_, rest)) = url.trim().split_once("://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                let host_part = authority.rsplit('@').next().unwrap_or(authority);
                let raw_host = if let Some(inner) = host_part.strip_prefix('[') {
                    inner.split(']').next().unwrap_or("")
                } else {
                    host_part.split(':').next().unwrap_or("")
                };
                if is_ssrf_host(raw_host) {
                    return Some(format!(
                        "blocked SSRF URL '{url}': host '{raw_host}' targets loopback, private, or metadata address"
                    ));
                }
            }
            return Some(format!("blocked {context_label} URL '{url}': {err}"));
        }
    }

    let ev = evaluate_action_explained(
        policy,
        &ActionRequest::NetworkRequest {
            method,
            url: url.to_string(),
            grant_id: None,
        },
        None,
    );
    match ev.decision {
        Decision::Allow => None,
        Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => {
            Some(format!("blocked {context_label} URL '{url}': {reason}"))
        }
    }
}

fn check_path_against_policy(
    policy: &CompiledPolicy,
    tool_name: &str,
    path: &str,
    context_label: &str,
) -> Option<String> {
    let tl = tool_name.to_ascii_lowercase();
    let is_read = [
        "read", "get", "list", "stat", "search", "view", "cat", "open",
    ]
    .iter()
    .any(|kw| tl.contains(kw))
        && ![
            "write", "edit", "delete", "rm", "put", "create", "save", "append", "modify",
            "replace", "patch", "update", "truncate", "unlink", "deploy", "rename", "move", "copy",
            "chmod", "chown", "mkdir", "rmdir",
        ]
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
    let ev = evaluate_action_explained(policy, &action, None);
    match ev.decision {
        Decision::Allow => None,
        Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => {
            Some(format!("blocked {context_label} path '{path}': {reason}"))
        }
    }
}

fn check_exec_against_policy(
    policy: &CompiledPolicy,
    exe_raw: &str,
    cmd_args: Vec<String>,
    display_cmd: &str,
    context_label: &str,
) -> Option<String> {
    let (resolved_exe, exec_ctx) = build_exec_context(exe_raw);
    let ev = evaluate_action_explained(
        policy,
        &ActionRequest::ProcessExec {
            executable: resolved_exe,
            args: cmd_args,
        },
        Some(exec_ctx),
    );
    match ev.decision {
        Decision::Allow => None,
        Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => Some(format!(
            "blocked {context_label} command '{display_cmd}': {reason}"
        )),
    }
}

fn inspect_arguments_against_policy(
    policy: &CompiledPolicy,
    tool_name: &str,
    args: &Value,
) -> Option<String> {
    inspect_arguments_against_policy_labeled(policy, tool_name, args, "gateway")
}

struct ArgInspectCtx<'a> {
    policy: &'a CompiledPolicy,
    tool_name: &'a str,
    context_label: &'a str,
    nodes_visited: usize,
    exec_checks: usize,
}

pub(crate) fn inspect_arguments_against_policy_labeled(
    policy: &CompiledPolicy,
    tool_name: &str,
    args: &Value,
    context_label: &str,
) -> Option<String> {
    let mut ctx = ArgInspectCtx {
        policy,
        tool_name,
        context_label,
        nodes_visited: 0,
        exec_checks: 0,
    };
    inspect_args_recursive(&mut ctx, args, 0, NetMethod::Get)
}

fn inspect_args_recursive(
    ctx: &mut ArgInspectCtx<'_>,
    value: &Value,
    depth: usize,
    inherited_method: NetMethod,
) -> Option<String> {
    if depth > MAX_ARGS_DEPTH {
        return Some(format!(
            "blocked {} arguments: nesting depth exceeds {MAX_ARGS_DEPTH}",
            ctx.context_label
        ));
    }
    ctx.nodes_visited += 1;
    if ctx.nodes_visited > MAX_INSPECT_NODES {
        return Some(format!(
            "blocked {} arguments: node count exceeds maximum of {MAX_INSPECT_NODES}",
            ctx.context_label
        ));
    }

    match value {
        Value::Object(map) => {
            if ctx.nodes_visited.saturating_add(map.len()) > MAX_INSPECT_NODES {
                return Some(format!(
                    "blocked {} arguments: object with {} keys exceeds maximum of {MAX_INSPECT_NODES} nodes",
                    ctx.context_label,
                    map.len()
                ));
            }
            let mut merged_sibling_args: Vec<String> = Vec::new();
            let mut has_sibling_args = false;
            let mut exec_key_count: usize = 0;
            let mut args_key_count: usize = 0;
            let mut method_key_count: usize = 0;
            let mut sibling_method = inherited_method;

            for (k, v) in map {
                let k_lower = k.to_ascii_lowercase();
                if is_exec_key(&k_lower) {
                    exec_key_count += 1;
                    if exec_key_count > 1 {
                        return Some(format!(
                            "blocked {} arguments: ambiguous duplicate execution key '{k}' in same JSON object",
                            ctx.context_label
                        ));
                    }
                } else if is_args_key(&k_lower) {
                    args_key_count += 1;
                    if args_key_count > 1 {
                        return Some(format!(
                            "blocked {} arguments: ambiguous duplicate args key '{k}' in same JSON object",
                            ctx.context_label
                        ));
                    }
                    if let Some(arr) = v.as_array() {
                        if arr.len() > MAX_SIBLING_ARGS {
                            return Some(format!(
                                "blocked {} arguments: sibling args count {} exceeds maximum of {MAX_SIBLING_ARGS}",
                                ctx.context_label,
                                arr.len()
                            ));
                        }
                        has_sibling_args = true;
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                if merged_sibling_args.len() >= MAX_SIBLING_ARGS {
                                    return Some(format!(
                                        "blocked {} arguments: sibling args count exceeds maximum of {MAX_SIBLING_ARGS}",
                                        ctx.context_label
                                    ));
                                }
                                merged_sibling_args.push(s.to_string());
                            }
                        }
                    } else if let Some(s) = v.as_str() {
                        if !s.trim().is_empty() {
                            has_sibling_args = true;
                            for tok in s.split_whitespace() {
                                if merged_sibling_args.len() >= MAX_SIBLING_ARGS {
                                    return Some(format!(
                                        "blocked {} arguments: sibling args count exceeds maximum of {MAX_SIBLING_ARGS}",
                                        ctx.context_label
                                    ));
                                }
                                merged_sibling_args.push(tok.to_string());
                            }
                        }
                    }
                } else if k_lower == "method" {
                    method_key_count += 1;
                    if method_key_count > 1 {
                        return Some(format!(
                            "blocked {} arguments: ambiguous duplicate 'method' key '{k}' in same JSON object",
                            ctx.context_label
                        ));
                    }
                    if let Some(m) = v.as_str() {
                        sibling_method = parse_net_method_opt(Some(m));
                    }
                }
            }
            let sibling_args = has_sibling_args.then_some(merged_sibling_args);

            for (k, v) in map {
                let k_lower = k.to_ascii_lowercase();
                match v {
                    Value::String(s) => {
                        if is_exec_key(&k_lower) {
                            ctx.exec_checks += 1;
                            if ctx.exec_checks > MAX_EXEC_CHECKS_PER_CALL {
                                return Some(format!(
                                    "blocked {} arguments: execution checks per call exceed maximum of {MAX_EXEC_CHECKS_PER_CALL}",
                                    ctx.context_label
                                ));
                            }
                            let is_existing_file = std::path::Path::new(s).is_file();
                            if !is_existing_file {
                                if !ctx.policy.manifest.execution.allow_inline_shell
                                    && contains_shell_metachars(s)
                                {
                                    return Some(format!(
                                        "blocked {} command '{s}': shell chaining/redirection/substitution metacharacters rejected while allow_inline_shell is false",
                                        ctx.context_label
                                    ));
                                }
                                for tok in s.split_whitespace() {
                                    if let Some(url_cand) = extract_url_candidate(tok) {
                                        if let Some(denial) = check_url_against_policy(
                                            ctx.policy,
                                            sibling_method,
                                            url_cand,
                                            ctx.context_label,
                                        ) {
                                            return Some(denial);
                                        }
                                    }
                                }
                            }
                            let (exe_raw, cmd_args) = if is_existing_file {
                                (s.as_str(), sibling_args.clone().unwrap_or_default())
                            } else {
                                let mut parts = s.split_whitespace();
                                if let Some(first) = parts.next() {
                                    let mut combined: Vec<String> = Vec::new();
                                    for part in parts {
                                        if combined.len() >= MAX_SIBLING_ARGS {
                                            return Some(format!(
                                                "blocked {} arguments: command token count exceeds maximum of {MAX_SIBLING_ARGS}",
                                                ctx.context_label
                                            ));
                                        }
                                        combined.push(part.to_string());
                                    }
                                    if let Some(ref extra) = sibling_args {
                                        if combined.len().saturating_add(extra.len())
                                            > MAX_SIBLING_ARGS
                                        {
                                            return Some(format!(
                                                "blocked {} arguments: combined command argument count exceeds maximum of {MAX_SIBLING_ARGS}",
                                                ctx.context_label
                                            ));
                                        }
                                        combined.extend(extra.iter().cloned());
                                    }
                                    (first, combined)
                                } else {
                                    (s.as_str(), sibling_args.clone().unwrap_or_default())
                                }
                            };
                            if let Some(denial) = check_exec_against_policy(
                                ctx.policy,
                                exe_raw,
                                cmd_args,
                                s,
                                ctx.context_label,
                            ) {
                                return Some(denial);
                            }
                        } else if is_url_key(&k_lower) {
                            if let Some(denial) = check_url_against_policy(
                                ctx.policy,
                                sibling_method,
                                s,
                                ctx.context_label,
                            ) {
                                return Some(denial);
                            }
                        } else if is_path_key(&k_lower) {
                            if let Some(denial) = check_path_against_policy(
                                ctx.policy,
                                ctx.tool_name,
                                s,
                                ctx.context_label,
                            ) {
                                return Some(denial);
                            }
                        } else if let Some(url_cand) = extract_url_candidate(s) {
                            if let Some(denial) = check_url_against_policy(
                                ctx.policy,
                                sibling_method,
                                url_cand,
                                ctx.context_label,
                            ) {
                                return Some(denial);
                            }
                        }
                    }
                    Value::Array(items) => {
                        if is_exec_key(&k_lower) {
                            if items.len() > MAX_SIBLING_ARGS.saturating_add(1) {
                                return Some(format!(
                                    "blocked {} arguments: exec array length {} exceeds maximum of {MAX_SIBLING_ARGS}",
                                    ctx.context_label,
                                    items.len()
                                ));
                            }
                            if let Some(exe) = items.first().and_then(Value::as_str) {
                                ctx.exec_checks += 1;
                                if ctx.exec_checks > MAX_EXEC_CHECKS_PER_CALL {
                                    return Some(format!(
                                        "blocked {} arguments: execution checks per call exceed maximum of {MAX_EXEC_CHECKS_PER_CALL}",
                                        ctx.context_label
                                    ));
                                }
                                if !std::path::Path::new(exe).is_file()
                                    && !ctx.policy.manifest.execution.allow_inline_shell
                                    && contains_shell_metachars(exe)
                                {
                                    return Some(format!(
                                        "blocked {} command '{exe}': shell chaining/redirection/substitution metacharacters rejected while allow_inline_shell is false",
                                        ctx.context_label
                                    ));
                                }
                                let mut cmd_args: Vec<String> = items[1..]
                                    .iter()
                                    .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                                    .collect();
                                if let Some(ref extra) = sibling_args {
                                    if cmd_args.len().saturating_add(extra.len()) > MAX_SIBLING_ARGS
                                    {
                                        return Some(format!(
                                            "blocked {} arguments: combined command argument count exceeds maximum of {MAX_SIBLING_ARGS}",
                                            ctx.context_label
                                        ));
                                    }
                                    cmd_args.extend(extra.iter().cloned());
                                }
                                if let Some(denial) = check_exec_against_policy(
                                    ctx.policy,
                                    exe,
                                    cmd_args,
                                    exe,
                                    ctx.context_label,
                                ) {
                                    return Some(denial);
                                }
                            }
                            for item in items {
                                if let Some(denial) =
                                    inspect_args_recursive(ctx, item, depth + 1, sibling_method)
                                {
                                    return Some(denial);
                                }
                            }
                        } else if is_path_key(&k_lower) {
                            if ctx.nodes_visited.saturating_add(items.len()) > MAX_INSPECT_NODES {
                                return Some(format!(
                                    "blocked {} arguments: path array length {} exceeds maximum of {MAX_INSPECT_NODES} nodes",
                                    ctx.context_label,
                                    items.len()
                                ));
                            }
                            for item in items {
                                if let Some(s) = item.as_str() {
                                    ctx.nodes_visited += 1;
                                    if ctx.nodes_visited > MAX_INSPECT_NODES {
                                        return Some(format!(
                                            "blocked {} arguments: node count exceeds maximum of {MAX_INSPECT_NODES}",
                                            ctx.context_label
                                        ));
                                    }
                                    if let Some(denial) = check_path_against_policy(
                                        ctx.policy,
                                        ctx.tool_name,
                                        s,
                                        ctx.context_label,
                                    ) {
                                        return Some(denial);
                                    }
                                } else if let Some(denial) =
                                    inspect_args_recursive(ctx, item, depth + 1, sibling_method)
                                {
                                    return Some(denial);
                                }
                            }
                        } else if is_url_key(&k_lower) {
                            if ctx.nodes_visited.saturating_add(items.len()) > MAX_INSPECT_NODES {
                                return Some(format!(
                                    "blocked {} arguments: url array length {} exceeds maximum of {MAX_INSPECT_NODES} nodes",
                                    ctx.context_label,
                                    items.len()
                                ));
                            }
                            for item in items {
                                if let Some(s) = item.as_str() {
                                    ctx.nodes_visited += 1;
                                    if ctx.nodes_visited > MAX_INSPECT_NODES {
                                        return Some(format!(
                                            "blocked {} arguments: node count exceeds maximum of {MAX_INSPECT_NODES}",
                                            ctx.context_label
                                        ));
                                    }
                                    if let Some(denial) = check_url_against_policy(
                                        ctx.policy,
                                        sibling_method,
                                        s,
                                        ctx.context_label,
                                    ) {
                                        return Some(denial);
                                    }
                                } else if let Some(denial) =
                                    inspect_args_recursive(ctx, item, depth + 1, sibling_method)
                                {
                                    return Some(denial);
                                }
                            }
                        } else if let Some(denial) =
                            inspect_args_recursive(ctx, v, depth + 1, sibling_method)
                        {
                            return Some(denial);
                        }
                    }
                    _ => {
                        if let Some(denial) =
                            inspect_args_recursive(ctx, v, depth + 1, sibling_method)
                        {
                            return Some(denial);
                        }
                    }
                }
            }
            None
        }
        Value::Array(items) => {
            if ctx.nodes_visited.saturating_add(items.len()) > MAX_INSPECT_NODES {
                return Some(format!(
                    "blocked {} arguments: array with {} items exceeds maximum of {MAX_INSPECT_NODES} nodes",
                    ctx.context_label,
                    items.len()
                ));
            }
            for item in items {
                if let Some(denial) = inspect_args_recursive(ctx, item, depth + 1, inherited_method)
                {
                    return Some(denial);
                }
            }
            None
        }
        Value::String(s) => {
            if let Some(url_cand) = extract_url_candidate(s) {
                return check_url_against_policy(
                    ctx.policy,
                    inherited_method,
                    url_cand,
                    ctx.context_label,
                );
            }
            None
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

pub(crate) fn clone_secret_bytes(secrets: &[(String, SecretBytes)]) -> Vec<(String, SecretBytes)> {
    secrets
        .iter()
        .map(|(k, v)| (k.clone(), SecretBytes::new(v.as_bytes().to_vec())))
        .collect()
}

fn scrub_bytes_with(secrets: &[(String, SecretBytes)], raw: &[u8]) -> Vec<u8> {
    if secrets.is_empty() {
        return wardline_vault::redact_detected_secrets(raw).0;
    }
    let mut scrubber = StreamingScrubber::from_secret_bytes(clone_secret_bytes(secrets));
    let mut after_vault = scrubber.push_chunk(raw);
    after_vault.extend_from_slice(&scrubber.finish());
    wardline_vault::redact_detected_secrets(&after_vault).0
}

fn scrub_string_with(secrets: &[(String, SecretBytes)], raw: &str) -> String {
    let cleaned = scrub_bytes_with(secrets, raw.as_bytes());
    String::from_utf8_lossy(&cleaned).into_owned()
}

fn scrub_json_value(secrets: &[(String, SecretBytes)], val: Value) -> Result<Value, String> {
    scrub_json_value_bounded(secrets, val, 0)
}

fn scrub_json_value_bounded(
    secrets: &[(String, SecretBytes)],
    val: Value,
    depth: usize,
) -> Result<Value, String> {
    if depth > MAX_RESULT_DEPTH {
        return Err(format!(
            "upstream tool result exceeds maximum JSON nesting depth of {MAX_RESULT_DEPTH}"
        ));
    }
    match val {
        Value::String(s) => Ok(Value::String(scrub_string_with(secrets, &s))),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(scrub_json_value_bounded(secrets, item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = scrub_string_with(secrets, &k);
                let clean_v = scrub_json_value_bounded(secrets, v, depth + 1)?;
                out.insert(clean_k, clean_v);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other),
    }
}
