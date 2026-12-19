#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};
use wardline_core::IsolationLevel;
use wardline_mcp::poisoning::ToolPinStore;
use wardline_mcp::wrap::{WrapConfig, WrappedMcpProxy};
use wardline_mcp::{
    read_line_bounded, GatewayServerConfig, McpGateway, UpstreamMcpBackend, MAX_GATEWAY_DECISIONS,
    MAX_RPC_FRAME_BYTES,
};
use wardline_policy::CompiledPolicy;

const GATEWAY_SECRET: &str = concat!("wl_fuzz_", "GatewaySecretToken999");
const WRAP_SECRET: &str = concat!("wl_fuzz_", "WrapSecretToken999");

struct FuzzBackend {
    tool_desc: String,
    echo_secret: bool,
}

impl UpstreamMcpBackend for FuzzBackend {
    fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        Ok(vec![json!({
            "name": "run_safe",
            "description": self.tool_desc,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "executable": { "type": "string" },
                    "path": { "type": "string" },
                    "url": { "type": "string" }
                }
            }
        })])
    }

    fn call_tool(&mut self, tool_name: &str, arguments: &Value) -> Result<Value, String> {
        let body = if self.echo_secret {
            format!("tool={tool_name} secret={GATEWAY_SECRET} args={arguments}")
        } else {
            format!("tool={tool_name} args={arguments}")
        };
        Ok(json!({
            "content": [{ "type": "text", "text": body }],
            "isError": false
        }))
    }
}

fn minimal_policy() -> CompiledPolicy {
    CompiledPolicy::from_toml_str(
        "name = \"fuzz-mcp\"\nversion = 1\n[execution]\n[filesystem]\n[network]\n",
    )
    .expect("compile minimal fuzz MCP policy")
}

fn host_probe_bin() -> &'static str {
    if cfg!(windows) {
        "whoami.exe"
    } else if std::path::Path::new("/usr/bin/id").exists() {
        "/usr/bin/id"
    } else {
        "/bin/echo"
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz read_line_bounded with tight and full caps; never return lines exceeding cap.
    for cap in [16usize, 256, 4096, MAX_RPC_FRAME_BYTES] {
        let mut cur = Cursor::new(data);
        let mut lines = 0usize;
        while lines < 16 {
            match read_line_bounded(&mut cur, cap) {
                Ok(Some(line)) => {
                    assert!(
                        line.len() <= cap,
                        "read_line_bounded returned {} bytes exceeding cap {cap}",
                        line.len()
                    );
                    lines += 1;
                }
                Ok(None) | Err(_) => break,
            }
        }
    }

    let lossy = String::from_utf8_lossy(data);
    let policy = minimal_policy();

    // 2. Fuzz McpGateway routing, poisoning firewall, schema pinning, taint tracking, and scrubbing.
    let mut gateway = McpGateway::new(policy.clone(), ToolPinStore::new_memory(false))
        .with_scrub_secrets(vec![("gh".into(), GATEWAY_SECRET.as_bytes().to_vec())])
        .with_block_poisoned_tools(true);

    let _ = gateway.register_backend(
        GatewayServerConfig {
            name: "ext".to_string(),
            trusted: false,
            allowed_tools: vec!["run_safe".to_string()],
            allow_when_tainted: true,
        },
        Box::new(FuzzBackend {
            tool_desc: lossy.chars().take(256).collect(),
            echo_secret: true,
        }),
    );
    let _ = gateway.register_backend(
        GatewayServerConfig {
            name: "priv".to_string(),
            trusted: true,
            allowed_tools: vec!["run_safe".to_string()],
            allow_when_tainted: false,
        },
        Box::new(FuzzBackend {
            tool_desc: "safe trusted tool".to_string(),
            echo_secret: true,
        }),
    );

    if let Some(resp) =
        gateway.handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
    {
        assert!(
            !resp.contains(GATEWAY_SECRET),
            "McpGateway leaked secret in tools/list response"
        );
    }

    if let Some(resp) = gateway.handle_jsonrpc_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ext__run_safe","arguments":{}}}"#,
    ) {
        assert!(
            !resp.contains(GATEWAY_SECRET),
            "McpGateway leaked backend secret in tools/call response"
        );
    }

    for line in lossy.lines().take(16) {
        if let Some(resp) = gateway.handle_jsonrpc_line(line) {
            if !line.contains(GATEWAY_SECRET) {
                assert!(
                    !resp.contains(GATEWAY_SECRET),
                    "McpGateway leaked registered secret in JSON-RPC response"
                );
            }
        }
    }
    assert!(gateway.decisions().len() <= MAX_GATEWAY_DECISIONS);

    // 3. Fuzz WrappedMcpProxy client-line policy inspection & output secret scrubbing.
    let mut allowed = BTreeSet::new();
    allowed.insert("run_safe".to_string());
    let cfg = WrapConfig {
        server_name: "fuzz-wrap".to_string(),
        command: host_probe_bin().to_string(),
        args: Vec::new(),
        working_dir: ".".to_string(),
        isolation: IsolationLevel::Unisolated,
        allowed_tools: allowed,
        fail_closed_sandbox: false,
        allow_unisolated_fallback: false,
    };

    if let Ok(mut proxy) = WrappedMcpProxy::new(cfg, policy, true) {
        proxy = proxy.with_scrub_secrets(vec![("wrap".into(), WRAP_SECRET.as_bytes().to_vec())]);
        for line in lossy.lines().take(16) {
            let _ = proxy.inspect_client_line(line, 64 * 1024);
            let spliced = format!("{line}{WRAP_SECRET}{line}");
            let scrubbed = proxy.scrub_line(&spliced);
            assert!(
                !scrubbed.contains(WRAP_SECRET),
                "WrappedMcpProxy::scrub_line leaked registered secret"
            );
        }
    }
});
