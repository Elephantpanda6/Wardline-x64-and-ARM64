#![forbid(unsafe_code)]

use serde_json::{json, Value};

use crate::{CompiledPolicy, PolicyError};

/// Returns the complete JSON Schema (Draft 2020-12) for `wardline.v1.toml` policy manifests.
pub fn generate_policy_schema_json() -> Value {
    let mut props = serde_json::Map::new();
    props.insert("version".into(), json!({ "type": "integer", "const": 1 }));
    props.insert("name".into(), json!({ "type": "string", "minLength": 1 }));
    props.insert(
        "architecture".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "strict_native",
                        "allow_arm64ec",
                        "allow_prism_x64",
                        "allow_emulated_x64",
                        "allow_rosetta_x64"
                    ]
                }
            }
        }),
    );
    props.insert(
        "execution".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "isolation": { "type": "string", "enum": ["unisolated", "L0", "L1", "L1.5", "L2"] },
                "working_dir": { "type": "string" },
                "inherit_env": { "type": "boolean" },
                "allowed_env": { "type": "array", "items": { "type": "string" } },
                "deny_scripts": { "type": "boolean" },
                "deny_lolbins": { "type": "boolean" },
                "allow_binaries": { "type": "array", "items": { "type": "string" } },
                "allow_workspace_binaries": { "type": "boolean" },
                "allow_inline_shell": { "type": "boolean" },
                "timeout_ms": { "type": "integer", "minimum": 1 },
                "max_memory_mb": { "type": "integer", "minimum": 1 },
                "max_processes": { "type": "integer", "minimum": 1 },
                "cpu_rate_percent": { "type": "integer", "minimum": 1, "maximum": 100 },
                "max_output_bytes": { "type": "integer", "minimum": 1 },
                "acg": { "type": "boolean" },
                "cet_shadow_stack": { "type": "boolean" },
                "allow_degraded_linux_l1_without_userns": { "type": "boolean" },
                "l2_image_dir": { "type": "string" },
                "l2_image_pubkey_hex": { "type": "string" },
                "l2_vsock_port": { "type": "integer", "minimum": 1, "maximum": 4294967295u64 }
            }
        }),
    );
    props.insert(
        "filesystem".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "workspace_read": { "type": "array", "items": { "type": "string" } },
                "workspace_write": { "type": "array", "items": { "type": "string" } },
                "denied_prefixes": { "type": "array", "items": { "type": "string" } },
                "workspace_mode": { "type": "string", "enum": ["in_place", "session-copy", "session_copy", "escrow"] }
            }
        }),
    );
    let dest_item = json!({
        "type": "object",
        "required": ["alias", "host"],
        "additionalProperties": false,
        "properties": {
            "alias": { "type": "string" },
            "host": { "type": "string" },
            "methods": { "type": "array", "items": { "type": "string" } },
            "paths": { "type": "array", "items": { "type": "string" } },
            "bind_grant": { "type": "string" },
            "max_bytes_total": { "type": "integer", "minimum": 0 },
            "max_requests": { "type": "integer", "minimum": 1 },
            "trusted_source": { "type": "boolean" },
            "allow_confidential_egress": { "type": "boolean" }
        }
    });
    props.insert(
        "network".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "egress_mode": { "type": "string", "enum": ["blocked", "proxy_only", "direct_allowed"] },
                "allow_ipv6": { "type": "boolean" },
                "allow_private_ips": { "type": "boolean" },
                "allow_metadata_ips": { "type": "boolean" },
                "allowed_destinations": { "type": "array", "items": { "type": "string" } },
                "max_bytes_total": { "type": "integer", "minimum": 1 },
                "max_requests": { "type": "integer", "minimum": 1 },
                "connect_timeout_ms": { "type": "integer", "minimum": 1 },
                "max_timeout_ms": { "type": "integer", "minimum": 1 },
                "destinations": { "type": "array", "items": dest_item }
            }
        }),
    );
    props.insert(
        "credentials".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "allowed_grants": { "type": "array", "items": { "type": "string" } },
                "max_bytes_per_request": { "type": "integer", "minimum": 1 }
            }
        }),
    );
    let require_for_item = json!({
        "type": "object",
        "required": ["action"],
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": ["exec", "http", "fs_write", "fs.write", "fs_delete", "fs.delete"]
            },
            "methods": { "type": "array", "items": { "type": "string" } },
            "hosts": { "type": "array", "items": { "type": "string" } },
            "paths": { "type": "array", "items": { "type": "string" } },
            "binaries": { "type": "array", "items": { "type": "string" } },
            "reason": { "type": "string" }
        }
    });
    props.insert(
        "approvals".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "require_on_write": { "type": "boolean" },
                "require_on_network_post": { "type": "boolean" },
                "default_ttl_secs": { "type": "integer", "minimum": 1 },
                "require_for": { "type": "array", "items": require_for_item }
            }
        }),
    );
    props.insert(
        "audit".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "log_path": { "type": "string" },
                "lock_mode": { "type": "string" },
                "seal_interval_events": { "type": "integer", "minimum": 1 }
            }
        }),
    );
    props.insert(
        "operator_forbid".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "binaries": { "type": "array", "items": { "type": "string" } },
                "hosts": { "type": "array", "items": { "type": "string" } },
                "paths": { "type": "array", "items": { "type": "string" } }
            }
        }),
    );
    props.insert(
        "session".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "setup": { "$ref": "#/$defs/sessionPhase" },
                "run": { "$ref": "#/$defs/sessionPhase" }
            }
        }),
    );
    props.insert(
        "provenance".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "enabled": { "type": "boolean" },
                "taint_external_http": { "type": "boolean" },
                "require_approval_when_tainted": { "type": "boolean" },
                "deny_mutating_when_tainted": { "type": "boolean" },
                "require_approval_on_escrow_commit": { "type": "boolean" }
            }
        }),
    );

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://wardline.dev/schemas/wardline.v1.schema.json",
        "title": "Wardline v1 Policy Manifest",
        "type": "object",
        "required": ["version", "name", "execution"],
        "additionalProperties": false,
        "properties": Value::Object(props),
        "$defs": {
            "sessionPhase": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "egress_mode": { "type": "string", "enum": ["blocked", "proxy_only", "direct_allowed"] },
                    "allowed_destinations": { "type": "array", "items": { "type": "string" } },
                    "allow_binaries": { "type": "array", "items": { "type": "string" } }
                }
            }
        }
    })
}

/// Validates a TOML policy string against BOTH the compiled policy rules and strict unknown-key
/// schema constraints (catching typos like `deny_lolbin = true` fail-closed).
pub fn validate_toml_against_schema(toml_src: &str) -> Result<CompiledPolicy, PolicyError> {
    let raw_val: toml::Value = toml::from_str(toml_src)?;
    let schema = generate_policy_schema_json();
    let Some(root_table) = raw_val.as_table() else {
        return Err(PolicyError::Validation(
            "policy root must be a TOML table".into(),
        ));
    };
    let allowed_top = schema["properties"]
        .as_object()
        .expect("schema top-level properties");
    for (k, v) in root_table {
        let Some(prop_schema) = allowed_top.get(k) else {
            return Err(PolicyError::Validation(format!(
                "unknown top-level policy key '{k}'"
            )));
        };
        if let (Some(sub_table), Some(sub_props)) =
            (v.as_table(), prop_schema["properties"].as_object())
        {
            for (sub_k, sub_v) in sub_table {
                let Some(sub_prop_schema) = sub_props.get(sub_k) else {
                    return Err(PolicyError::Validation(format!(
                        "unknown key '{k}.{sub_k}' not declared in Wardline v1 schema"
                    )));
                };
                // Validate array-of-tables items (e.g. [[network.destinations]], [[approvals.require_for]]).
                if let (Some(arr), Some(item_props)) = (
                    sub_v.as_array(),
                    sub_prop_schema["items"]["properties"].as_object(),
                ) {
                    for (idx, elem) in arr.iter().enumerate() {
                        if let Some(elem_tbl) = elem.as_table() {
                            for item_k in elem_tbl.keys() {
                                if !item_props.contains_key(item_k) {
                                    return Err(PolicyError::Validation(format!(
                                        "unknown key '{k}.{sub_k}[{idx}].{item_k}' not declared in Wardline v1 schema"
                                    )));
                                }
                            }
                        }
                    }
                }
                // Validate $ref nested tables (e.g. [session.setup], [session.run]).
                if let (Some(nested_tbl), Some(ref_str)) =
                    (sub_v.as_table(), sub_prop_schema["$ref"].as_str())
                {
                    if let Some(def_name) = ref_str.strip_prefix("#/$defs/") {
                        if let Some(def_props) = schema["$defs"][def_name]["properties"].as_object()
                        {
                            for nested_k in nested_tbl.keys() {
                                if !def_props.contains_key(nested_k) {
                                    return Err(PolicyError::Validation(format!(
                                        "unknown key '{k}.{sub_k}.{nested_k}' not declared in Wardline v1 schema"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    CompiledPolicy::from_toml_str(toml_src)
}

/// Generates a clean starter `wardline.v1.toml` manifest for common deployment profiles.
pub fn generate_starter_policy(profile: &str) -> Result<String, PolicyError> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "strict" => Ok(r#"version = 1
name = "wardline-strict"

[architecture]
mode = "strict_native"

[operator_forbid]
binaries = ["nc", "ncat", "socat", "curl", "wget"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]

[execution]
isolation = "L1"
working_dir = "."
inherit_env = false
allowed_env = []
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git", "cargo", "rustc"]
allow_workspace_binaries = false
allow_inline_shell = false
timeout_ms = 30000
max_memory_mb = 512
max_processes = 16
cpu_rate_percent = 50
max_output_bytes = 1048576
acg = true
cet_shadow_stack = true

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
denied_prefixes = [".wardline", "/etc/shadow", "C:\\Windows\\System32\\config"]
workspace_mode = "escrow"

[network]
egress_mode = "blocked"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = []

[approvals]
require_on_write = true
require_on_network_post = true
default_ttl_secs = 300

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = false
require_approval_on_escrow_commit = true
"#
        .to_string()),
        "dev" => Ok(r#"version = 1
name = "wardline-dev"

[architecture]
mode = "strict_native"

[operator_forbid]
binaries = ["nc", "ncat", "socat"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = ["/etc/shadow"]

[execution]
isolation = "L1"
working_dir = "."
inherit_env = false
allowed_env = ["LANG", "TERM"]
deny_scripts = true
deny_lolbins = true
allow_binaries = ["git", "cargo", "rustc", "node", "python3"]
allow_workspace_binaries = false
allow_inline_shell = false
timeout_ms = 60000
max_memory_mb = 1024
max_processes = 32
cpu_rate_percent = 75
max_output_bytes = 2097152
acg = true
cet_shadow_stack = true

[filesystem]
workspace_read = ["."]
workspace_write = ["."]
denied_prefixes = [".wardline", ".git/hooks"]
workspace_mode = "escrow"

[network]
egress_mode = "proxy_only"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = ["https://api.github.com/repos/**"]
max_bytes_total = 10485760
max_requests = 100

[approvals]
require_on_write = false
require_on_network_post = true
default_ttl_secs = 300

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = false
require_approval_on_escrow_commit = false
"#
        .to_string()),
        "ci" => Ok(r#"version = 1
name = "wardline-ci"

[architecture]
mode = "strict_native"

[operator_forbid]
binaries = ["nc", "ncat", "socat"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = ["/etc/shadow"]

[execution]
isolation = "L1"
working_dir = "."
inherit_env = false
allowed_env = ["CI"]
deny_scripts = true
deny_lolbins = true
allow_binaries = ["cargo", "rustc", "git"]
allow_workspace_binaries = false
allow_inline_shell = false
timeout_ms = 120000
max_memory_mb = 2048
max_processes = 64
cpu_rate_percent = 80
max_output_bytes = 4194304
acg = true
cet_shadow_stack = true

[filesystem]
workspace_read = ["."]
workspace_write = ["./target", "./out"]
denied_prefixes = [".wardline"]
workspace_mode = "in_place"

[network]
egress_mode = "blocked"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false

[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://crates.io/**", "https://static.crates.io/**"]
allow_binaries = ["cargo"]

[session.run]
egress_mode = "blocked"
allowed_destinations = []
allow_binaries = ["cargo", "rustc"]

[approvals]
require_on_write = false
require_on_network_post = true
default_ttl_secs = 300

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = true
require_approval_on_escrow_commit = true
"#
        .to_string()),
        "airgapped" => Ok(r#"version = 1
name = "wardline-airgapped"

[architecture]
mode = "strict_native"

[operator_forbid]
binaries = ["curl", "wget", "nc", "ncat", "socat", "ssh", "scp"]
hosts = ["*"]
paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]

[execution]
isolation = "L1"
working_dir = "."
inherit_env = false
allowed_env = []
deny_scripts = true
deny_lolbins = true
allow_binaries = ["rustc"]
allow_workspace_binaries = false
allow_inline_shell = false
timeout_ms = 30000
max_memory_mb = 512
max_processes = 8
cpu_rate_percent = 50
max_output_bytes = 1048576
acg = true
cet_shadow_stack = true

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
denied_prefixes = [".wardline"]
workspace_mode = "escrow"

[network]
egress_mode = "blocked"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = []

[approvals]
require_on_write = true
require_on_network_post = true
default_ttl_secs = 120

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = true
require_approval_on_escrow_commit = true
"#
        .to_string()),
        other => Err(PolicyError::Validation(format!(
            "unknown policy profile '{other}' (expected: strict, dev, ci, airgapped)"
        ))),
    }
}
