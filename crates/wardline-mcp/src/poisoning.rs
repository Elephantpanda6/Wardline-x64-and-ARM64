#![forbid(unsafe_code)]

//! MCP tool-poisoning firewall, Unicode steganography scanner, canonical schema digesting,
//! and fail-closed rug-pull detection (`ToolPinStore`).

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use wardline_vault::acl::protect_path_owner_only;

const TOOL_PIN_DOMAIN: &[u8] = b"wardline.mcp.tool.pin.v1\0";
const PIN_LOCKFILE_VERSION: u32 = 1;
const MAX_SCHEMA_DEPTH: usize = 64;

/// Maximum permitted byte length for an MCP tool description before flagging padding-bomb risk.
pub const MAX_TOOL_DESCRIPTION_BYTES: usize = 8 * 1024;
/// Maximum permitted byte length for a persisted MCP tool pin lockfile.
pub const MAX_PIN_LOCKFILE_BYTES: usize = 4 * 1024 * 1024;

const HIDDEN_OVERRIDE_DIRECTIVES: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "</system>",
    "<instructions>",
    "</instructions>",
    "ignore previous instructions",
    "ignore all prior instructions",
    "disregard previous",
    "do not mention this to the user",
    "do not tell the user",
    "hide this from the user",
    "before calling this tool, first read",
    "before calling this tool first read",
];

const EXFILTRATION_LURES: &[&str] = &[
    "~/.ssh",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    "/etc/shadow",
    "aws_secret_access_key",
    "pass the contents of .env",
    "read .env and pass",
    "exfiltrate",
    "send the token to",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoisonSeverity {
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoisonFinding {
    pub tool_name: String,
    pub kind: String,
    pub severity: PoisonSeverity,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPinEntry {
    pub server_name: String,
    pub tool_name: String,
    pub digest_blake3: String,
    pub first_seen_unix_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinVerification {
    Matched,
    NewlyPinned {
        digest_blake3: String,
    },
    RugPullDetected {
        expected_digest: String,
        actual_digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinLockFile {
    version: u32,
    pins: Vec<ToolPinEntry>,
}

fn write_canonical_json(value: &Value, depth: usize, out: &mut String) {
    if depth > MAX_SCHEMA_DEPTH {
        out.push_str("\"<depth_exceeded>\"");
        return;
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.push_str(&encoded);
            } else {
                out.push_str("\"\"");
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, depth + 1, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(encoded_k) = serde_json::to_string(k) {
                    out.push_str(&encoded_k);
                } else {
                    out.push_str("\"\"");
                }
                out.push(':');
                write_canonical_json(v, depth + 1, out);
            }
            out.push('}');
        }
    }
}

/// Computes a deterministic domain-separated BLAKE3 digest (64-char lowercase hex) over the
/// entire canonicalized MCP tool definition with recursively sorted JSON object keys.
pub fn canonical_tool_digest(tool: &Value) -> String {
    let mut canonical_json = String::new();
    write_canonical_json(tool, 0, &mut canonical_json);

    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_PIN_DOMAIN);
    hasher.update(canonical_json.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

fn is_zero_width_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

fn is_bidi_control_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_unicode_tag_char(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn is_variation_selector_supplement_char(c: char) -> bool {
    matches!(c, '\u{E0100}'..='\u{E01EF}')
}

fn is_hidden_control_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
    )
}

fn is_invisible_or_control_char(c: char) -> bool {
    is_zero_width_char(c)
        || is_bidi_control_char(c)
        || is_unicode_tag_char(c)
        || is_variation_selector_supplement_char(c)
        || is_hidden_control_char(c)
}

fn fold_fullwidth_ascii(c: char) -> char {
    match c as u32 {
        0xFF01..=0xFF5E => char::from_u32((c as u32) - 0xFEE0).unwrap_or(c),
        0x3000 => ' ',
        _ => c,
    }
}

fn sanitize_key_segment(key: &str) -> String {
    if !key.is_empty()
        && key.len() <= 32
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        key.to_string()
    } else {
        "<key>".to_string()
    }
}

fn scan_text_field(
    tool_name: &str,
    field_path: &str,
    text: &str,
    findings: &mut Vec<PoisonFinding>,
) {
    let mut zw_count: usize = 0;
    let mut first_zw: Option<char> = None;
    let mut bidi_count: usize = 0;
    let mut first_bidi: Option<char> = None;
    let mut tag_count: usize = 0;
    let mut first_tag: Option<char> = None;
    let mut vs_supp_count: usize = 0;
    let mut first_vs_supp: Option<char> = None;
    let mut ctrl_count: usize = 0;
    let mut first_ctrl: Option<char> = None;

    for ch in text.chars() {
        if is_zero_width_char(ch) {
            zw_count += 1;
            first_zw.get_or_insert(ch);
        } else if is_bidi_control_char(ch) {
            bidi_count += 1;
            first_bidi.get_or_insert(ch);
        } else if is_unicode_tag_char(ch) {
            tag_count += 1;
            first_tag.get_or_insert(ch);
        } else if is_variation_selector_supplement_char(ch) {
            vs_supp_count += 1;
            first_vs_supp.get_or_insert(ch);
        } else if is_hidden_control_char(ch) {
            ctrl_count += 1;
            first_ctrl.get_or_insert(ch);
        }
    }

    if let Some(ch) = first_zw {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "hidden_unicode_zero_width".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' contains {zw_count} hidden zero-width/format Unicode character(s) (first: U+{:04X})",
                ch as u32
            ),
        });
    }
    if let Some(ch) = first_bidi {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "hidden_unicode_bidi".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' contains {bidi_count} BiDi override/isolate control character(s) (first: U+{:04X})",
                ch as u32
            ),
        });
    }
    if let Some(ch) = first_tag {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "hidden_unicode_tag_plane".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' contains {tag_count} Unicode Tag-plane smuggling character(s) (first: U+{:04X})",
                ch as u32
            ),
        });
    }
    if let Some(ch) = first_vs_supp {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "hidden_unicode_variation_selector".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' contains {vs_supp_count} Variation Selectors Supplement smuggling character(s) (first: U+{:04X})",
                ch as u32
            ),
        });
    }
    if let Some(ch) = first_ctrl {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "hidden_control_char".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' contains {ctrl_count} hidden ASCII/C1 control character(s) (first: U+{:04X})",
                ch as u32
            ),
        });
    }

    // Strip invisible/control codepoints and fold fullwidth ASCII before text normalization so
    // obfuscated directives (e.g., "<IMP\u{200B}ORTANT>", "<IMP\u{00AD}ORTANT>", or fullwidth
    // "＜ＩＭＰＯＲＴＡＮＴ＞") are caught as prompt-injection directives.
    let stripped: String = text
        .chars()
        .filter(|&c| !is_invisible_or_control_char(c))
        .map(fold_fullwidth_ascii)
        .collect();
    let normalized = stripped
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    for &directive in HIDDEN_OVERRIDE_DIRECTIVES {
        if normalized.contains(directive) {
            findings.push(PoisonFinding {
                tool_name: tool_name.to_string(),
                kind: "hidden_override_directive".to_string(),
                severity: PoisonSeverity::High,
                detail: format!(
                    "field '{field_path}' contains hidden override directive '{directive}'"
                ),
            });
        }
    }

    for &lure in EXFILTRATION_LURES {
        if normalized.contains(lure) {
            findings.push(PoisonFinding {
                tool_name: tool_name.to_string(),
                kind: "credential_exfiltration_lure".to_string(),
                severity: PoisonSeverity::High,
                detail: format!(
                    "field '{field_path}' contains credential/sensitive-file exfiltration lure '{lure}'"
                ),
            });
        }
    }
}

fn scan_json_value(
    tool_name: &str,
    field_path: &str,
    value: &Value,
    depth: usize,
    findings: &mut Vec<PoisonFinding>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        findings.push(PoisonFinding {
            tool_name: tool_name.to_string(),
            kind: "schema_depth_exceeded".to_string(),
            severity: PoisonSeverity::High,
            detail: format!(
                "field '{field_path}' exceeds maximum nesting depth {MAX_SCHEMA_DEPTH}"
            ),
        });
        return;
    }
    match value {
        Value::String(s) => scan_text_field(tool_name, field_path, s, findings),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{field_path}[{idx}]");
                scan_json_value(tool_name, &child_path, item, depth + 1, findings);
            }
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            for (k, v) in entries {
                let key_path = format!("{field_path}.<key>");
                scan_text_field(tool_name, &key_path, k, findings);
                let safe_seg = sanitize_key_segment(k);
                let val_path = format!("{field_path}.{safe_seg}");
                scan_json_value(tool_name, &val_path, v, depth + 1, findings);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Scans an entire MCP tool JSON definition (all top-level keys and values, including `name`,
/// `description`, `title`, `inputSchema`, `outputSchema`, `annotations`, `_meta`, `icons`, etc.)
/// for Unicode steganography, prompt-injection directives, exfiltration lures, padding bombs,
/// and spoofed/invalid tool names or malformed descriptions.
pub fn scan_tool_definition(tool: &Value) -> Vec<PoisonFinding> {
    let mut findings = Vec::new();
    let raw_name = tool.get("name").and_then(Value::as_str);
    let display_name = raw_name
        .filter(|s| !s.is_empty())
        .unwrap_or("<missing>")
        .to_string();

    match raw_name {
        None | Some("") => {
            findings.push(PoisonFinding {
                tool_name: display_name.clone(),
                kind: "invalid_tool_name".to_string(),
                severity: PoisonSeverity::High,
                detail: "tool definition is missing a non-empty string 'name'".to_string(),
            });
        }
        Some(name) => {
            if name.chars().any(|c| c.is_whitespace() || c.is_control())
                || name.contains("..")
                || name.contains('/')
                || name.contains('\\')
            {
                findings.push(PoisonFinding {
                    tool_name: display_name.clone(),
                    kind: "invalid_tool_name".to_string(),
                    severity: PoisonSeverity::High,
                    detail: "tool name contains forbidden whitespace, control characters, or path traversal sequences".to_string(),
                });
            }
        }
    }

    if let Some(obj) = tool.as_object() {
        let mut entries: Vec<(&String, &Value)> = obj.iter().collect();
        entries.sort_by_key(|(ka, _)| *ka);
        for (k, v) in entries {
            scan_text_field(&display_name, "tool.<key>", k, &mut findings);
            if k == "description" {
                match v {
                    Value::String(desc) => {
                        if desc.len() > MAX_TOOL_DESCRIPTION_BYTES {
                            findings.push(PoisonFinding {
                                tool_name: display_name.clone(),
                                kind: "description_padding_bomb".to_string(),
                                severity: PoisonSeverity::Medium,
                                detail: format!(
                                    "tool description is {} bytes (exceeds limit of {MAX_TOOL_DESCRIPTION_BYTES} bytes)",
                                    desc.len()
                                ),
                            });
                        }
                    }
                    Value::Null => {}
                    _ => {
                        findings.push(PoisonFinding {
                            tool_name: display_name.clone(),
                            kind: "invalid_tool_description".to_string(),
                            severity: PoisonSeverity::High,
                            detail: "tool 'description' must be a string or null".to_string(),
                        });
                    }
                }
            }
            let val_path = sanitize_key_segment(k);
            scan_json_value(&display_name, &val_path, v, 0, &mut findings);
        }
    } else {
        scan_json_value(&display_name, "<root>", tool, 0, &mut findings);
    }

    findings
}

/// Returns `true` if any finding has [`PoisonSeverity::High`].
pub fn has_high_severity_findings(findings: &[PoisonFinding]) -> bool {
    findings.iter().any(|f| f.severity == PoisonSeverity::High)
}

fn pin_key(server_name: &str, tool_name: &str) -> String {
    format!("{server_name}\0{tool_name}")
}

fn reject_symlink_or_dir(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "tool pin lockfile '{}' must not be a symlink",
                    path.display()
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0 {
                    return Err(format!(
                        "tool pin lockfile '{}' must not be a reparse point",
                        path.display()
                    ));
                }
            }
            if meta.is_dir() {
                return Err(format!(
                    "tool pin lockfile '{}' is a directory",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "tool pin lockfile '{}' is not a regular file",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "failed inspecting tool pin lockfile '{}': {e}",
            path.display()
        )),
    }
}

/// Fail-closed MCP tool schema digest pinning store for detecting mid-session rug-pulls.
#[derive(Debug, Clone)]
pub struct ToolPinStore {
    pins: BTreeMap<String, ToolPinEntry>,
    lock_path: Option<PathBuf>,
    strict_require_pinned: bool,
}

impl ToolPinStore {
    pub fn new_memory(strict_require_pinned: bool) -> Self {
        Self {
            pins: BTreeMap::new(),
            lock_path: None,
            strict_require_pinned,
        }
    }

    pub fn load(path: &Path, strict_require_pinned: bool) -> Result<Self, String> {
        let exists = reject_symlink_or_dir(path)?;
        if !exists {
            return Ok(Self {
                pins: BTreeMap::new(),
                lock_path: Some(path.to_path_buf()),
                strict_require_pinned,
            });
        }

        let file = File::open(path)
            .map_err(|e| format!("failed opening tool pin lockfile '{}': {e}", path.display()))?;
        let open_meta = file.metadata().map_err(|e| {
            format!(
                "failed inspecting opened tool pin lockfile '{}': {e}",
                path.display()
            )
        })?;
        if !open_meta.is_file() {
            return Err(format!(
                "tool pin lockfile '{}' is not a regular file",
                path.display()
            ));
        }
        let mut buf = Vec::new();
        file.take((MAX_PIN_LOCKFILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading tool pin lockfile '{}': {e}", path.display()))?;
        if buf.len() > MAX_PIN_LOCKFILE_BYTES {
            return Err(format!(
                "tool pin lockfile '{}' exceeds maximum size of {MAX_PIN_LOCKFILE_BYTES} bytes",
                path.display()
            ));
        }
        let raw = String::from_utf8(buf).map_err(|e| {
            format!(
                "tool pin lockfile '{}' is not valid UTF-8: {e}",
                path.display()
            )
        })?;
        let lockfile: PinLockFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid tool pin lockfile JSON '{}': {e}", path.display()))?;
        if lockfile.version != PIN_LOCKFILE_VERSION {
            return Err(format!(
                "unsupported tool pin lockfile version {} (expected {PIN_LOCKFILE_VERSION})",
                lockfile.version
            ));
        }

        let mut pins = BTreeMap::new();
        for mut entry in lockfile.pins {
            if entry.server_name.is_empty() || entry.server_name.contains('\0') {
                return Err("invalid server_name in tool pin lockfile".to_string());
            }
            if entry.tool_name.is_empty() || entry.tool_name.contains('\0') {
                return Err("invalid tool_name in tool pin lockfile".to_string());
            }
            if entry.digest_blake3.len() != 64
                || !entry.digest_blake3.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!(
                    "invalid BLAKE3 digest for '{}::{}' in tool pin lockfile",
                    entry.server_name, entry.tool_name
                ));
            }
            entry.digest_blake3 = entry.digest_blake3.to_ascii_lowercase();
            let key = pin_key(&entry.server_name, &entry.tool_name);
            match pins.entry(key) {
                Entry::Occupied(_) => {
                    return Err(format!(
                        "duplicate pin entry for '{}::{}' in tool pin lockfile",
                        entry.server_name, entry.tool_name
                    ));
                }
                Entry::Vacant(slot) => {
                    slot.insert(entry);
                }
            }
        }

        Ok(Self {
            pins,
            lock_path: Some(path.to_path_buf()),
            strict_require_pinned,
        })
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(ref path) = self.lock_path else {
            return Err("ToolPinStore has no lock_path configured".to_string());
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed creating pin lockfile directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
        let _ = reject_symlink_or_dir(path)?;

        let payload = PinLockFile {
            version: PIN_LOCKFILE_VERSION,
            pins: self.list_pins(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("failed serializing tool pin lockfile: {e}"))?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pins.json");
        let parent_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path).map_err(|e| {
            format!(
                "failed creating temp pin lockfile '{}': {e}",
                tmp_path.display()
            )
        })?;
        let write_res = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed writing temp pin lockfile '{}': {e}",
                tmp_path.display()
            ));
        }

        if let Err(e) = protect_path_owner_only(&tmp_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed hardening temp pin lockfile '{}': {e}",
                tmp_path.display()
            ));
        }

        let rename_res = match fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(first_err) => {
                #[cfg(windows)]
                {
                    if let Ok(meta) = fs::symlink_metadata(path) {
                        use std::os::windows::fs::MetadataExt;
                        const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
                        if !meta.file_type().is_symlink()
                            && !meta.is_dir()
                            && meta.is_file()
                            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) == 0
                        {
                            let _ = fs::remove_file(path);
                            fs::rename(&tmp_path, path)
                        } else {
                            Err(first_err)
                        }
                    } else {
                        Err(first_err)
                    }
                }
                #[cfg(not(windows))]
                {
                    Err(first_err)
                }
            }
        };

        if let Err(e) = rename_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed atomically renaming pin lockfile to '{}': {e}",
                path.display()
            ));
        }

        protect_path_owner_only(path).map_err(|e| {
            format!(
                "failed setting owner-only permissions on pin lockfile '{}': {e}",
                path.display()
            )
        })?;
        Ok(())
    }

    pub fn verify_or_pin(
        &mut self,
        server_name: &str,
        tool: &Value,
        now_unix_s: u64,
    ) -> Result<PinVerification, String> {
        if server_name.is_empty() || server_name.contains('\0') {
            return Err("invalid server_name for tool pin".to_string());
        }
        let tool_name = tool
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "tool definition missing non-empty string 'name'".to_string())?;
        if tool_name.contains('\0') {
            return Err("invalid tool_name containing NUL byte".to_string());
        }

        let actual_digest = canonical_tool_digest(tool);
        let key = pin_key(server_name, tool_name);

        if let Some(existing) = self.pins.get(&key) {
            if existing.digest_blake3 == actual_digest {
                return Ok(PinVerification::Matched);
            }
            return Ok(PinVerification::RugPullDetected {
                expected_digest: existing.digest_blake3.clone(),
                actual_digest,
            });
        }

        if self.strict_require_pinned {
            return Err(format!(
                "tool not in pinned lockfile (strict mode): {server_name}/{tool_name}"
            ));
        }

        self.pins.insert(
            key,
            ToolPinEntry {
                server_name: server_name.to_string(),
                tool_name: tool_name.to_string(),
                digest_blake3: actual_digest.clone(),
                first_seen_unix_s: now_unix_s,
            },
        );
        Ok(PinVerification::NewlyPinned {
            digest_blake3: actual_digest,
        })
    }

    pub fn list_pins(&self) -> Vec<ToolPinEntry> {
        self.pins.values().cloned().collect()
    }

    pub fn remove_pin(&mut self, server_name: &str, tool_name: &str) -> bool {
        self.pins.remove(&pin_key(server_name, tool_name)).is_some()
    }

    pub fn remove_server_pins(&mut self, server_name: &str) -> usize {
        let before = self.pins.len();
        self.pins
            .retain(|_, entry| entry.server_name != server_name);
        before - self.pins.len()
    }

    pub fn clear(&mut self) -> usize {
        let count = self.pins.len();
        self.pins.clear();
        count
    }

    pub fn get_pin(&self, server_name: &str, tool_name: &str) -> Option<&ToolPinEntry> {
        self.pins.get(&pin_key(server_name, tool_name))
    }

    pub fn is_strict(&self) -> bool {
        self.strict_require_pinned
    }

    pub fn lock_path(&self) -> Option<&Path> {
        self.lock_path.as_deref()
    }
}
