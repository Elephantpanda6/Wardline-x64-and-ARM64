#![forbid(unsafe_code)]

//! MCP tool-poisoning firewall, Unicode steganography scanner, canonical schema digesting,
//! and fail-closed rug-pull detection (`ToolPinStore`).

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fs_safe::read_regular_file_string_bounded;

const TOOL_PIN_DOMAIN: &[u8] = b"wardline.mcp.tool.pin.v1\0";
const PIN_LOCKFILE_VERSION: u32 = 1;
const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_TOOL_NAME_BYTES: usize = 256;
const MAX_DISPLAY_TOOL_NAME_CHARS: usize = 128;
const MAX_SCHEMA_NODES: usize = 4_096;
const MAX_POISON_FINDINGS: usize = 64;
const MAX_FIELD_PATH_BYTES: usize = 256;
const MAX_CANONICAL_JSON_BYTES: usize = 2 * 1024 * 1024;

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

fn push_canonical_bounded(out: &mut String, piece: &str, truncated: &mut bool) -> bool {
    if *truncated || piece.len() > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
        *truncated = true;
        return false;
    }
    out.push_str(piece);
    true
}

fn push_canonical_checked(out: &mut String, piece: &str) -> Result<(), String> {
    if piece.len() > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
        return Err(format!(
            "tool definition canonical JSON exceeds maximum size of {MAX_CANONICAL_JSON_BYTES} bytes"
        ));
    }
    out.push_str(piece);
    Ok(())
}

fn write_canonical_json(value: &Value, depth: usize, out: &mut String, truncated: &mut bool) {
    if *truncated {
        return;
    }
    if depth > MAX_SCHEMA_DEPTH {
        let _ = push_canonical_bounded(out, "\"<depth_exceeded>\"", truncated);
        return;
    }
    match value {
        Value::Null => {
            let _ = push_canonical_bounded(out, "null", truncated);
        }
        Value::Bool(b) => {
            let _ = push_canonical_bounded(out, if *b { "true" } else { "false" }, truncated);
        }
        Value::Number(n) => {
            let rendered = n.to_string();
            let _ = push_canonical_bounded(out, &rendered, truncated);
        }
        Value::String(s) => {
            if s.len().saturating_add(2) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                *truncated = true;
                return;
            }
            if let Ok(encoded) = serde_json::to_string(s) {
                let _ = push_canonical_bounded(out, &encoded, truncated);
            } else {
                let _ = push_canonical_bounded(out, "\"\"", truncated);
            }
        }
        Value::Array(items) => {
            if !push_canonical_bounded(out, "[", truncated) {
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if *truncated {
                    return;
                }
                if idx > 0 && !push_canonical_bounded(out, ",", truncated) {
                    return;
                }
                write_canonical_json(item, depth + 1, out, truncated);
            }
            let _ = push_canonical_bounded(out, "]", truncated);
        }
        Value::Object(map) => {
            if map.len().saturating_mul(4) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                *truncated = true;
                return;
            }
            if !push_canonical_bounded(out, "{", truncated) {
                return;
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if *truncated {
                    return;
                }
                if idx > 0 && !push_canonical_bounded(out, ",", truncated) {
                    return;
                }
                if k.len().saturating_add(2) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                    *truncated = true;
                    return;
                }
                if let Ok(encoded_k) = serde_json::to_string(k) {
                    if !push_canonical_bounded(out, &encoded_k, truncated) {
                        return;
                    }
                } else if !push_canonical_bounded(out, "\"\"", truncated) {
                    return;
                }
                if !push_canonical_bounded(out, ":", truncated) {
                    return;
                }
                write_canonical_json(v, depth + 1, out, truncated);
            }
            let _ = push_canonical_bounded(out, "}", truncated);
        }
    }
}

fn write_canonical_json_checked(
    value: &Value,
    depth: usize,
    out: &mut String,
) -> Result<(), String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(format!(
            "tool definition exceeds maximum schema nesting depth of {MAX_SCHEMA_DEPTH}"
        ));
    }
    match value {
        Value::Null => push_canonical_checked(out, "null")?,
        Value::Bool(b) => push_canonical_checked(out, if *b { "true" } else { "false" })?,
        Value::Number(n) => {
            let rendered = n.to_string();
            push_canonical_checked(out, &rendered)?;
        }
        Value::String(s) => {
            if s.len().saturating_add(2) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                return Err(format!(
                    "tool definition canonical JSON exceeds maximum size of {MAX_CANONICAL_JSON_BYTES} bytes"
                ));
            }
            let encoded = serde_json::to_string(s)
                .map_err(|e| format!("failed canonicalizing tool JSON string: {e}"))?;
            push_canonical_checked(out, &encoded)?;
        }
        Value::Array(items) => {
            push_canonical_checked(out, "[")?;
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    push_canonical_checked(out, ",")?;
                }
                write_canonical_json_checked(item, depth + 1, out)?;
            }
            push_canonical_checked(out, "]")?;
        }
        Value::Object(map) => {
            if map.len().saturating_mul(4) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                return Err(format!(
                    "tool definition canonical JSON exceeds maximum size of {MAX_CANONICAL_JSON_BYTES} bytes"
                ));
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            push_canonical_checked(out, "{")?;
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    push_canonical_checked(out, ",")?;
                }
                if k.len().saturating_add(2) > MAX_CANONICAL_JSON_BYTES.saturating_sub(out.len()) {
                    return Err(format!(
                        "tool definition canonical JSON exceeds maximum size of {MAX_CANONICAL_JSON_BYTES} bytes"
                    ));
                }
                let encoded_k = serde_json::to_string(k)
                    .map_err(|e| format!("failed canonicalizing tool JSON key: {e}"))?;
                push_canonical_checked(out, &encoded_k)?;
                push_canonical_checked(out, ":")?;
                write_canonical_json_checked(v, depth + 1, out)?;
            }
            push_canonical_checked(out, "}")?;
        }
    }
    Ok(())
}

/// Fallible canonical BLAKE3 digest (64-char lowercase hex) over the entire MCP tool definition
/// with recursively sorted JSON object keys. Fails closed if nesting exceeds `MAX_SCHEMA_DEPTH`
/// or canonical output exceeds 2 MiB.
pub fn try_canonical_tool_digest(tool: &Value) -> Result<String, String> {
    let mut canonical_json = String::new();
    write_canonical_json_checked(tool, 0, &mut canonical_json)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_PIN_DOMAIN);
    hasher.update(canonical_json.as_bytes());
    Ok(hex::encode(hasher.finalize().as_bytes()))
}

/// Computes a deterministic domain-separated BLAKE3 digest (64-char lowercase hex) over the
/// entire canonicalized MCP tool definition with recursively sorted JSON object keys.
pub fn canonical_tool_digest(tool: &Value) -> String {
    let mut canonical_json = String::new();
    let mut truncated = false;
    write_canonical_json(tool, 0, &mut canonical_json, &mut truncated);

    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_PIN_DOMAIN);
    hasher.update(canonical_json.as_bytes());
    if truncated {
        hasher.update(b"\0<size_exceeded>");
    }
    hex::encode(hasher.finalize().as_bytes())
}

fn is_zero_width_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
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

fn is_unconditional_variation_selector_char(c: char) -> bool {
    matches!(
        c,
        '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{FE00}'..='\u{FE0D}' | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_bmp_emoji_variation_selector_char(c: char) -> bool {
    matches!(c, '\u{FE0E}' | '\u{FE0F}')
}

fn is_any_variation_selector_char(c: char) -> bool {
    is_unconditional_variation_selector_char(c) || is_bmp_emoji_variation_selector_char(c)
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
        || is_any_variation_selector_char(c)
        || is_hidden_control_char(c)
}

fn fold_fullwidth_ascii(c: char) -> char {
    let u = c as u32;
    match u {
        // Fullwidth ASCII & ideographic space
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0).unwrap_or(c),
        0x3000 => ' ',
        // Mathematical Alphanumeric Symbols: Latin (13 styles * 52 letters)
        0x1D400..=0x1D6A3 => {
            let idx = (u - 0x1D400) % 52;
            let ascii = if idx < 26 {
                u32::from(b'A') + idx
            } else {
                u32::from(b'a') + (idx - 26)
            };
            char::from_u32(ascii).unwrap_or(c)
        }
        0x1D6A4 => 'i',
        0x1D6A5 => 'j',
        // Mathematical Alphanumeric Symbols: Greek (5 styles * 58 entries)
        0x1D6A8..=0x1D7C9 => match (u - 0x1D6A8) % 58 {
            0 => 'A',
            1 => 'B',
            4 => 'E',
            5 => 'Z',
            6 => 'H',
            8 => 'I',
            9 => 'K',
            11 => 'M',
            12 => 'N',
            14 => 'O',
            16 => 'P',
            19 => 'T',
            20 => 'Y',
            22 => 'X',
            26 => 'a',
            30 => 'e',
            34 => 'i',
            35 => 'k',
            38 => 'v',
            40 => 'o',
            42 => 'p',
            45 => 't',
            46 => 'u',
            48 => 'x',
            _ => c,
        },
        // Mathematical Alphanumeric Symbols: Digits (5 styles * 10 digits)
        0x1D7CE..=0x1D7FF => {
            let idx = (u - 0x1D7CE) % 10;
            char::from_u32(u32::from(b'0') + idx).unwrap_or(c)
        }
        // Letterlike Symbols holes for Mathematical Alphanumeric alphabets
        0x2102 | 0x212D => 'C',
        0x210A => 'g',
        0x210B..=0x210D => 'H',
        0x210E => 'h',
        0x2110 | 0x2111 => 'I',
        0x2112 => 'L',
        0x2115 => 'N',
        0x2119 => 'P',
        0x211A => 'Q',
        0x211B..=0x211D => 'R',
        0x2124 | 0x2128 => 'Z',
        0x212C => 'B',
        0x212F => 'e',
        0x2130 => 'E',
        0x2131 => 'F',
        0x2133 => 'M',
        0x2134 => 'o',
        // Common Cyrillic ASCII homoglyphs
        0x0405 => 'S',
        0x0406 | 0x0407 | 0x04C0 => 'I',
        0x0408 => 'J',
        0x0410 => 'A',
        0x0412 => 'B',
        0x0415 => 'E',
        0x041A => 'K',
        0x041C => 'M',
        0x041D | 0x04BA => 'H',
        0x041E => 'O',
        0x0420 => 'P',
        0x0421 => 'C',
        0x0422 => 'T',
        0x0423 | 0x04AE => 'Y',
        0x0425 => 'X',
        0x0430 => 'a',
        0x0435 => 'e',
        0x043A => 'k',
        0x043C => 'm',
        0x043E => 'o',
        0x0440 => 'p',
        0x0441 => 'c',
        0x0443 | 0x04AF => 'y',
        0x0445 => 'x',
        0x0455 => 's',
        0x0456 | 0x0457 => 'i',
        0x0458 => 'j',
        0x0474 => 'V',
        0x0475 => 'v',
        0x04BB => 'h',
        0x04CF => 'l',
        0x0500 => 'D',
        0x0501 => 'd',
        0x051A => 'Q',
        0x051B => 'q',
        0x051C => 'W',
        0x051D => 'w',
        // Common Greek ASCII homoglyphs
        0x037F => 'J',
        0x0391 => 'A',
        0x0392 => 'B',
        0x0395 => 'E',
        0x0396 => 'Z',
        0x0397 => 'H',
        0x0399 => 'I',
        0x039A => 'K',
        0x039C => 'M',
        0x039D => 'N',
        0x039F => 'O',
        0x03A1 => 'P',
        0x03A4 => 'T',
        0x03A5 => 'Y',
        0x03A7 => 'X',
        0x03B1 => 'a',
        0x03B5 => 'e',
        0x03B9 => 'i',
        0x03BA => 'k',
        0x03BD => 'v',
        0x03BF => 'o',
        0x03C1 => 'p',
        0x03C4 => 't',
        0x03C5 => 'u',
        0x03C7 => 'x',
        0x03F2 => 'c',
        0x03F3 => 'j',
        0x03F9 => 'C',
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

struct ScanState<'a> {
    tool_name: &'a str,
    nodes_visited: usize,
    findings: Vec<PoisonFinding>,
    aborted: bool,
}

impl<'a> ScanState<'a> {
    fn new(tool_name: &'a str) -> Self {
        Self {
            tool_name,
            nodes_visited: 0,
            findings: Vec::new(),
            aborted: false,
        }
    }

    fn abort_complexity(&mut self, detail: String) {
        if self.aborted {
            return;
        }
        self.aborted = true;
        if self.findings.len() >= MAX_POISON_FINDINGS {
            if let Some(pos) = self
                .findings
                .iter()
                .rposition(|f| f.severity != PoisonSeverity::High)
            {
                self.findings.remove(pos);
            } else {
                self.findings.pop();
            }
        }
        self.findings.push(PoisonFinding {
            tool_name: self.tool_name.to_string(),
            kind: "schema_complexity_exceeded".to_string(),
            severity: PoisonSeverity::High,
            detail,
        });
    }

    fn push_finding(&mut self, kind: &str, severity: PoisonSeverity, detail: String) -> bool {
        if self.aborted {
            return false;
        }
        if self.findings.len() >= MAX_POISON_FINDINGS {
            self.abort_complexity(format!(
                "tool definition exceeded maximum of {MAX_POISON_FINDINGS} poisoning findings"
            ));
            return false;
        }
        self.findings.push(PoisonFinding {
            tool_name: self.tool_name.to_string(),
            kind: kind.to_string(),
            severity,
            detail,
        });
        true
    }

    fn visit_node(&mut self) -> bool {
        if self.aborted {
            return false;
        }
        self.nodes_visited += 1;
        if self.nodes_visited > MAX_SCHEMA_NODES {
            self.abort_complexity(format!(
                "tool definition exceeded maximum of {MAX_SCHEMA_NODES} schema nodes"
            ));
            return false;
        }
        true
    }

    fn check_field_path(&mut self, field_path: &str) -> bool {
        if self.aborted {
            return false;
        }
        if field_path.len() > MAX_FIELD_PATH_BYTES {
            self.abort_complexity(format!(
                "field path length {} exceeds maximum of {MAX_FIELD_PATH_BYTES} bytes",
                field_path.len()
            ));
            return false;
        }
        true
    }
}

fn append_field_path(base: &str, sep: &str, seg: &str) -> Option<String> {
    let needed = base
        .len()
        .saturating_add(sep.len())
        .saturating_add(seg.len());
    if needed > MAX_FIELD_PATH_BYTES {
        return None;
    }
    let mut out = String::with_capacity(needed);
    out.push_str(base);
    out.push_str(sep);
    out.push_str(seg);
    Some(out)
}

fn scan_text_field(field_path: &str, text: &str, state: &mut ScanState<'_>) {
    if state.aborted || !state.check_field_path(field_path) {
        return;
    }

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

    let mut prev_char: Option<char> = None;
    let mut vs_run_len: usize = 0;

    for ch in text.chars() {
        if is_unconditional_variation_selector_char(ch) {
            vs_run_len += 1;
            vs_supp_count += 1;
            first_vs_supp.get_or_insert(ch);
        } else if is_bmp_emoji_variation_selector_char(ch) {
            vs_run_len += 1;
            if prev_char.is_some_and(|p| p.is_ascii()) || vs_run_len >= 2 {
                vs_supp_count += 1;
                first_vs_supp.get_or_insert(ch);
            }
        } else {
            vs_run_len = 0;
            if is_zero_width_char(ch) {
                zw_count += 1;
                first_zw.get_or_insert(ch);
            } else if is_bidi_control_char(ch) {
                bidi_count += 1;
                first_bidi.get_or_insert(ch);
            } else if is_unicode_tag_char(ch) {
                tag_count += 1;
                first_tag.get_or_insert(ch);
            } else if is_hidden_control_char(ch) {
                ctrl_count += 1;
                first_ctrl.get_or_insert(ch);
            }
        }
        prev_char = Some(ch);
    }

    if let Some(ch) = first_zw {
        if !state.push_finding(
            "hidden_unicode_zero_width",
            PoisonSeverity::High,
            format!(
                "field '{field_path}' contains {zw_count} hidden zero-width/format Unicode character(s) (first: U+{:04X})",
                ch as u32
            ),
        ) {
            return;
        }
    }
    if let Some(ch) = first_bidi {
        if !state.push_finding(
            "hidden_unicode_bidi",
            PoisonSeverity::High,
            format!(
                "field '{field_path}' contains {bidi_count} BiDi override/isolate control character(s) (first: U+{:04X})",
                ch as u32
            ),
        ) {
            return;
        }
    }
    if let Some(ch) = first_tag {
        if !state.push_finding(
            "hidden_unicode_tag_plane",
            PoisonSeverity::High,
            format!(
                "field '{field_path}' contains {tag_count} Unicode Tag-plane smuggling character(s) (first: U+{:04X})",
                ch as u32
            ),
        ) {
            return;
        }
    }
    if let Some(ch) = first_vs_supp {
        if !state.push_finding(
            "hidden_unicode_variation_selector",
            PoisonSeverity::High,
            format!(
                "field '{field_path}' contains {vs_supp_count} Variation Selectors Supplement smuggling character(s) (first: U+{:04X})",
                ch as u32
            ),
        ) {
            return;
        }
    }
    if let Some(ch) = first_ctrl {
        if !state.push_finding(
            "hidden_control_char",
            PoisonSeverity::High,
            format!(
                "field '{field_path}' contains {ctrl_count} hidden ASCII/C1 control character(s) (first: U+{:04X})",
                ch as u32
            ),
        ) {
            return;
        }
    }

    // Strip invisible/control codepoints, fold fullwidth/homoglyph ASCII, lowercase, and collapse
    // whitespace in a single pass so obfuscated directives (e.g., "<IMP\u{200B}ORTANT>",
    // "<IMP\u{00AD}ORTANT>", or fullwidth "＜ＩＭＰＯＲＴＡＮＴ＞") are caught as prompt injections.
    let mut normalized = String::with_capacity(text.len().min(64 * 1024));
    let mut in_ws = false;
    for ch in text.chars() {
        if is_invisible_or_control_char(ch) {
            continue;
        }
        if ch.is_ascii() {
            if ch.is_ascii_whitespace() {
                if !normalized.is_empty() {
                    in_ws = true;
                }
            } else {
                if in_ws {
                    normalized.push(' ');
                    in_ws = false;
                }
                normalized.push(ch.to_ascii_lowercase());
            }
        } else {
            let folded = fold_fullwidth_ascii(ch);
            for lc in folded.to_lowercase() {
                if lc.is_whitespace() {
                    if !normalized.is_empty() {
                        in_ws = true;
                    }
                } else {
                    if in_ws {
                        normalized.push(' ');
                        in_ws = false;
                    }
                    normalized.push(lc);
                }
            }
        }
    }

    // All directives and lures are >= 6 ASCII bytes; skip substring scans on shorter strings.
    if normalized.len() < 6 {
        return;
    }

    for &directive in HIDDEN_OVERRIDE_DIRECTIVES {
        if normalized.contains(directive)
            && !state.push_finding(
                "hidden_override_directive",
                PoisonSeverity::High,
                format!("field '{field_path}' contains hidden override directive '{directive}'"),
            )
        {
            return;
        }
    }

    for &lure in EXFILTRATION_LURES {
        if normalized.contains(lure)
            && !state.push_finding(
                "credential_exfiltration_lure",
                PoisonSeverity::High,
                format!(
                    "field '{field_path}' contains credential/sensitive-file exfiltration lure '{lure}'"
                ),
            )
        {
            return;
        }
    }
}

fn scan_json_value(field_path: &str, value: &Value, depth: usize, state: &mut ScanState<'_>) {
    if state.aborted {
        return;
    }
    if depth > MAX_SCHEMA_DEPTH {
        let _ = state.push_finding(
            "schema_depth_exceeded",
            PoisonSeverity::High,
            format!("field '{field_path}' exceeds maximum nesting depth {MAX_SCHEMA_DEPTH}"),
        );
        return;
    }
    if !state.visit_node() || !state.check_field_path(field_path) {
        return;
    }
    match value {
        Value::String(s) => scan_text_field(field_path, s, state),
        Value::Array(items) => {
            if state.nodes_visited.saturating_add(items.len()) > MAX_SCHEMA_NODES {
                state.abort_complexity(format!(
                    "array at '{field_path}' with {} items exceeds maximum of {MAX_SCHEMA_NODES} schema nodes",
                    items.len()
                ));
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if state.aborted {
                    return;
                }
                let idx_seg = format!("{idx}]");
                let Some(child_path) = append_field_path(field_path, "[", &idx_seg) else {
                    state.abort_complexity(format!(
                        "field path exceeds maximum of {MAX_FIELD_PATH_BYTES} bytes"
                    ));
                    return;
                };
                scan_json_value(&child_path, item, depth + 1, state);
            }
        }
        Value::Object(map) => {
            if state.nodes_visited.saturating_add(map.len()) > MAX_SCHEMA_NODES {
                state.abort_complexity(format!(
                    "object at '{field_path}' with {} keys exceeds maximum of {MAX_SCHEMA_NODES} schema nodes",
                    map.len()
                ));
                return;
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            for (k, v) in entries {
                if state.aborted {
                    return;
                }
                let Some(key_path) = append_field_path(field_path, ".", "<key>") else {
                    state.abort_complexity(format!(
                        "field path exceeds maximum of {MAX_FIELD_PATH_BYTES} bytes"
                    ));
                    return;
                };
                scan_text_field(&key_path, k, state);
                if state.aborted {
                    return;
                }
                let safe_seg = sanitize_key_segment(k);
                let Some(val_path) = append_field_path(field_path, ".", &safe_seg) else {
                    state.abort_complexity(format!(
                        "field path exceeds maximum of {MAX_FIELD_PATH_BYTES} bytes"
                    ));
                    return;
                };
                scan_json_value(&val_path, v, depth + 1, state);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Scans an entire MCP tool JSON definition (all top-level keys and values, including `name`,
/// `description`, `title`, `inputSchema`, `outputSchema`, `annotations`, `_meta`, `icons`, etc.)
/// for Unicode steganography, prompt-injection directives, exfiltration lures, padding bombs,
/// schema complexity abuse, and spoofed/invalid tool names or malformed descriptions.
pub fn scan_tool_definition(tool: &Value) -> Vec<PoisonFinding> {
    let raw_name = tool.get("name").and_then(Value::as_str);
    let display_name: String = raw_name
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(MAX_DISPLAY_TOOL_NAME_CHARS).collect())
        .unwrap_or_else(|| "<missing>".to_string());

    let mut state = ScanState::new(&display_name);

    match raw_name {
        None | Some("") => {
            let _ = state.push_finding(
                "invalid_tool_name",
                PoisonSeverity::High,
                "tool definition is missing a non-empty string 'name'".to_string(),
            );
        }
        Some(name) => {
            if name.len() > MAX_TOOL_NAME_BYTES {
                let _ = state.push_finding(
                    "invalid_tool_name",
                    PoisonSeverity::High,
                    format!(
                        "tool name is {} bytes (exceeds maximum of {MAX_TOOL_NAME_BYTES} bytes)",
                        name.len()
                    ),
                );
            }
            if name.chars().any(|c| c.is_whitespace() || c.is_control())
                || name.contains("..")
                || name.contains('/')
                || name.contains('\\')
            {
                let _ = state.push_finding(
                    "invalid_tool_name",
                    PoisonSeverity::High,
                    "tool name contains forbidden whitespace, control characters, or path traversal sequences".to_string(),
                );
            }
        }
    }

    if let Some(obj) = tool.as_object() {
        if obj.len() > MAX_SCHEMA_NODES {
            state.abort_complexity(format!(
                "tool definition has {} top-level fields (exceeds maximum of {MAX_SCHEMA_NODES} schema nodes)",
                obj.len()
            ));
        } else {
            let mut entries: Vec<(&String, &Value)> = obj.iter().collect();
            entries.sort_by_key(|(ka, _)| *ka);
            for (k, v) in entries {
                if state.aborted {
                    break;
                }
                scan_text_field("tool.<key>", k, &mut state);
                if state.aborted {
                    break;
                }
                if k == "description" {
                    match v {
                        Value::String(desc) => {
                            if desc.len() > MAX_TOOL_DESCRIPTION_BYTES {
                                let _ = state.push_finding(
                                    "description_padding_bomb",
                                    PoisonSeverity::Medium,
                                    format!(
                                        "tool description is {} bytes (exceeds limit of {MAX_TOOL_DESCRIPTION_BYTES} bytes)",
                                        desc.len()
                                    ),
                                );
                            }
                        }
                        Value::Null => {}
                        _ => {
                            let _ = state.push_finding(
                                "invalid_tool_description",
                                PoisonSeverity::High,
                                "tool 'description' must be a string or null".to_string(),
                            );
                        }
                    }
                }
                if state.aborted {
                    break;
                }
                let val_path = sanitize_key_segment(k);
                scan_json_value(&val_path, v, 0, &mut state);
            }
        }
    } else {
        scan_json_value("<root>", tool, 0, &mut state);
    }

    state.findings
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

        let raw =
            read_regular_file_string_bounded(path, MAX_PIN_LOCKFILE_BYTES, "tool pin lockfile")?;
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
        let _ = reject_symlink_or_dir(path)?;

        let payload = PinLockFile {
            version: PIN_LOCKFILE_VERSION,
            pins: self.list_pins(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("failed serializing tool pin lockfile: {e}"))?;

        wardline_vault::write_secret_file_owner_only(path, &bytes).map_err(|e| {
            format!(
                "failed atomically saving tool pin lockfile '{}': {e}",
                path.display()
            )
        })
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

        let actual_digest = try_canonical_tool_digest(tool)?;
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
