use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize, Serializer};

pub const MAX_GUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EXEC_ARGS: usize = 256;
pub const MAX_ARG_LEN_BYTES: usize = 32 * 1024;
pub const MAX_REL_PATH_BYTES: usize = 4096;
pub const MAX_ERROR_MESSAGE_BYTES: usize = 4096;
pub const MAX_ERROR_CODE_BYTES: usize = 256;
pub const MAX_EXEC_TIMEOUT_MS: u32 = 600_000;
/// Per-stream capture cap (1 MiB) so `base64(stdout) + base64(stderr)` (~2.67 MiB)
/// always fits cleanly inside `MAX_GUEST_FRAME_BYTES` (4 MiB).
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn serialize_truncated_str<S: Serializer>(
    value: &str,
    max_bytes: usize,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if value.len() <= max_bytes {
        serializer.serialize_str(value)
    } else {
        let mut end = max_bytes;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        serializer.serialize_str(&value[..end])
    }
}

fn serialize_error_code<S: Serializer>(code: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serialize_truncated_str(code, MAX_ERROR_CODE_BYTES, serializer)
}

fn serialize_error_message<S: Serializer>(msg: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serialize_truncated_str(msg, MAX_ERROR_MESSAGE_BYTES, serializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuestRequest {
    Exec {
        executable: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        working_dir: Option<String>,
        #[serde(default)]
        env: Vec<(String, String)>,
        #[serde(default)]
        timeout_ms: Option<u32>,
    },
    PutFile {
        rel_path: String,
        content_b64: String,
        #[serde(default)]
        executable: bool,
    },
    GetFile {
        rel_path: String,
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    Metrics,
    Heartbeat,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuestResponse {
    ExecResult {
        exit_code: i32,
        stdout_b64: String,
        stderr_b64: String,
        #[serde(default)]
        timed_out: bool,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        stdout_truncated: bool,
        #[serde(default)]
        stderr_truncated: bool,
    },
    PutFileOk {
        rel_path: String,
        bytes_written: usize,
    },
    GetFileOk {
        rel_path: String,
        content_b64: String,
        truncated: bool,
    },
    MetricsAck {
        pid: u32,
        exec_count: u64,
        put_file_count: u64,
        get_file_count: u64,
    },
    HeartbeatAck {
        pid: u32,
        workspace: String,
    },
    ShutdownAck,
    Error {
        #[serde(serialize_with = "serialize_error_code")]
        code: String,
        #[serde(serialize_with = "serialize_error_message")]
        message: String,
    },
}

impl GuestResponse {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        let code_str = code.into();
        let msg_str = message.into();
        Self::Error {
            code: truncate_utf8_bytes(&code_str, MAX_ERROR_CODE_BYTES),
            message: truncate_utf8_bytes(&msg_str, MAX_ERROR_MESSAGE_BYTES),
        }
    }
}

pub fn encode_guest_frame<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if body.is_empty() || body.len() > MAX_GUEST_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "guest frame size {} outside 1..={MAX_GUEST_FRAME_BYTES}",
                body.len()
            ),
        ));
    }
    let len_le = (body.len() as u32).to_le_bytes();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len_le);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn write_guest_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let wire = encode_guest_frame(value)?;
    writer.write_all(&wire)?;
    writer.flush()
}

pub fn read_guest_frame<R: Read>(reader: &mut R) -> io::Result<Option<GuestRequest>> {
    let mut hdr = [0u8; 4];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_GUEST_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("guest frame length {len} outside 1..={MAX_GUEST_FRAME_BYTES}"),
        ));
    }
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let read = reader.by_ref().take(len as u64).read_to_end(&mut buf)?;
    if read != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("truncated guest frame: expected {len} bytes, got {read}"),
        ));
    }
    let req = serde_json::from_slice::<GuestRequest>(&buf).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid guest JSON: {e}"),
        )
    })?;
    Ok(Some(req))
}
