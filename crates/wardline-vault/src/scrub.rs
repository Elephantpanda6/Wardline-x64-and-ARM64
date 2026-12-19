#![forbid(unsafe_code)]

use std::cmp::Reverse;

use zeroize::Zeroize;

use crate::dpapi::SecretBytes;

pub struct StreamingScrubber {
    secrets: Vec<(String, SecretBytes)>,
    max_len: usize,
    pending: Vec<u8>,
    scrubbed_hits: usize,
}

impl StreamingScrubber {
    pub fn new(secrets: Vec<(String, Vec<u8>)>) -> Self {
        let wrapped = secrets
            .into_iter()
            .filter(|(_, bytes)| !bytes.is_empty())
            .map(|(gid, bytes)| (gid, SecretBytes::new(bytes)))
            .collect();
        Self::from_secret_bytes(wrapped)
    }

    pub fn from_secret_bytes(secrets: Vec<(String, SecretBytes)>) -> Self {
        let mut filtered: Vec<(String, SecretBytes)> = secrets
            .into_iter()
            .filter(|(_, bytes)| !bytes.as_bytes().is_empty())
            .collect();
        filtered.sort_by_key(|a| Reverse(a.1.as_bytes().len()));
        let max_len = filtered
            .iter()
            .map(|(_, b)| b.as_bytes().len())
            .max()
            .unwrap_or(0);
        Self {
            secrets: filtered,
            max_len,
            pending: Vec::new(),
            scrubbed_hits: 0,
        }
    }

    pub fn scrubbed_hits(&self) -> usize {
        self.scrubbed_hits
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    /// Collects every match span across all secrets, merges overlapping spans so no tail of an
    /// overlapping second secret can leak, and emits all bytes strictly before the safe streaming
    /// hold-back frontier.
    fn drain(&mut self, final_flush: bool) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let buf_len = self.pending.len();
        let hold_back = if final_flush {
            0
        } else {
            self.max_len.saturating_sub(1)
        };
        let safe_limit = buf_len.saturating_sub(hold_back);
        if !final_flush && safe_limit == 0 {
            return Vec::new();
        }

        // Collect all match intervals across the entire pending buffer.
        let mut spans: Vec<(usize, usize, String)> = Vec::new();
        for (gid, secret) in &self.secrets {
            let needle = secret.as_bytes();
            if needle.is_empty() || needle.len() > buf_len {
                continue;
            }
            let mut pos = 0usize;
            while pos + needle.len() <= buf_len {
                if &self.pending[pos..pos + needle.len()] == needle {
                    spans.push((pos, pos + needle.len(), gid.clone()));
                    pos += 1; // step by 1 so self-overlapping matches are also captured
                } else {
                    pos += 1;
                }
            }
        }

        // Sort by start ascending, then longest end first; merge overlapping intervals.
        spans.sort_by_key(|(s, e, _)| (*s, Reverse(*e)));
        let mut merged: Vec<(usize, usize, String)> = Vec::with_capacity(spans.len());
        for (s, e, gid) in spans {
            if let Some(last) = merged.last_mut() {
                if s < last.1 {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e, gid));
        }

        // When not doing a final flush, do not commit any merged span whose end touches the
        // hold-back tail because a longer overlapping secret starting near `last.1` might still
        // arrive in the next chunk!
        let mut emit_until = if final_flush { buf_len } else { safe_limit };
        if !final_flush {
            for &(s, e, _) in &merged {
                if s < emit_until && e > safe_limit {
                    emit_until = s;
                    break;
                }
            }
        }

        let mut out = Vec::with_capacity(emit_until);
        let mut cursor = 0usize;
        for (s, e, gid) in merged {
            if s >= emit_until {
                break;
            }
            if s > cursor {
                out.extend_from_slice(&self.pending[cursor..s]);
            }
            out.extend_from_slice(format!("[WARDLINE_REDACTED:{gid}]").as_bytes());
            self.scrubbed_hits = self.scrubbed_hits.saturating_add(1);
            cursor = e.max(cursor);
        }
        if cursor < emit_until {
            out.extend_from_slice(&self.pending[cursor..emit_until]);
            cursor = emit_until;
        }

        if cursor > 0 {
            self.pending[..cursor].zeroize();
            self.pending.drain(0..cursor);
        }
        out
    }
}

impl Drop for StreamingScrubber {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_split_across_arbitrary_byte_boundaries() {
        let secret = b"ghp_SuperSecretToken987".to_vec();
        let mut scrubber = StreamingScrubber::new(vec![("gh".into(), secret)]);

        let mut full = Vec::new();
        full.extend_from_slice(&scrubber.push_chunk(b"prefix ghp_Sup"));
        full.extend_from_slice(&scrubber.push_chunk(b"erSecret"));
        full.extend_from_slice(&scrubber.push_chunk(b"Token987 suffix"));
        full.extend_from_slice(&scrubber.finish());

        assert_eq!(
            String::from_utf8(full).unwrap(),
            "prefix [WARDLINE_REDACTED:gh] suffix"
        );
        assert_eq!(scrubber.scrubbed_hits(), 1);
    }

    #[test]
    fn merges_overlapping_secrets_so_second_secret_tail_never_leaks() {
        let s1 = b"SECRET_OVERLAP".to_vec();
        let s2 = b"OVERLAP_TAIL_999".to_vec();
        let mut scrubber =
            StreamingScrubber::new(vec![("first".into(), s1), ("second".into(), s2)]);

        let input = b"before SECRET_OVERLAP_TAIL_999 after";
        let mut full = Vec::new();
        for ch in input.chunks(5) {
            full.extend_from_slice(&scrubber.push_chunk(ch));
        }
        full.extend_from_slice(&scrubber.finish());
        let text = String::from_utf8(full).unwrap();
        assert!(!text.contains("SECRET_OVERLAP"), "leaked s1: {text}");
        assert!(!text.contains("OVERLAP_TAIL_999"), "leaked s2: {text}");
        assert!(!text.contains("_TAIL_999"), "leaked s2 tail: {text}");
        assert!(text.starts_with("before [WARDLINE_REDACTED:"));
        assert!(text.ends_with("] after"));
        assert_eq!(scrubber.scrubbed_hits(), 1);
    }

    #[test]
    fn scrubbed_hits_tracks_clean_and_multi_match_streams_accurately() {
        let secret = ["synthetic_", "vault_", "secret_42"].concat().into_bytes();
        let mut clean = StreamingScrubber::new(vec![("s".into(), secret.clone())]);
        let _ = clean.push_chunk(b"nothing sensitive here");
        let _ = clean.finish();
        assert_eq!(clean.scrubbed_hits(), 0);

        let mut multi = StreamingScrubber::new(vec![("s".into(), secret.clone())]);
        let mut header_val = b"hdr=".to_vec();
        header_val.extend_from_slice(&secret);
        let _ = multi.push_chunk(&header_val);
        let _ = multi.finish();
        assert_eq!(multi.scrubbed_hits(), 1);

        let mut body = b"a=".to_vec();
        body.extend_from_slice(&secret);
        body.extend_from_slice(b"&b=");
        body.extend_from_slice(&secret);
        for chunk in body.chunks(7) {
            let _ = multi.push_chunk(chunk);
        }
        let _ = multi.finish();
        assert_eq!(multi.scrubbed_hits(), 3);
    }
}
