#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::collections::HashSet;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use zeroize::Zeroize;

use crate::dpapi::SecretBytes;

/// Minimum raw secret byte length before deriving encoded scrub variants (Base64 / URL-encoded).
pub const MIN_VARIANT_EXPANSION_LEN: usize = 8;

fn rfc3986_percent_encode(bytes: &[u8], uppercase: bool) -> Vec<u8> {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex[usize::from(b >> 4)]);
            out.push(hex[usize::from(b & 0x0f)]);
        }
    }
    out
}

/// Expands `(grant_id, secret)` pairs with distinct standard Base64 (padded & unpadded),
/// URL-safe Base64 (padded & unpadded), and uppercase + lowercase RFC 3986 percent-encoded
/// variants for every secret of length >= [`MIN_VARIANT_EXPANSION_LEN`].
///
/// Caller-supplied entries take precedence and duplicates are eliminated using BLAKE3 digests
/// so no raw secret copies are held in auxiliary heap structures.
pub fn expand_secret_scrub_variants(
    secrets: Vec<(String, SecretBytes)>,
) -> Vec<(String, SecretBytes)> {
    let mut out: Vec<(String, SecretBytes)> = Vec::with_capacity(secrets.len());
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(secrets.len().saturating_mul(4));

    for (gid, sb) in secrets {
        let raw = sb.as_bytes();
        if raw.is_empty() {
            continue;
        }
        let digest = *blake3::hash(raw).as_bytes();
        if seen.insert(digest) {
            out.push((gid, sb));
        }
    }

    let base_count = out.len();
    for idx in 0..base_count {
        if out[idx].1.as_bytes().len() < MIN_VARIANT_EXPANSION_LEN {
            continue;
        }
        let gid = out[idx].0.clone();
        let mut candidates: [Vec<u8>; 6] = {
            let raw = out[idx].1.as_bytes();
            [
                STANDARD.encode(raw).into_bytes(),
                STANDARD_NO_PAD.encode(raw).into_bytes(),
                URL_SAFE.encode(raw).into_bytes(),
                URL_SAFE_NO_PAD.encode(raw).into_bytes(),
                rfc3986_percent_encode(raw, true),
                rfc3986_percent_encode(raw, false),
            ]
        };
        for cand in &mut candidates {
            let raw = out[idx].1.as_bytes();
            if cand.is_empty() || cand.as_slice() == raw {
                cand.zeroize();
                continue;
            }
            let digest = *blake3::hash(cand).as_bytes();
            if seen.insert(digest) {
                let taken = std::mem::take(cand);
                out.push((gid.clone(), SecretBytes::new(taken)));
            } else {
                cand.zeroize();
            }
        }
    }

    out
}

pub struct StreamingScrubber {
    secrets: Vec<(String, SecretBytes)>,
    first_byte_buckets: [Vec<usize>; 256],
    max_len: usize,
    pending: Vec<u8>,
    redacted_prefix: usize,
    in_redacted_span: bool,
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
        let mut first_byte_buckets: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        for (idx, (_, secret)) in filtered.iter().enumerate() {
            if let Some(&first) = secret.as_bytes().first() {
                first_byte_buckets[usize::from(first)].push(idx);
            }
        }
        let max_len = filtered
            .iter()
            .map(|(_, b)| b.as_bytes().len())
            .max()
            .unwrap_or(0);
        Self {
            secrets: filtered,
            first_byte_buckets,
            max_len,
            pending: Vec::new(),
            redacted_prefix: 0,
            in_redacted_span: false,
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

    /// Collects every match span across all secrets using an O(1) first-byte bucket table,
    /// merges overlapping spans (including spans continuing across chunk boundaries via
    /// `redacted_prefix` / `in_redacted_span`), and emits all bytes before the hold-back frontier
    /// while strictly bounding `self.pending.len() <= max_len - 1`.
    fn drain(&mut self, final_flush: bool) -> Vec<u8> {
        if self.pending.is_empty() {
            if final_flush {
                self.redacted_prefix = 0;
                self.in_redacted_span = false;
            }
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

        // Single-pass scan with first-byte buckets (sorted longest-first) and on-the-fly merge.
        let mut merged: Vec<(usize, usize, usize)> = Vec::new();
        for pos in 0..buf_len {
            let bucket = &self.first_byte_buckets[usize::from(self.pending[pos])];
            if bucket.is_empty() {
                continue;
            }
            let remaining = buf_len - pos;
            for &secret_idx in bucket {
                let needle = self.secrets[secret_idx].1.as_bytes();
                if needle.len() <= remaining && &self.pending[pos..pos + needle.len()] == needle {
                    let end = pos + needle.len();
                    if let Some(last) = merged.last_mut() {
                        if pos < last.1 {
                            last.1 = last.1.max(end);
                            break;
                        }
                    }
                    merged.push((pos, end, secret_idx));
                    break;
                }
            }
        }

        let emit_limit = if final_flush { buf_len } else { safe_limit };
        let mut active_end = if self.in_redacted_span {
            self.redacted_prefix.min(buf_len)
        } else {
            0
        };

        let mut span_idx = 0usize;
        if active_end > 0 {
            while span_idx < merged.len() && merged[span_idx].0 < active_end {
                active_end = active_end.max(merged[span_idx].1);
                span_idx += 1;
            }
        }

        let mut out = Vec::with_capacity(emit_limit.saturating_sub(active_end));
        let cursor = if active_end > emit_limit {
            self.redacted_prefix = active_end - emit_limit;
            self.in_redacted_span = true;
            emit_limit
        } else {
            let mut cur = active_end;
            self.redacted_prefix = 0;
            self.in_redacted_span = false;

            let mut crossed_limit = false;
            for &(s, e, secret_idx) in &merged[span_idx..] {
                if s >= emit_limit {
                    break;
                }
                if s > cur {
                    out.extend_from_slice(&self.pending[cur..s]);
                }
                let gid = &self.secrets[secret_idx].0;
                out.extend_from_slice(format!("[WARDLINE_REDACTED:{gid}]").as_bytes());
                self.scrubbed_hits = self.scrubbed_hits.saturating_add(1);
                if e > emit_limit {
                    cur = emit_limit;
                    self.redacted_prefix = e - emit_limit;
                    self.in_redacted_span = true;
                    crossed_limit = true;
                    break;
                }
                cur = e.max(cur);
            }
            if !crossed_limit && cur < emit_limit {
                out.extend_from_slice(&self.pending[cur..emit_limit]);
                cur = emit_limit;
            }
            cur
        };

        if cursor > 0 {
            let rem = buf_len - cursor;
            self.pending.copy_within(cursor..buf_len, 0);
            self.pending[rem..buf_len].zeroize();
            self.pending.truncate(rem);
        }
        out
    }
}

impl Drop for StreamingScrubber {
    fn drop(&mut self) {
        let cap = self.pending.capacity();
        self.pending.resize(cap, 0);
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

    #[test]
    fn bounded_pending_buffer_on_long_repeating_self_overlapping_streams() {
        let mut rep = StreamingScrubber::new(vec![("rep".into(), b"aaaa".to_vec())]);
        let payload = vec![b'a'; 256 * 1024];
        let mut out = Vec::new();
        for chunk in payload.chunks(37) {
            out.extend_from_slice(&rep.push_chunk(chunk));
            assert!(
                rep.pending.len() <= rep.max_len.saturating_sub(1),
                "pending buffer grew unbounded: {}",
                rep.pending.len()
            );
        }
        out.extend_from_slice(&rep.finish());
        assert_eq!(out, b"[WARDLINE_REDACTED:rep]");
        assert_eq!(rep.scrubbed_hits(), 1);
        assert!(rep.pending.is_empty());

        let mut alt = StreamingScrubber::new(vec![("alt".into(), b"abab".to_vec())]);
        let mut alt_payload = b"pre:".to_vec();
        for _ in 0..(128 * 1024) {
            alt_payload.extend_from_slice(b"ab");
        }
        alt_payload.extend_from_slice(b":post");
        let mut alt_out = Vec::new();
        for chunk in alt_payload.chunks(19) {
            alt_out.extend_from_slice(&alt.push_chunk(chunk));
            assert!(
                alt.pending.len() <= alt.max_len.saturating_sub(1),
                "pending buffer grew unbounded on alternating overlap: {}",
                alt.pending.len()
            );
        }
        alt_out.extend_from_slice(&alt.finish());
        assert_eq!(alt_out, b"pre:[WARDLINE_REDACTED:alt]:post");
        assert_eq!(alt.scrubbed_hits(), 1);
    }

    #[test]
    fn expand_secret_scrub_variants_derives_all_distinct_encodings_and_skips_short() {
        let short = expand_secret_scrub_variants(vec![(
            "short".into(),
            SecretBytes::new(b"short7!".to_vec()),
        )]);
        assert_eq!(short.len(), 1);
        assert_eq!(short[0].1.as_bytes(), b"short7!");

        // 13 bytes: `>?~` -> base64 contains '+', `???` -> base64 contains '/', len%3==1 -> '==' pad.
        let raw = b">?~???+a/b=c!".to_vec();
        let std_pad = STANDARD.encode(&raw);
        let std_nopad = STANDARD_NO_PAD.encode(&raw);
        let url_pad = URL_SAFE.encode(&raw);
        let url_nopad = URL_SAFE_NO_PAD.encode(&raw);
        let pct_upper = String::from_utf8(rfc3986_percent_encode(&raw, true)).unwrap();
        let pct_lower = String::from_utf8(rfc3986_percent_encode(&raw, false)).unwrap();

        let expanded =
            expand_secret_scrub_variants(vec![("tok".into(), SecretBytes::new(raw.clone()))]);
        assert_eq!(
            expanded.len(),
            7,
            "expected raw + 6 distinct encoded variants"
        );

        let stream = format!(
            "0={}|1={std_pad}|2={std_nopad}|3={url_pad}|4={url_nopad}|5={pct_upper}|6={pct_lower}|end",
            String::from_utf8(raw.clone()).unwrap()
        );
        let mut scrubber = StreamingScrubber::from_secret_bytes(expanded);
        let mut out = Vec::new();
        for ch in stream.as_bytes().chunks(5) {
            out.extend_from_slice(&scrubber.push_chunk(ch));
        }
        out.extend_from_slice(&scrubber.finish());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "0=[WARDLINE_REDACTED:tok]|1=[WARDLINE_REDACTED:tok]|2=[WARDLINE_REDACTED:tok]|3=[WARDLINE_REDACTED:tok]|4=[WARDLINE_REDACTED:tok]|5=[WARDLINE_REDACTED:tok]|6=[WARDLINE_REDACTED:tok]|end"
        );
        assert_eq!(scrubber.scrubbed_hits(), 7);
    }
}
