#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use wardline_vault::{
    redact_detected_secrets, scan_bytes, scan_workspace_dir, shannon_entropy_bits,
    FileSecretFinding, SecretFinding, SecretKind, WorkspaceScanReport,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-detector-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn join_parts(parts: &[&str]) -> String {
    parts.concat()
}

fn synth_aws_akia() -> String {
    join_parts(&["AK", "IA", "7Q9M2X4P", "8V1N6K3R"])
}

fn synth_aws_asia() -> String {
    join_parts(&["AS", "IA", "4J8L2W6C", "9H5T1B7Z"])
}

fn synth_github_classic(prefix: &str) -> String {
    join_parts(&[prefix, "_", "9fK2mP7xQ4vL", "8nR1wT6yB3cH", "5zD0jS2aE4uI"])
}

fn synth_github_fine_grained() -> String {
    join_parts(&["github", "_pat_", "11A9fK2mP7xQ4vL", "_8nR1wT6yB3cH5zD0"])
}

fn synth_stripe(kind_prefix: &str) -> String {
    join_parts(&[kind_prefix, "_live_", "9fK2mP7xQ4vL", "8nR1wT6yB3cH5zD0"])
}

fn synth_anthropic() -> String {
    join_parts(&["sk", "-ant-", "api03-", "9fK2mP7xQ4vL8nR1wT6yB3cH5zD0"])
}

fn synth_openai() -> String {
    join_parts(&["sk", "-proj-", "9fK2mP7xQ4vL", "8nR1wT6yB3cH5zD0jS2a"])
}

fn synth_slack(prefix: &str) -> String {
    join_parts(&[
        prefix,
        "-",
        "123456789012",
        "-",
        "987654321098",
        "-",
        "9fK2mP7xQ4vL8nR1",
    ])
}

fn synth_google_api_key() -> String {
    let tok = join_parts(&["AI", "za", "SyB9fK2mP7xQ4vL8nR1wT6yB3cH5zD0jS2a"]);
    assert_eq!(tok.len(), 39);
    tok
}

fn synth_npm() -> String {
    join_parts(&["npm", "_", "9fK2mP7xQ4vL8nR1wT6yB3cH5zD0jS2aE4uI"])
}

fn synth_pypi() -> String {
    join_parts(&[
        "pypi",
        "-AgEI",
        "cHlwaS5vcmcC",
        "9fK2mP7xQ4vL8nR1wT6yB3cH5zD0jS2aE4uI9kM3nP",
    ])
}

fn synth_pem_complete(label_prefix: &str, eol: &str) -> String {
    join_parts(&[
        "-----BEGIN ",
        label_prefix,
        "PRIVATE KEY-----",
        eol,
        "MIIEpAIBAAKCAQEA9fK2mP7xQ4vL8nR1wT6yB3cH5zD0jS2aE4uI",
        eol,
        "-----END ",
        label_prefix,
        "PRIVATE KEY-----",
    ])
}

fn synth_pem_truncated() -> String {
    join_parts(&[
        "-----BEGIN ",
        "EC ",
        "PRIVATE KEY-----\n",
        "MHcCAQEEIP9fK2mP7xQ4vL8nR1wT6yB3cH5zD0jS2aE4uI",
    ])
}

fn synth_jwt() -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"agent-42","scope":"vault:read"}"#);
    let sig = join_parts(&["9fK2mP7xQ4vL", "8nR1wT6yB3cH", "5zD0jS2aE4uI9kM3nP0"]);
    format!("{header}.{payload}.{sig}")
}

fn synth_high_entropy_value() -> String {
    join_parts(&["9fK2mP7xQ4", "vL8nR1wT6y", "B3cH5zD0jS"])
}

#[cfg(unix)]
fn create_symlink_file(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(unix)]
fn create_symlink_dir(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn create_symlink_file(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

#[cfg(windows)]
fn create_symlink_dir(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_dir(target, link).is_ok()
}

fn assert_detected_and_redacted(input: &str, raw_secret: &str, expected_kind: SecretKind) {
    let (redacted_bytes, findings) = redact_detected_secrets(input.as_bytes());
    let redacted = String::from_utf8(redacted_bytes).expect("valid utf8 redacted output");

    assert_eq!(
        findings.len(),
        1,
        "expected exactly 1 finding for {expected_kind:?}, got: {findings:?}"
    );
    let f = &findings[0];
    assert_eq!(f.kind, expected_kind);
    assert_eq!(&input[f.start..f.end], raw_secret);
    assert_eq!(f.line, 1);

    // Preview MUST NEVER expose the full secret.
    assert!(!f.redacted_preview.contains(raw_secret));
    if expected_kind == SecretKind::PemPrivateKey {
        assert_eq!(f.redacted_preview, "[PEM_PRIVATE_KEY]");
    } else {
        assert!(f.redacted_preview.ends_with("..."));
        assert!(f.redacted_preview.chars().count() <= 7);
    }

    // Redacted output MUST contain the canonical marker and ZERO raw secret bytes.
    let expected_marker = format!("[WARDLINE_PATTERN_REDACTED:{}]", expected_kind.as_str());
    assert!(
        redacted.contains(&expected_marker),
        "missing marker {expected_marker} in {redacted}"
    );
    assert!(
        !redacted.contains(raw_secret),
        "raw secret leaked into redacted output: {redacted}"
    );

    // Redaction must be strictly idempotent.
    let (second_pass, second_findings) = redact_detected_secrets(redacted.as_bytes());
    assert!(
        second_findings.is_empty(),
        "second pass produced unexpected findings: {second_findings:?}"
    );
    assert_eq!(second_pass, redacted.as_bytes());
}

// =========================================================================
// 1. All 12 SecretKind patterns detected and completely redacted
// =========================================================================

#[test]
fn detects_and_redacts_all_twelve_secret_kinds() {
    let aws_akia = synth_aws_akia();
    assert_detected_and_redacted(
        &format!("creds={aws_akia};"),
        &aws_akia,
        SecretKind::AwsAccessKeyId,
    );

    let aws_asia = synth_aws_asia();
    assert_detected_and_redacted(
        &format!("temp_id \"{aws_asia}\""),
        &aws_asia,
        SecretKind::AwsAccessKeyId,
    );

    for prefix in ["ghp", "gho", "ghu", "ghs", "ghr"] {
        let gh = synth_github_classic(prefix);
        assert_detected_and_redacted(&format!("auth {gh} ok"), &gh, SecretKind::GitHubToken);
    }
    let gh_pat = synth_github_fine_grained();
    assert_detected_and_redacted(
        &format!("header: {gh_pat}"),
        &gh_pat,
        SecretKind::GitHubToken,
    );

    for prefix in ["sk", "rk"] {
        let stripe = synth_stripe(prefix);
        assert_detected_and_redacted(
            &format!("billing={stripe}"),
            &stripe,
            SecretKind::StripeSecretKey,
        );
    }

    let anthropic = synth_anthropic();
    assert_detected_and_redacted(
        &format!("x-key: {anthropic}"),
        &anthropic,
        SecretKind::AnthropicApiKey,
    );

    let openai = synth_openai();
    assert_detected_and_redacted(
        &format!("Bearer {openai}"),
        &openai,
        SecretKind::OpenAiApiKey,
    );

    for prefix in ["xoxb", "xoxp", "xoxa", "xoxr"] {
        let slack = synth_slack(prefix);
        assert_detected_and_redacted(&format!("hook={slack}"), &slack, SecretKind::SlackToken);
    }

    let google = synth_google_api_key();
    assert_detected_and_redacted(
        &format!("maps?key={google}&v=1"),
        &google,
        SecretKind::GoogleApiKey,
    );

    let npm = synth_npm();
    assert_detected_and_redacted(
        &format!("//registry.npmjs.org/:_authToken={npm}"),
        &npm,
        SecretKind::NpmToken,
    );

    let pypi = synth_pypi();
    assert_detected_and_redacted(&format!("upload_cred={pypi}"), &pypi, SecretKind::PyPiToken);

    let pem_rsa = synth_pem_complete("RSA ", "\n");
    assert_detected_and_redacted(
        &format!("before {pem_rsa} after"),
        &pem_rsa,
        SecretKind::PemPrivateKey,
    );

    let pem_pkcs8_crlf = synth_pem_complete("", "\r\n");
    assert_detected_and_redacted(
        &format!("{pem_pkcs8_crlf}\r\ndone"),
        &pem_pkcs8_crlf,
        SecretKind::PemPrivateKey,
    );

    let jwt = synth_jwt();
    assert_detected_and_redacted(
        &format!("Authorization: Bearer {jwt}."),
        &jwt,
        SecretKind::JwtToken,
    );

    let he_val = synth_high_entropy_value();
    assert_detected_and_redacted(
        &format!("api_key = \"{he_val}\""),
        &he_val,
        SecretKind::HighEntropyAssignment,
    );
}

#[test]
fn detects_truncated_pem_private_key_from_header_to_eof() {
    let pem = synth_pem_truncated();
    let doc = format!("line1\n{pem}");
    let (redacted_bytes, findings) = redact_detected_secrets(doc.as_bytes());
    let redacted = String::from_utf8(redacted_bytes).expect("utf8");

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, SecretKind::PemPrivateKey);
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].start, 6);
    assert_eq!(findings[0].end, doc.len());
    assert_eq!(findings[0].redacted_preview, "[PEM_PRIVATE_KEY]");
    assert_eq!(
        redacted,
        "line1\n[WARDLINE_PATTERN_REDACTED:pem_private_key]"
    );
}

#[test]
fn high_entropy_assignment_covers_all_keywords_and_syntaxes_without_shadowing_typed_tokens() {
    let val = synth_high_entropy_value();
    let cases = [
        format!("secret={val}"),
        format!("MY_TOKEN = \"{val}\""),
        format!("{{\"api_key\": \"{val}\"}}"),
        format!("apikey: '{val}'"),
        format!("dbPassword = \"{val}\""),
        format!("service_passwd: {val}"),
        format!("ssh_private_key = \"{val}\""),
        format!("X-Api-Key: Bearer {val}"),
    ];
    for case in cases {
        let findings = scan_bytes(case.as_bytes());
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for `{case}`, got {findings:?}"
        );
        assert_eq!(findings[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(&case[findings[0].start..findings[0].end], val.as_str());
    }

    // Typed tokens inside secret assignments MUST keep their specific SecretKind (never shadowed).
    let gh = synth_github_classic("ghp");
    let assigned_gh = format!("github_token = \"{gh}\"");
    let gh_findings = scan_bytes(assigned_gh.as_bytes());
    assert_eq!(gh_findings.len(), 1);
    assert_eq!(gh_findings[0].kind, SecretKind::GitHubToken);
    assert_eq!(
        &assigned_gh[gh_findings[0].start..gh_findings[0].end],
        gh.as_str()
    );

    let jwt = synth_jwt();
    let assigned_jwt = format!("token: \"{jwt}\"");
    let jwt_findings = scan_bytes(assigned_jwt.as_bytes());
    assert_eq!(jwt_findings.len(), 1);
    assert_eq!(jwt_findings[0].kind, SecretKind::JwtToken);
}

// =========================================================================
// 2. Zero false positives on dummies, Wardline handles/markers, & source code
// =========================================================================

#[test]
fn zero_false_positives_on_dummy_low_entropy_strings() {
    let dummy_aws_zero = format!("{}{}", join_parts(&["AK", "IA"]), "0".repeat(16));
    let dummy_aws_x = format!("{}{}", join_parts(&["AS", "IA"]), "X".repeat(16));
    let dummy_gh = format!("{}{}", join_parts(&["ghp", "_"]), "a".repeat(36));
    let dummy_stripe = format!("{}{}", join_parts(&["sk", "_live_"]), "0".repeat(28));
    let dummy_stripe_test = join_parts(&["sk", "_test_", "9fK2mP7xQ4vL8nR1wT6yB3cH5zD0"]);
    let dummy_stripe_pub = join_parts(&["pk", "_live_", "9fK2mP7xQ4vL8nR1wT6yB3cH5zD0"]);
    let dummy_ant = format!("{}{}", join_parts(&["sk", "-ant-"]), "x".repeat(30));
    let dummy_oai = format!("{}{}", join_parts(&["sk", "-proj-"]), "b".repeat(30));
    let dummy_slack = format!("{}{}", join_parts(&["xoxb", "-"]), "1".repeat(24));
    let dummy_google = format!("{}{}", join_parts(&["AI", "za"]), "a".repeat(35));
    let dummy_npm = format!("{}{}", join_parts(&["npm", "_"]), "0".repeat(36));
    let dummy_pypi = format!("{}{}", join_parts(&["pypi", "-AgEI"]), "a".repeat(44));
    let dummy_jwt = format!(
        "{}.{}.{}",
        join_parts(&["eyJ", "aaaaaaaaaaa"]),
        join_parts(&["eyJ", "bbbbbbbbbbb"]),
        "c".repeat(40)
    );

    let corpus = [
        dummy_aws_zero,
        dummy_aws_x,
        dummy_gh,
        dummy_stripe,
        dummy_stripe_test,
        dummy_stripe_pub,
        dummy_ant,
        dummy_oai,
        dummy_slack,
        dummy_google,
        dummy_npm,
        dummy_pypi,
        dummy_jwt,
    ]
    .join("\n");

    let findings = scan_bytes(corpus.as_bytes());
    assert!(
        findings.is_empty(),
        "dummy corpus triggered false positives: {findings:?}"
    );
}

#[test]
fn zero_false_positives_on_wardline_markers_opaque_handles_placeholders_and_code() {
    let pub_cert = join_parts(&[
        "-----BEGIN ",
        "CERTIFICATE-----\n",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n",
        "-----END ",
        "CERTIFICATE-----",
    ]);
    let pub_key = join_parts(&[
        "-----BEGIN ",
        "PUBLIC KEY-----\n",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n",
        "-----END ",
        "PUBLIC KEY-----",
    ]);

    // Word-boundary negatives (embedded inside larger identifiers or wrong exact length).
    let aws_embedded = format!("MY_{}", synth_aws_akia());
    let aws_too_long = format!("{}Z", synth_aws_akia());
    let google_too_long = format!("{}Z", synth_google_api_key());
    let npm_with_underscore = format!("{}_suffix", synth_npm());

    let benign = format!(
        r#"
        api_key = "[WARDLINE_REDACTED]"
        token = "[WARDLINE_REDACTED:gh_main]"
        secret = "[WARDLINE_PATTERN_REDACTED:github_token]"
        private_key = "wl://cap/0123456789abcdef0123456789abcdef"
        auth_token: wl://cap/9f8e7d6c5b4a3210fedcba9876543210

        secret = "example_9fK2mP7xQ4vL8nR1wT6yB3cH5zD0"
        password = "changeme_9fK2mP7xQ4vL8nR1wT6yB3cH5zD0"
        api_key = "your_token_here_9fK2mP7xQ4vL8nR1"
        token = "placeholder_value_9fK2mP7xQ4vL8nR1"
        passwd = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        token = "short123"
        password = "Must contain 1 uppercase, 1 digit, and 1 symbol!"
        api_key = "${{PRODUCTION_API_KEY_FROM_ENV}}"
        secret_path = "/var/lib/wardline/vault/a1b2c3d4e5f6g7h8i9j0"
        token = "https://auth.example.org/oauth2/v1/9fK2mP7xQ4vL8nR1"

        fn parse_token(input: &str) -> Option<String> {{
            let token = std::env::var("WARDLINE_TOKEN").ok()?;
            let api_key = request.headers().get("x-api-key");
            if token == "expected_test_sentinel_9fK2mP7xQ4" {{
                return Some(token);
            }}
            None
        }}

        {aws_embedded}
        {aws_too_long}
        {google_too_long}
        {npm_with_underscore}
        {pub_cert}
        {pub_key}
        "#
    );

    let findings = scan_bytes(benign.as_bytes());
    assert!(
        findings.is_empty(),
        "benign source/markers triggered false positives: {findings:?}"
    );
}

// =========================================================================
// 3. Multi-line offsets, entropy math, non-UTF-8 bytes, and JSON safety
// =========================================================================

#[test]
fn shannon_entropy_bits_matches_expected_reference_values() {
    assert!(shannon_entropy_bits(b"").abs() < 1e-12);
    assert!(shannon_entropy_bits(b"aaaaaaaaaaaaaaaaaaaa").abs() < 1e-12);
    assert!((shannon_entropy_bits(b"abababab") - 1.0).abs() < 1e-9);
    assert!((shannon_entropy_bits(b"0123456789abcdef") - 4.0).abs() < 1e-9);
}

#[test]
fn multiline_scan_tracks_exact_lines_and_handles_non_utf8_bytes() {
    let aws = synth_aws_akia();
    let gh = synth_github_classic("ghp");
    let mut payload = Vec::new();
    payload.extend_from_slice(b"line1 ok\n");
    payload.extend_from_slice(&[0xFF, 0xFE, b' ']);
    payload.extend_from_slice(aws.as_bytes());
    payload.extend_from_slice(b" \x80\nline3 clean\n");
    payload.extend_from_slice(gh.as_bytes());
    payload.extend_from_slice(b"\n");

    let (redacted, findings) = redact_detected_secrets(&payload);
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].kind, SecretKind::AwsAccessKeyId);
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[1].kind, SecretKind::GitHubToken);
    assert_eq!(findings[1].line, 4);
    assert!(findings[0].end <= findings[1].start);

    // Ensure raw secrets do not appear anywhere in the redacted byte buffer.
    assert!(!redacted.windows(aws.len()).any(|w| w == aws.as_bytes()));
    assert!(!redacted.windows(gh.len()).any(|w| w == gh.as_bytes()));
}

// =========================================================================
// 4. Workspace directory scanning (skip lists, binary NUL, limits, symlinks)
// =========================================================================

#[test]
fn scan_workspace_dir_detects_nested_secrets_skips_excluded_and_binary_and_never_follows_symlinks()
{
    let root = TempDirGuard::new("workspace-root");
    let outside = TempDirGuard::new("workspace-outside");

    let nested_secret = synth_anthropic();
    let skipped_secret = synth_github_classic("ghp");
    let binary_secret = synth_openai();
    let outside_secret = synth_stripe("sk");

    // 1. Legitimate nested text file with a secret + clean source file.
    let nested_dir = root.path.join("nested").join("config");
    fs::create_dir_all(&nested_dir).expect("create nested dir");
    fs::write(
        nested_dir.join("app.env"),
        format!("APP_NAME=wardline\nANTHROPIC_KEY={nested_secret}\n"),
    )
    .expect("write nested secret file");

    let src_dir = root.path.join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    fs::write(src_dir.join("main.rs"), "fn main() { println!(\"ok\"); }\n")
        .expect("write clean file");

    // 2. Excluded directories MUST all be skipped.
    for excluded in [".git", "target", "node_modules", ".zig-cache", "zig-out"] {
        let dir = root.path.join(excluded);
        fs::create_dir_all(&dir).expect("create excluded dir");
        fs::write(dir.join("leaked.txt"), &skipped_secret).expect("write excluded file");
    }

    // 3. Binary file containing a NUL byte MUST be skipped.
    let mut bin_payload = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0x01];
    bin_payload.extend_from_slice(binary_secret.as_bytes());
    fs::write(root.path.join("blob.bin"), &bin_payload).expect("write binary file");

    // 4. Oversized file exceeding max_file_bytes MUST be skipped.
    let oversized = format!("{}{}", "x".repeat(4096), synth_npm());
    fs::write(root.path.join("huge.txt"), oversized).expect("write huge file");

    // 5. External directory & secret file pointed to by symlinks inside root.
    let outside_file = outside.path.join("outside_secret.txt");
    fs::write(&outside_file, format!("billing={outside_secret}\n")).expect("write outside secret");

    let linked_file = root.path.join("linked_secret.txt");
    let linked_dir = root.path.join("linked_outside_dir");
    let file_link_created = create_symlink_file(&outside_file, &linked_file);
    let dir_link_created = create_symlink_dir(&outside.path, &linked_dir);
    #[cfg(unix)]
    {
        assert!(file_link_created, "unix symlink file creation must succeed");
        assert!(dir_link_created, "unix symlink dir creation must succeed");
    }

    let report = scan_workspace_dir(&root.path, 100, 2048).expect("scan workspace");

    assert_eq!(report.files_scanned, 2, "expected app.env + main.rs only");
    let expected_min_skipped = 2 + usize::from(file_link_created) + usize::from(dir_link_created);
    assert!(
        report.files_skipped >= expected_min_skipped,
        "expected >= {expected_min_skipped} skipped files, got {}",
        report.files_skipped
    );

    assert_eq!(report.findings.len(), 1, "findings: {:?}", report.findings);
    let hit: &FileSecretFinding = &report.findings[0];
    let finding: &SecretFinding = &hit.finding;
    assert_eq!(hit.rel_path, "nested/config/app.env");
    assert_eq!(finding.kind, SecretKind::AnthropicApiKey);
    assert_eq!(finding.line, 2);

    // Serialized report JSON MUST NEVER expose any raw secret values.
    let report_json = serde_json::to_string(&report).expect("serialize report");
    assert!(!report_json.contains(&nested_secret));
    assert!(!report_json.contains(&skipped_secret));
    assert!(!report_json.contains(&binary_secret));
    assert!(!report_json.contains(&outside_secret));

    let roundtrip: WorkspaceScanReport =
        serde_json::from_str(&report_json).expect("deserialize report");
    assert_eq!(roundtrip, report);

    // Also verify passing a symlink directory directly as root never follows it.
    if dir_link_created {
        let sym_report = scan_workspace_dir(&linked_dir, 100, 2048).expect("scan symlink root");
        assert_eq!(sym_report.files_scanned, 0);
        assert_eq!(sym_report.files_skipped, 1);
        assert!(sym_report.findings.is_empty());
    }
}

#[test]
fn scan_workspace_dir_respects_max_files_limit() {
    let root = TempDirGuard::new("max-files");
    for idx in 0..5 {
        fs::write(
            root.path.join(format!("file_{idx}.txt")),
            format!("clean content {idx}\n"),
        )
        .expect("write file");
    }

    let report = scan_workspace_dir(&root.path, 2, 1024).expect("scan with cap");
    assert_eq!(report.files_scanned, 2);
    assert!(report.files_skipped >= 3);
    assert!(report.findings.is_empty());
}

// =========================================================================
// 5. v1.1 Hardening Regressions (A2-H7, A2-H8, A2-M5, A2-M6, A2-L1)
// =========================================================================

#[test]
fn protected_spans_do_not_suppress_smuggled_secrets_or_enclosing_pem_blocks() {
    // 1. Forged wl://cap/<secret> MUST NOT be swallowed as an opaque handle.
    let gh = synth_github_classic("ghp");
    let forged_handle_structured = format!("wl://cap/{gh}");
    let (redacted_bytes, findings) = redact_detected_secrets(forged_handle_structured.as_bytes());
    let redacted = String::from_utf8(redacted_bytes).expect("utf8");
    assert_eq!(findings.len(), 1, "expected GitHubToken, got {findings:?}");
    assert_eq!(findings[0].kind, SecretKind::GitHubToken);
    assert!(!redacted.contains(&gh));

    // 2. Valid 32-hex handle followed by /<secret> preserves handle and still catches secret.
    let valid_handle = "wl://cap/0123456789abcdef0123456789abcdef";
    let chained = format!("{valid_handle}/{gh}");
    let (chained_redacted_bytes, chained_findings) = redact_detected_secrets(chained.as_bytes());
    let chained_redacted = String::from_utf8(chained_redacted_bytes).expect("utf8");
    assert_eq!(chained_findings.len(), 1);
    assert_eq!(chained_findings[0].kind, SecretKind::GitHubToken);
    assert!(chained_redacted.contains(valid_handle));
    assert!(!chained_redacted.contains(&gh));

    // 3. Forged wl://cap/<high-entropy> in an assignment MUST NOT be skipped.
    let he_val = synth_high_entropy_value();
    let forged_assign = format!("api_key = \"wl://cap/{he_val}\"");
    let he_findings = scan_bytes(forged_assign.as_bytes());
    assert_eq!(
        he_findings.len(),
        1,
        "forged wl://cap assignment should be caught: {he_findings:?}"
    );
    assert_eq!(he_findings[0].kind, SecretKind::HighEntropyAssignment);

    // 4. [WARDLINE_REDACTED] or a valid handle embedded INSIDE a PEM private key MUST NOT
    // suppress detection of the enclosing PEM block.
    let pem_with_markers = join_parts(&[
        "-----BEGIN ",
        "RSA ",
        "PRIVATE KEY-----\n",
        "MIIEpAIBAAKCAQEA9fK2mP7xQ4vL8nR1\n",
        "[WARDLINE_REDACTED]\n",
        valid_handle,
        "\n",
        "wT6yB3cH5zD0jS2aE4uI9kM3nP0qR5sT\n",
        "-----END ",
        "RSA ",
        "PRIVATE KEY-----",
    ]);
    let (pem_redacted_bytes, pem_findings) = redact_detected_secrets(pem_with_markers.as_bytes());
    let pem_redacted = String::from_utf8(pem_redacted_bytes).expect("utf8");
    assert_eq!(
        pem_findings.len(),
        1,
        "expected enclosing PemPrivateKey finding, got {pem_findings:?}"
    );
    assert_eq!(pem_findings[0].kind, SecretKind::PemPrivateKey);
    assert_eq!(pem_redacted, "[WARDLINE_PATTERN_REDACTED:pem_private_key]");
    let (second_pass, second_findings) = redact_detected_secrets(pem_redacted.as_bytes());
    assert!(second_findings.is_empty());
    assert_eq!(second_pass, pem_redacted.as_bytes());
}

#[test]
fn pathological_repeated_prefix_runs_linear_time_without_quadratic_dos() {
    let prefix = join_parts(&["xoxb", "-"]);
    let pathological = prefix.repeat(20_000);

    let start = Instant::now();
    let findings = scan_bytes(pathological.as_bytes());
    let elapsed = start.elapsed();

    assert!(findings.is_empty());
    assert!(
        elapsed < Duration::from_millis(100),
        "repeated prefix scan took {elapsed:?}, expected < 100ms (linear O(N))"
    );

    // A real token after a long repeated prefix run is still detected.
    let real_stripe = synth_stripe("sk");
    let with_tail_secret = format!("{pathological} {real_stripe}");
    let tail_findings = scan_bytes(with_tail_secret.as_bytes());
    assert_eq!(
        tail_findings.len(),
        1,
        "expected trailing StripeSecretKey, got {tail_findings:?}"
    );
    assert_eq!(tail_findings[0].kind, SecretKind::StripeSecretKey);
    assert_eq!(
        &with_tail_secret[tail_findings[0].start..tail_findings[0].end],
        real_stripe.as_str()
    );
}

#[test]
fn long_unquoted_high_entropy_assignment_redacts_completely_without_tail_leak_and_is_idempotent() {
    // 54-char high-entropy alphabet without '_', '-', '.', 'I', 'e', 'E' so synthetic output
    // cannot accidentally match structured token prefixes or placeholder substrings.
    const ALPHABET: &[u8] = b"ABCDFGJKLMNPQRSTUVWXYZabcdfghijkmnopqrstuvwxyz23456789";
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut long_secret = String::with_capacity(600);
    for _ in 0..600 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        long_secret.push(ALPHABET[(state as usize) % ALPHABET.len()] as char);
    }
    assert_eq!(long_secret.len(), 600);

    let input = format!("api_key={long_secret}\nnext=ok");
    let (redacted_bytes, findings) = redact_detected_secrets(input.as_bytes());
    let redacted = String::from_utf8(redacted_bytes).expect("utf8");

    assert_eq!(findings.len(), 1, "findings: {findings:?}");
    assert_eq!(findings[0].kind, SecretKind::HighEntropyAssignment);
    assert_eq!(
        &input[findings[0].start..findings[0].end],
        long_secret.as_str()
    );
    assert_eq!(
        redacted,
        "api_key=[WARDLINE_PATTERN_REDACTED:high_entropy_assignment]\nnext=ok"
    );
    assert!(!redacted.contains(&long_secret[512..]));

    // Strictly idempotent on second pass.
    let (second_bytes, second_findings) = redact_detected_secrets(redacted.as_bytes());
    assert!(second_findings.is_empty());
    assert_eq!(second_bytes, redacted.as_bytes());
}

#[test]
fn detects_authorization_and_proxy_authorization_headers_only_with_auth_schemes() {
    let val = synth_high_entropy_value();
    let basic_val = format!("{val}==");

    let detected_cases = [
        (format!("Authorization: Bearer {val}"), val.as_str()),
        (
            format!("authorization: Basic {basic_val}"),
            basic_val.as_str(),
        ),
        (format!("Proxy-Authorization: Bearer {val}"), val.as_str()),
        (
            format!("proxy_authorization = \"Token {val}\""),
            val.as_str(),
        ),
        (
            format!("{{\"Authorization\": \"Bearer {val}\"}}"),
            val.as_str(),
        ),
    ];
    for (line, expected_secret) in detected_cases {
        let findings = scan_bytes(line.as_bytes());
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for `{line}`, got {findings:?}"
        );
        assert_eq!(findings[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(&line[findings[0].start..findings[0].end], expected_secret);
    }

    // Without one of the explicit AUTH_SCHEMES (bearer/token/basic), generic authorization fields
    // must not trigger false positives.
    let benign_auth = format!(
        "authorization = \"{val}\"\nProxy-Authorization: Digest {val}\nAuthorization: Bearer wl://cap/0123456789abcdef0123456789abcdef\n"
    );
    let benign_findings = scan_bytes(benign_auth.as_bytes());
    assert!(
        benign_findings.is_empty(),
        "unexpected findings for non-scheme/handle authorization lines: {benign_findings:?}"
    );
}

#[test]
fn scan_workspace_dir_bounds_traversal_depth_above_64() {
    let root = TempDirGuard::new("d");
    let mut cur = root.path.clone();
    for level in 1..=66 {
        cur = cur.join("a");
        fs::create_dir(&cur).expect("create nested dir level");
        if level == 64 {
            fs::write(cur.join("ok.txt"), "clean file at depth 64\n").expect("write depth 64 file");
        }
    }
    fs::write(cur.join("s.txt"), format!("leaked={}\n", synth_anthropic()))
        .expect("write deep file beyond depth limit");

    let report = scan_workspace_dir(&root.path, 500, 4096).expect("scan deep workspace");
    assert_eq!(
        report.files_scanned, 1,
        "only file at depth 64 should be scanned"
    );
    assert!(
        report.files_skipped >= 1,
        "directories deeper than MAX_SCAN_DEPTH must be skipped"
    );
    assert!(
        report.findings.is_empty(),
        "secret beyond depth 64 must not be traversed: {:?}",
        report.findings
    );
}

// =========================================================================
// 6. Session 3 Hardening Regressions (S3B-H1, S3B-M6)
// =========================================================================

#[test]
fn s3b_h1_blocks_forged_redacted_markers_while_preserving_legitimate_markers() {
    let gh = synth_github_classic("ghp");
    let aws = synth_aws_akia();
    let stripe = synth_stripe("sk");
    let he = synth_high_entropy_value();

    // 1. Structured tokens smuggled inside forged [WARDLINE_REDACTED:<secret>] MUST be caught.
    for (forged, raw, expected_kind) in [
        (
            format!("[WARDLINE_REDACTED:{gh}]"),
            gh.as_str(),
            SecretKind::GitHubToken,
        ),
        (
            format!("[WARDLINE_REDACTED:{aws}]"),
            aws.as_str(),
            SecretKind::AwsAccessKeyId,
        ),
        (
            format!("[WARDLINE_REDACTED:{stripe}]"),
            stripe.as_str(),
            SecretKind::StripeSecretKey,
        ),
        (
            format!("[WARDLINE_PATTERN_REDACTED:{gh}]"),
            gh.as_str(),
            SecretKind::GitHubToken,
        ),
    ] {
        let (redacted_bytes, findings) = redact_detected_secrets(forged.as_bytes());
        let redacted = String::from_utf8(redacted_bytes).expect("utf8");
        assert_eq!(
            findings.len(),
            1,
            "forged marker `{forged}` bypassed scanner: {findings:?}"
        );
        assert_eq!(findings[0].kind, expected_kind);
        assert_eq!(&forged[findings[0].start..findings[0].end], raw);
        assert!(
            !redacted.contains(raw),
            "raw secret leaked from forged marker: {redacted}"
        );
    }

    // 2. High-entropy secret smuggled as a strictly interior sub-span inside forged markers
    // MUST NOT be suppressed by the outer bracketed span.
    for forged_he in [
        format!("[WARDLINE_REDACTED:api_key:{he}]"),
        format!("[WARDLINE_PATTERN_REDACTED:api_key:{he}]"),
    ] {
        let (redacted_bytes, findings) = redact_detected_secrets(forged_he.as_bytes());
        let redacted = String::from_utf8(redacted_bytes).expect("utf8");
        assert_eq!(
            findings.len(),
            1,
            "interior high-entropy secret in `{forged_he}` was wrongly suppressed: {findings:?}"
        );
        assert_eq!(findings[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(&forged_he[findings[0].start..findings[0].end], he.as_str());
        assert!(!redacted.contains(&he));
    }

    // 3. Legitimate redaction markers (all 12 pattern kinds, grant markers, opaque handles)
    // MUST still produce 0 false positives.
    let all_kinds = [
        SecretKind::AwsAccessKeyId,
        SecretKind::GitHubToken,
        SecretKind::StripeSecretKey,
        SecretKind::AnthropicApiKey,
        SecretKind::OpenAiApiKey,
        SecretKind::SlackToken,
        SecretKind::GoogleApiKey,
        SecretKind::NpmToken,
        SecretKind::PyPiToken,
        SecretKind::PemPrivateKey,
        SecretKind::JwtToken,
        SecretKind::HighEntropyAssignment,
    ];
    let mut legit = String::from(
        "plain [WARDLINE_REDACTED] and [WARDLINE_REDACTED:github_ro]\n\
         api_key = \"[WARDLINE_REDACTED]\"\n\
         token = \"[WARDLINE_REDACTED:github_ro]\"\n\
         private_key = \"wl://cap/0123456789abcdef0123456789abcdef\"\n\
         Authorization: Bearer wl://cap/0123456789abcdef0123456789abcdef\n",
    );
    for kind in all_kinds {
        legit.push_str(&format!(
            "secret = \"[WARDLINE_PATTERN_REDACTED:{}]\"\n",
            kind.as_str()
        ));
    }
    let legit_findings = scan_bytes(legit.as_bytes());
    assert!(
        legit_findings.is_empty(),
        "legitimate markers/handles triggered false positives: {legit_findings:?}"
    );
}

#[cfg(unix)]
#[test]
fn s3b_m6_scan_workspace_dir_skips_unix_fifo_without_hanging_and_scans_siblings() {
    let root = TempDirGuard::new("fifo-e2e");
    let fifo = root.path.join("blocking.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let secret = synth_anthropic();
    fs::write(root.path.join("real.env"), format!("KEY={secret}\n")).expect("write sibling");

    let start = Instant::now();
    let report = scan_workspace_dir(&root.path, 50, 4096).expect("scan dir with fifo");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "workspace scan hung on FIFO"
    );
    assert_eq!(report.files_scanned, 1);
    assert!(report.files_skipped >= 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rel_path, "real.env");
    assert_eq!(report.findings[0].finding.kind, SecretKind::AnthropicApiKey);
}
