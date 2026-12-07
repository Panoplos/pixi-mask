// Behaviour tests: values we must mask, values we must leave alone.

use pixi_mask::engine::{self, Config, Scanner};

/// Deterministic filler so no test fixture looks like a real credential.
fn tok(seed: u64, len: usize, alphabet: &[u8]) -> String {
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mut s = String::new();
    for _ in 0..len {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        s.push(alphabet[((x >> 33) as usize) % alphabet.len()] as char);
    }
    s
}

fn alnum() -> &'static [u8] {
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
}

fn scanner() -> Scanner {
    Scanner::new(Vec::new())
}

fn configured(extra: bool, bare_entropy: bool, depth: usize) -> Scanner {
    let mut config = Config::new(Vec::new());
    config.extra = extra;
    config.bare_entropy = bare_entropy;
    config.depth = depth;
    Scanner::with_config(config)
}

fn hex_all(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

fn percent_all(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn masked(text: &str) -> String {
    let sc = scanner();
    let spans = sc.scan(text);
    engine::mask(text, &spans)
}

#[test]
fn every_rule_compiles() {
    let failed = scanner().verify();
    assert!(failed.is_empty(), "rules that do not compile: {failed:?}");
}

#[test]
fn provider_shapes_are_masked() {
    let cases: Vec<(&str, String)> = vec![
        ("openai", format!("sk-proj-{}", tok(1, 40, alnum()))),
        (
            "anthropic",
            format!("sk-ant-api03-{}AA", tok(2, 93, alnum())),
        ),
        ("github-pat", format!("ghp_{}", tok(3, 36, alnum()))),
        (
            "github-fine-grained",
            format!("github_pat_{}", tok(4, 82, alnum())),
        ),
        (
            "aws-access-key",
            format!("AKIA{}", tok(5, 16, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
        ),
        ("google-api-key", format!("AIza{}", tok(6, 35, alnum()))),
        (
            "slack-bot",
            format!("xoxb-{}-{}", tok(7, 12, b"0123456789"), tok(8, 24, alnum())),
        ),
        ("stripe", format!("sk_live_{}", tok(9, 24, alnum()))),
        (
            "sendgrid",
            format!("SG.{}.{}", tok(10, 22, alnum()), tok(11, 43, alnum())),
        ),
        ("npm", format!("npm_{}", tok(12, 36, alnum()))),
        ("gitlab", format!("glpat-{}", tok(13, 20, alnum()))),
        ("vercel", format!("vercel_token={}", tok(25, 24, alnum()))),
        (
            "openrouter",
            format!("sk-or-v1-{}", tok(26, 64, b"0123456789abcdef")),
        ),
        (
            "tailscale",
            format!(
                "tskey-auth-k{}CNTRL-{}",
                tok(27, 8, alnum()),
                tok(28, 32, alnum())
            ),
        ),
        // Providers gitleaks has no rule for.
        ("huggingface", format!("hf_{}", tok(14, 34, alnum()))),
        ("groq", format!("gsk_{}", tok(15, 52, alnum()))),
        ("xai", format!("xai-{}", tok(16, 80, alnum()))),
        ("supabase", format!("sbp_{}", tok(17, 40, alnum()))),
        ("docker", format!("dckr_pat_{}", tok(18, 27, alnum()))),
        (
            "postgres-dsn",
            format!(
                "postgres://app:{}@db.internal:5432/app",
                tok(19, 24, alnum())
            ),
        ),
        (
            "bearer-header",
            format!("Authorization: Bearer {}", tok(20, 40, alnum())),
        ),
        (
            "env-dump-uppercase-name",
            format!("OPENAI_API_KEY={}", tok(21, 48, b"0123456789abcdef")),
        ),
        (
            "env-dump-suffix-name",
            format!("BITDEER_API_KEY={}", tok(22, 48, b"0123456789abcdef")),
        ),
        (
            "yaml-nested-name",
            format!("aws_secret_access_key = \"{}\"", tok(23, 40, alnum())),
        ),
        (
            "client-secret",
            format!("client_secret=\"{}\"", tok(24, 40, alnum())),
        ),
    ];

    for (label, secret) in cases {
        let text = format!("config: {secret}\nnext line\n");
        let out = masked(&text);
        assert_ne!(out, text, "{label} was not masked");
        assert!(
            out.contains("…[REDACTED]"),
            "{label}: no mask marker in {out:?}"
        );
        assert!(
            !out.contains(&secret),
            "{label}: value still readable after masking"
        );
    }
}

#[test]
fn pem_block_is_masked() {
    let body = tok(31, 200, alnum());
    let text =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n");
    let out = masked(&text);
    assert!(!out.contains(&body));
}

#[test]
fn base64_wrapped_key_is_masked() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let inner = format!("OPENAI_API_KEY={}", tok(32, 48, b"0123456789ABCDEF"));
    let wrapped = STANDARD.encode(inner.as_bytes());
    let text = format!("payload: {wrapped}\n");
    let out = masked(&text);
    assert_ne!(out, text, "base64-wrapped key was not masked");
    assert!(!out.contains(&wrapped));
}

#[test]
fn assignment_name_survives_masking() {
    let value = tok(33, 48, b"0123456789abcdef");
    let text = format!("OPENAI_API_KEY={value}");
    let out = masked(&text);
    assert_eq!(out, format!("OPENAI_API_KEY={}…[REDACTED]", &value[..4]));
}

/// Debian package lines carry the version epoch in front of a colon, and apt
/// prints `passwd arm64 1:4.17…` for every download: reading that as
/// `key: value` masked whole apt-get logs in a cold cell build.
#[test]
fn debian_version_epochs_are_untouched() {
    let cases = [
        "Get:1 http://deb.debian.org/debian trixie-security/main arm64 passwd arm64 1:4.17.0-1+deb13u1\n",
        "Get:3 http://security.debian.org/debian-security trixie-security/main all passwd_1:4.17.0-1+deb13u1\n",
        "Unpacking passwd (1:4.17.0-1+deb13u1) over (1:4.17.0-1+deb13u1) ...\n",
    ];
    for text in cases {
        let out = masked(text);
        assert_eq!(out, text, "apt line was masked: {text:?}");
    }
}

/// The colon tightening must not lose `password: value` itself, with or
/// without a space, a suffix, or quotes.
#[test]
fn colon_assignments_are_still_masked() {
    let value = tok(34, 48, b"0123456789abcdef");
    for text in [
        format!("password: {value}\n"),
        format!("PASSWD: {value}\n"),
        format!("db_password: \"{value}\"\n"),
        format!("password : {value}\n"),
        format!("password_hash: {value}\n"),
    ] {
        let out = masked(&text);
        assert!(out.contains("…[REDACTED]"), "not masked: {out:?}");
        assert!(!out.contains(&value), "value readable: {out:?}");
    }
}

/// Things that look random but are not credentials. Masking these would eat
/// real content out of the model's context.
#[test]
fn benign_content_is_untouched() {
    let sha = tok(41, 40, b"0123456789abcdef");
    let sha256 = tok(42, 64, b"0123456789abcdef");
    let integrity = format!("sha512-{}", tok(43, 88, alnum()));
    let cases: Vec<(&str, String)> = vec![
        ("git-sha1", format!("commit {sha}\nAuthor: someone\n")),
        (
            "npm-integrity",
            format!("{{\"integrity\": \"{integrity}\", \"version\": \"1.2.3\"}}"),
        ),
        ("sha256-digest", format!("checksum: {sha256}\n")),
        (
            "prose",
            "The token bucket refills at 100 tokens per second; each API call costs one key. "
                .to_string(),
        ),
        (
            "placeholder",
            "api_key = \"your-api-key-here\"\nsecret: changeme-please-value\n".to_string(),
        ),
        (
            "code",
            "fn handle(req: &Request) -> Result<Response> {\n    let api_key = req.header(\"x-api-key\");\n    auth_check(&ctx, &api_key)?;\n    Ok(Response::new())\n}\n".to_string(),
        ),
        (
            "long-base64-asset",
            format!("data:image/png;base64,{}\n", tok(44, 400, alnum())),
        ),
        (
            "shard-ids",
            "shard-a1b2c3d4e5f6 worker-7f3c9a2b\n".to_string(),
        ),
        // A public OAuth client id is not a secret, and masking it removes a
        // constant the agent may need to read.
        (
            "public-client-id",
            "const CLIENT_ID = \"17e5f671-d194-4dfb-9706-5516cb48c098\";\n".to_string(),
        ),
    ];
    for (label, text) in cases {
        let out = masked(&text);
        assert_eq!(out, text, "{label} should not be masked");
    }
}

#[test]
fn masks_keep_char_boundaries() {
    let secret = format!("sk-proj-{}", tok(51, 40, alnum()));
    let text = format!("ünïcødé 秘密 🎉 {secret} tail\n");
    let out = masked(&text);
    assert!(!out.contains(&secret));
    assert!(out.starts_with("ünïcødé 秘密 🎉 "));
    assert!(out.ends_with(" tail\n"));
}

#[test]
fn known_values_are_masked_anywhere() {
    let value = "Zx8Kq2Lm4Np6Rt9Vw1Yb3C".to_string();
    let sc = Scanner::new(vec![value.clone()]);
    let text = format!("log line: using {value} for auth\n");
    let spans = sc.scan(&text);
    let out = engine::mask(&text, &spans);
    assert!(!out.contains(&value));
    assert!(out.contains("Zx8K…[REDACTED]"));
}

#[test]
fn findings_carry_line_numbers() {
    let secret = format!("ghp_{}", tok(61, 36, alnum()));
    let text = format!("line one\nline two\nkey {secret}\n");
    let spans = scanner().scan(&text);
    assert_eq!(spans.len(), 1);
    assert_eq!(engine::line_of(&text, spans[0].start), 3);
}

#[test]
fn entropy_basics() {
    assert!((engine::entropy(b"aaaaaaaa") - 0.0).abs() < 1e-9);
    assert!((engine::entropy(b"ab") - 1.0).abs() < 1e-9);
    let hex = tok(71, 64, b"0123456789abcdef");
    assert!(engine::entropy(hex.as_bytes()) <= 4.0);
}

/// `secret` is a keyword of a betterleaks rule; `secret_key` is another rule's
/// only keyword. An automaton that reports just the shorter match hides the
/// longer rule completely.
#[test]
fn rules_whose_keyword_extends_another_still_fire() {
    let value = format!("sk_{}", tok(81, 29, alnum()));
    let text = format!("'secret_key' => '{value}'");
    let spans = configured(false, false, 2).scan(&text);
    assert_eq!(spans.len(), 1, "spans: {spans:?}");
    assert_eq!(spans[0].rule, "freemius-secret-key");
}

#[test]
fn hex_and_percent_encoded_values_are_masked() {
    let plain = format!("OPENAI_API_KEY=sk-proj-{}", tok(82, 24, alnum()));
    for (label, encoded) in [("hex", hex_all(&plain)), ("percent", percent_all(&plain))] {
        let text = format!("dump {encoded}\n");
        let out = masked(&text);
        assert_ne!(out, text, "{label} was not masked");
        assert!(
            !out.contains(&encoded[4..]),
            "{label} run was masked in part"
        );
    }
}

/// The decoded bytes replace the encoded run in place, so the rule still sees
/// the assignment name in front of the value.
#[test]
fn a_decoded_segment_is_matched_in_its_context() {
    let plain = format!("OPENAI_API_KEY=sk-proj-{}", tok(83, 24, alnum()));
    let text = format!("token {}\n", hex_all(&plain));
    let spans = scanner().scan(&text);
    assert_eq!(spans.len(), 1, "spans: {spans:?}");
    assert_eq!(spans[0].rule, "hex");
}

#[test]
fn decode_depth_is_a_parameter() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let mut layer = format!("OPENAI_API_KEY=sk-proj-{}", tok(84, 24, alnum()));
    for _ in 0..3 {
        layer = STANDARD.encode(layer.as_bytes());
    }
    let text = format!("payload {layer}\n");
    assert!(
        configured(true, true, 2).scan(&text).is_empty(),
        "two rounds must not reach a third layer"
    );
    let deep = configured(true, true, 5).scan(&text);
    assert_eq!(deep.len(), 1, "spans: {deep:?}");
    assert_eq!(deep[0].rule, "base64");
}

/// Five nested percent encodings of one assignment: 11421 bytes, past the
/// default cap, so the default scan reports it unread and the rule never runs;
/// with the cap raised it decodes all five layers inside the context.
#[test]
fn an_oversized_run_is_reported_and_a_larger_cap_reads_it() {
    let mut layer = format!("OPENAI_API_KEY=sk-proj-{}", tok(86, 24, alnum()));
    for _ in 0..5 {
        layer = percent_all(&layer);
    }
    assert!(layer.len() > 8000, "fixture is {} bytes", layer.len());
    let text = format!("payload {layer}\n");

    let default = configured(true, false, 5).report(&text);
    assert!(default.spans.is_empty(), "spans: {:?}", default.spans);
    assert_eq!(default.skipped.len(), 1, "skipped: {:?}", default.skipped);
    assert_eq!(default.skipped[0].rule, "percent");
    assert_eq!(default.skipped[0].len(), layer.len());
    assert!(default.complete);

    let mut config = Config::new(Vec::new());
    config.bare_entropy = false;
    config.depth = 5;
    config.max_decode_run = 64 * 1024;
    let report = Scanner::with_config(config).report(&text);
    assert!(report.skipped.is_empty(), "skipped: {:?}", report.skipped);
    assert_eq!(report.spans.len(), 1, "spans: {:?}", report.spans);
    assert_eq!(report.spans[0].rule, "percent");
    assert!(report.complete);
}

/// The percent pattern also matches plain paths; a long run with no `%XX`
/// escape is not an unread encoded segment and must not be refused as one.
#[test]
fn a_long_plain_run_is_not_reported_as_an_unread_encoded_segment() {
    let text = format!("https://example.com/{}", "a/".repeat(4500));
    let report = configured(true, false, 2).report(&text);
    assert!(report.skipped.is_empty(), "skipped: {:?}", report.skipped);
    assert!(report.complete);
}

/// More decodable segments than the decode budget leaves the tail unread; the
/// report says so instead of looking like a clean scan.
#[test]
fn a_spent_decode_budget_is_reported_incomplete() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let block = STANDARD.encode(format!("OPENAI_API_KEY=sk-proj-{}", tok(87, 20, alnum())));
    let text = format!("{block}\n").repeat(5000);
    let report = configured(true, false, 2).report(&text);
    assert!(!report.complete, "5000 segments did not exceed the budget");
}

/// base64 of ordinary prose and a detached private-key body are the two false
/// refusals the keyword-free rule causes; both are off in this configuration.
#[test]
fn the_heuristic_rules_can_be_dropped() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let prose = STANDARD.encode(b"the loader reads a file and returns it");
    assert!(
        !scanner().scan(&prose).is_empty(),
        "default masks base64 prose"
    );
    assert!(configured(false, false, 2).scan(&prose).is_empty());

    let body = tok(85, 64, alnum());
    assert!(
        !scanner().scan(&body).is_empty(),
        "default masks a bare blob"
    );
    assert!(configured(false, false, 2).scan(&body).is_empty());
}

#[test]
fn a_checked_scanner_compiles_every_rule_up_front() {
    assert!(Scanner::checked(Config::new(Vec::new())).is_ok());
}

#[test]
fn scan_bytes_matches_scan() {
    let text = format!("a ghp_{} b\n", tok(86, 36, alnum()));
    let sc = scanner();
    assert_eq!(sc.scan(&text), sc.scan_bytes(text.as_bytes()));
}

/// A service shares one scanner across its workers.
#[test]
fn a_scanner_can_be_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Scanner>();
}
