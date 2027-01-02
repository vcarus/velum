#![forbid(unsafe_code)]

//! Documentation consistency gate: verifies MSRV parity across `Cargo.toml`, `README.md`, and
//! `.github/workflows/ci.yml`, confirms every markdown anchor link resolves, checks coverage of
//! `[General]` keys, proxy types, ciphers, `velumctl` subcommands, and Unix sockets, and enforces
//! single-line unwrapped prose paragraphs across `README.md`, `SECURITY.md`, and `docs/*.md`
//! (V001).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const ANCHOR_FLOOR: usize = 6;

const ALL_GENERAL_KEYS: &[&str] = &[
    "http-listen",
    "socks5-listen",
    "mtproto-listen",
    "mtproto-secret",
    "allow-wifi-access",
    "ipv6",
    "ipv6-vif",
    "vif-lockdown",
    "include-all-networks",
    "include-local-networks",
    "tun-excluded-routes",
    "skip-proxy",
    "exclude-simple-hostnames",
    "hijack-dns",
    "dns-server",
    "encrypted-dns-server",
    "rule-dns-server",
    "always-real-ip",
    "read-etc-hosts",
    "use-local-host-item-for-proxy",
    "block-quic",
    "udp-policy-not-supported-behaviour",
    "loglevel",
    "geoip-maxmind-url",
    "internet-test-url",
    "proxy-test-url",
    "proxy-test-udp",
    "test-timeout",
];

const ALL_PROXY_TYPES: &[&str] = &["bauta", "masque", "ss"];

const ALL_PROXY_GROUP_TYPES: &[&str] = &["select", "smart"];

const ALL_SHADOWSOCKS_CIPHERS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

const ALL_RULE_KEYWORDS: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-SET",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "IP-ASN",
    "PROCESS-NAME",
    "DEST-PORT",
    "SRC-IP",
    "IN-PORT",
    "PROTOCOL",
    "RULE-SET",
    "AND",
    "OR",
    "NOT",
    "FINAL",
];

const ALL_VELUMCTL_SUBCOMMANDS: &[&str] = &[
    "status",
    "doctor",
    "check",
    "import-surge",
    "reload",
    "policies",
    "select",
    "test-policy",
    "test-group",
    "tg-link",
    "connections",
    "kill-flow",
    "drain",
    "test-rule",
    "probe-dns",
    "logs",
    "log-level",
    "profile",
    "export-env",
    "diagnostics",
    "lockdown",
    "captive-bypass",
    "enhanced-mode",
    "system-proxy",
    "mode",
    "update-resources",
    "module",
    "rule",
    "config",
    "dns",
    "http-probe",
    "geoip",
    "policy",
    "pcap",
    "performance",
    "traffic-stats",
];

const ALL_UNIX_SOCKETS: &[&str] = &[
    "/var/run/velum/daemon/velumd.sock",
    "/var/run/velum/helper-engine.sock",
    "/var/run/velum/helper-admin.sock",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn tracked_markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![root.join("README.md"), root.join("SECURITY.md")];
    let docs_dir = root.join("docs");
    let mut doc_paths: Vec<PathBuf> = fs::read_dir(&docs_dir)
        .expect("read docs/")
        .map(|entry| entry.expect("docs entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
        .collect();
    doc_paths.sort();
    files.extend(doc_paths);
    files
}

fn workspace_msrv(root: &Path) -> String {
    let manifest = read_text(&root.join("Cargo.toml"));
    for line in manifest.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("rust-version = \"")
            && let Some(ver) = rest.strip_suffix('"')
        {
            return ver.to_owned();
        }
    }
    panic!("Cargo.toml must declare rust-version");
}

fn github_slug(heading: &str) -> String {
    let mut slug = String::new();
    for ch in heading.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            slug.push('_');
        } else if ch == ' ' || ch == '-' {
            slug.push('-');
        }
    }
    slug
}

fn heading_slugs(markdown: &str) -> BTreeSet<String> {
    let mut slugs = BTreeSet::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            let text = trimmed.trim_start_matches('#');
            if text.starts_with(' ') {
                slugs.insert(github_slug(text));
            }
        }
    }
    slugs
}

fn extract_anchor_links(markdown: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut cursor = line;
        while let Some(open) = cursor.find("](") {
            let after = &cursor[open + 2..];
            let Some(close) = after.find(')') else {
                break;
            };
            let target = &after[..close];
            if !target.starts_with("http://")
                && !target.starts_with("https://")
                && let Some((file_part, anchor)) = target.split_once('#')
            {
                links.push((file_part.to_owned(), anchor.to_owned()));
            }
            cursor = &after[close + 1..];
        }
    }
    links
}

fn is_ordered_list_item(trimmed: &str) -> bool {
    let digit_count = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count == 0 {
        return false;
    }
    let rest = &trimmed[digit_count..];
    rest.starts_with(". ") || rest.starts_with(") ")
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3 && (bytes.iter().all(|&b| b == b'-') || bytes.iter().all(|&b| b == b'*'))
}

fn is_plain_prose_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('#')
        || trimmed.starts_with('>')
        || trimmed.starts_with('|')
        || trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || trimmed.starts_with("+ ")
        || is_ordered_list_item(trimmed)
        || is_horizontal_rule(trimmed)
    {
        return false;
    }
    true
}

#[test]
fn msrv_matches_across_manifest_readme_and_ci() {
    let root = repo_root();
    let msrv = workspace_msrv(&root);

    let readme = read_text(&root.join("README.md"));
    let expected_readme = format!("MSRV `{msrv}`");
    assert!(
        readme.contains(&expected_readme),
        "README.md must mention {expected_readme}"
    );

    let ci = read_text(&root.join(".github/workflows/ci.yml"));
    let expected_env = format!("MSRV: \"{msrv}\"");
    let expected_toolchain = format!("dtolnay/rust-toolchain@{msrv}");
    assert!(
        ci.contains(&expected_env),
        ".github/workflows/ci.yml must declare {expected_env}"
    );
    assert!(
        ci.contains(&expected_toolchain),
        ".github/workflows/ci.yml must use {expected_toolchain}"
    );
}

#[test]
fn markdown_anchor_links_resolve() {
    let root = repo_root();
    let sources = tracked_markdown_files(&root);

    let mut checked = 0usize;
    for source in &sources {
        let text = read_text(source);
        let base_dir = source.parent().unwrap_or(&root);
        for (file_part, anchor) in extract_anchor_links(&text) {
            let target_path = if file_part.is_empty() {
                source.clone()
            } else {
                base_dir.join(&file_part)
            };
            let target_text = read_text(&target_path);
            let slugs = heading_slugs(&target_text);
            assert!(
                slugs.contains(&anchor),
                "{} links to missing anchor #{anchor} in {}",
                source.display(),
                target_path.display()
            );
            checked += 1;
        }
    }

    assert!(
        checked >= ANCHOR_FLOOR,
        "expected at least {ANCHOR_FLOOR} anchor links across README.md and docs/, found {checked}"
    );
}

#[test]
fn dependabot_auto_merge_paths_match_allowlist_verbatim() {
    let root = repo_root();
    let wf = read_text(&root.join(".github/workflows/dependabot-auto-merge.yml"));

    let mut trigger_paths = Vec::new();
    let mut in_paths = false;
    for line in wf.lines() {
        let trimmed = line.trim();
        if trimmed == "paths:" {
            in_paths = true;
            continue;
        }
        if in_paths {
            if let Some(item) = trimmed.strip_prefix("- ") {
                trigger_paths.push(item.trim().to_owned());
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                break;
            }
        }
    }
    assert!(
        !trigger_paths.is_empty(),
        "dependabot-auto-merge.yml must declare on.pull_request.paths"
    );

    let (_, after_allowed) = wf
        .split_once("allowed='")
        .expect("dependabot-auto-merge.yml must define allowed='...'");
    let (allowed_block, _) = after_allowed
        .split_once('\'')
        .expect("allowed='...' block must close with single quote");
    let allowed_paths: Vec<String> = allowed_block
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    assert_eq!(
        trigger_paths, allowed_paths,
        "on.pull_request.paths and allowed='...' in dependabot-auto-merge.yml must match verbatim"
    );
}

#[test]
fn configuration_doc_covers_all_general_keys_protocols_and_ciphers() {
    let root = repo_root();
    let doc = read_text(&root.join("docs/configuration.md"));

    assert_eq!(
        ALL_GENERAL_KEYS.len(),
        28,
        "expected exactly 28 [General] keys in test list"
    );
    for key in ALL_GENERAL_KEYS {
        let needle = format!("`{key}`");
        assert!(
            doc.contains(&needle),
            "docs/configuration.md must document [General] key {needle}"
        );
    }

    for proto in ALL_PROXY_TYPES {
        let needle = format!("`{proto}`");
        assert!(
            doc.contains(&needle),
            "docs/configuration.md must document proxy type {needle}"
        );
    }

    for group in ALL_PROXY_GROUP_TYPES {
        let needle = format!("`{group}`");
        assert!(
            doc.contains(&needle),
            "docs/configuration.md must document proxy group type {needle}"
        );
    }

    for cipher in ALL_SHADOWSOCKS_CIPHERS {
        let needle = format!("`{cipher}`");
        assert!(
            doc.contains(&needle),
            "docs/configuration.md must document Shadowsocks cipher {needle}"
        );
    }

    assert_eq!(
        ALL_RULE_KEYWORDS.len(),
        19,
        "expected exactly 19 [Rule] keywords in test list"
    );
    for kw in ALL_RULE_KEYWORDS {
        let needle = format!("`{kw}`");
        assert!(
            doc.contains(&needle),
            "docs/configuration.md must document [Rule] keyword {needle}"
        );
    }
}

#[test]
fn operations_doc_covers_all_velumctl_subcommands_and_socket_paths() {
    let root = repo_root();
    let doc = read_text(&root.join("docs/operations.md"));

    assert_eq!(
        ALL_VELUMCTL_SUBCOMMANDS.len(),
        36,
        "expected exactly 36 velumctl subcommands in test list"
    );
    for subcmd in ALL_VELUMCTL_SUBCOMMANDS {
        let needle = format!("`{subcmd}`");
        assert!(
            doc.contains(&needle),
            "docs/operations.md must document velumctl subcommand {needle}"
        );
    }

    for socket in ALL_UNIX_SOCKETS {
        let needle = format!("`{socket}`");
        assert!(
            doc.contains(&needle),
            "docs/operations.md must document Unix socket path {needle}"
        );
    }
}

#[test]
fn tracked_markdown_uses_single_line_unwrapped_paragraphs() {
    let root = repo_root();
    let files = tracked_markdown_files(&root);
    let mut violations = Vec::new();

    for path in &files {
        let text = read_text(path);
        let mut in_fence = false;
        let mut prev_was_prose = false;

        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                in_fence = !in_fence;
                prev_was_prose = false;
                continue;
            }
            if in_fence {
                continue;
            }
            let is_prose = is_plain_prose_line(line);
            if is_prose && prev_was_prose {
                violations.push(format!(
                    "{}:{} continues a hard-wrapped prose paragraph from line {}",
                    path.display(),
                    idx + 1,
                    idx
                ));
            }
            prev_was_prose = is_prose;
        }
    }

    assert!(
        violations.is_empty(),
        "hard-wrapped markdown prose detected:\n{}",
        violations.join("\n")
    );
}

fn count_kani_proofs_in_dir(dir: &Path) -> usize {
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            count += count_kani_proofs_in_dir(&path);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = read_text(&path);
            count += text
                .lines()
                .filter(|line| line.trim() == "#[kani::proof]")
                .count();
        }
    }
    count
}

fn package_name_of_manifest(manifest_path: &Path) -> String {
    let text = read_text(manifest_path);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name = \"")
            && let Some(name) = rest.strip_suffix('"')
        {
            return name.to_owned();
        }
    }
    panic!("missing package name in {}", manifest_path.display());
}

#[test]
fn kani_workflow_and_workspace_proof_counts_match_exactly() {
    let root = repo_root();
    let wf = read_text(&root.join(".github/workflows/kani.yml"));
    let (_, after_matrix) = wf
        .split_once("kani_matrix='")
        .expect("kani.yml must declare kani_matrix='...'");
    let (matrix_str, _) = after_matrix
        .split_once('\'')
        .expect("kani_matrix='...' must close with single quote");

    let mut expected_by_pkg = std::collections::BTreeMap::new();
    let mut expected_total = 0usize;
    for entry in matrix_str.split_whitespace() {
        let (pkg, count_str) = entry
            .split_once(':')
            .expect("kani_matrix entry must be pkg:count");
        let count: usize = count_str.parse().expect("valid kani proof count");
        assert!(count > 0, "kani_matrix package {pkg} must have > 0 proofs");
        expected_total += count;
        assert!(
            expected_by_pkg.insert(pkg.to_owned(), count).is_none(),
            "duplicate package {pkg} in kani_matrix"
        );
    }
    assert_eq!(expected_total, 24, "expected 24 Kani proof harnesses");

    let mut actual_by_pkg = std::collections::BTreeMap::new();
    for group in ["crates", "bins"] {
        for entry in fs::read_dir(root.join(group)).expect("read workspace group") {
            let dir = entry.expect("entry").path();
            let manifest = dir.join("Cargo.toml");
            if !manifest.is_file() {
                continue;
            }
            let pkg_name = package_name_of_manifest(&manifest);
            let proofs = count_kani_proofs_in_dir(&dir.join("src"));
            if proofs > 0 {
                actual_by_pkg.insert(pkg_name, proofs);
            }
        }
    }

    assert_eq!(
        actual_by_pkg, expected_by_pkg,
        "workspace #[kani::proof] distribution must match .github/workflows/kani.yml verbatim"
    );
}
