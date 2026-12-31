#![forbid(unsafe_code)]

//! Documentation consistency gate: verifies MSRV parity across `Cargo.toml`, `README.md`, and
//! `.github/workflows/ci.yml`, and confirms every markdown anchor link under `README.md` and
//! `docs/` resolves to a real heading (V001).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const ANCHOR_FLOOR: usize = 2;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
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
    let mut sources = vec![root.join("README.md")];
    let docs_dir = root.join("docs");
    for entry in fs::read_dir(&docs_dir).expect("read docs/") {
        let path = entry.expect("docs entry").path();
        if path.extension().is_some_and(|ext| ext == "md") {
            sources.push(path);
        }
    }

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
