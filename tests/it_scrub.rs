#![forbid(unsafe_code)]

//! Tracked-tree hygiene gate: blocks CJK characters, `U+2014` em-dashes, and private literals
//! from `VELUM_SCRUB_PATTERNS` or `dev_docs/scrub-patterns.txt` in any file git tracks or would
//! add (V001, volto D37).

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

const CJK_RANGES: [(char, char); 13] = [
    ('\u{1100}', '\u{11ff}'),
    ('\u{2460}', '\u{24ff}'),
    ('\u{2e80}', '\u{33ff}'),
    ('\u{3400}', '\u{4dbf}'),
    ('\u{4e00}', '\u{9fff}'),
    ('\u{a960}', '\u{a97f}'),
    ('\u{ac00}', '\u{d7ff}'),
    ('\u{f900}', '\u{faff}'),
    ('\u{fe10}', '\u{fe1f}'),
    ('\u{fe30}', '\u{fe4f}'),
    ('\u{ff00}', '\u{ffef}'),
    ('\u{1f200}', '\u{1f2ff}'),
    ('\u{20000}', '\u{323af}'),
];

const BINARY_EXTENSIONS: [&str; 1] = ["png"];
const TRACKED_FLOOR: usize = 20;
const WORD_LIST: &str = "dev_docs/scrub-patterns.txt";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn is_cjk(ch: char) -> bool {
    CJK_RANGES
        .iter()
        .any(|(first, last)| ch >= *first && ch <= *last)
}

fn is_binary(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            BINARY_EXTENSIONS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    match Command::new("git").args(args).current_dir(root).output() {
        Ok(out) if out.status.success() => Ok(out.stdout),
        Ok(out) => Err(format!(
            "`git {}` failed ({})",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(err) => Err(format!("git unavailable ({err})")),
    }
}

fn paths_of(stdout: &[u8]) -> BTreeSet<Vec<u8>> {
    stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn push_pattern(patterns: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !patterns.iter().any(|existing| existing == trimmed) {
        patterns.push(trimmed.to_owned());
    }
}

fn load_patterns(root: &Path) -> Result<Vec<String>, String> {
    let mut patterns = Vec::new();
    if let Ok(env_val) = std::env::var("VELUM_SCRUB_PATTERNS") {
        for piece in env_val.split('|') {
            push_pattern(&mut patterns, piece);
        }
    }
    let word_list_path = root.join(WORD_LIST);
    if word_list_path.is_file() {
        let content = fs::read_to_string(&word_list_path)
            .map_err(|err| format!("failed to read {WORD_LIST}: {err}"))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            push_pattern(&mut patterns, trimmed);
        }
    } else if root.join("dev_docs").is_dir() {
        return Err(format!(
            "dev_docs/ is present on this host, so {WORD_LIST} must exist"
        ));
    }
    if root.join("dev_docs").is_dir() && patterns.is_empty() {
        return Err(format!(
            "scrub word list is empty on dev host ({WORD_LIST})"
        ));
    }
    Ok(patterns)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower.iter())
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
    })
}

fn check_text_chars(label: &str, text: &str, violations: &mut Vec<String>) {
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        if line.contains('\u{2014}') {
            violations.push(format!("{label}:{lineno} contains U+2014 em-dash"));
        }
        if let Some(ch) = line.chars().find(|&c| is_cjk(c)) {
            violations.push(format!(
                "{label}:{lineno} contains CJK character U+{:04X}",
                u32::from(ch)
            ));
        }
    }
}

fn without_go_sum_checksum(line: &[u8]) -> &[u8] {
    let Ok(text) = std::str::from_utf8(line) else {
        return line;
    };
    let text = text.strip_suffix('\r').unwrap_or(text);
    let mut fields = text.split(' ');
    let (Some(module), Some(version), Some(checksum), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return line;
    };
    let is_hash = checksum.strip_prefix("h1:").is_some_and(|hash| {
        hash.len() == 44
            && hash.ends_with('=')
            && hash.as_bytes()[..43]
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    });
    if is_hash && !module.is_empty() && !version.is_empty() {
        &line[..module.len() + 1 + version.len()]
    } else {
        line
    }
}

fn check_patterns(
    label: &str,
    bytes: &[u8],
    patterns_lower: &[Vec<u8>],
    violations: &mut Vec<String>,
) {
    let is_go_sum = Path::new(label).file_name() == Some("go.sum".as_ref());
    if is_go_sum {
        for (idx, raw_line) in bytes.split(|&b| b == b'\n').enumerate() {
            let stripped = without_go_sum_checksum(raw_line);
            for (pat_idx, needle) in patterns_lower.iter().enumerate() {
                if contains_ascii_case_insensitive(stripped, needle) {
                    violations.push(format!(
                        "{label}:{} matches redacted scrub pattern #{pat_idx}",
                        idx + 1
                    ));
                }
            }
        }
        return;
    }
    for (pat_idx, needle) in patterns_lower.iter().enumerate() {
        if contains_ascii_case_insensitive(bytes, needle) {
            // Never print the literal itself: CI logs are public.
            violations.push(format!("{label} matches redacted scrub pattern #{pat_idx}"));
        }
    }
}

#[test]
fn tracked_tree_is_clean_of_cjk_em_dash_and_private_literals() {
    let root = repo_root();
    let listed = git(
        &root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )
    .expect("git ls-files must succeed");
    let paths = paths_of(&listed);
    assert!(
        paths.len() >= TRACKED_FLOOR,
        "git ls-files listed {} files, fewer than floor {TRACKED_FLOOR}",
        paths.len()
    );

    let patterns = load_patterns(&root).expect("load scrub patterns");
    let patterns_lower: Vec<Vec<u8>> = patterns
        .iter()
        .map(|p| p.bytes().map(|b| b.to_ascii_lowercase()).collect())
        .collect();

    let mut violations = Vec::new();
    for path_bytes in &paths {
        let path = std::str::from_utf8(path_bytes).expect("tracked path must be valid UTF-8");
        check_text_chars(&format!("path:{path}"), path, &mut violations);
        check_patterns(
            &format!("path:{path}"),
            path_bytes,
            &patterns_lower,
            &mut violations,
        );

        let full_path = root.join(path);
        let bytes = match fs::symlink_metadata(&full_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_dir() => continue,
            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(&full_path)
                .expect("read symlink")
                .into_os_string()
                .into_encoded_bytes(),
            _ => fs::read(&full_path).unwrap_or_else(|err| panic!("failed to read {path}: {err}")),
        };

        check_patterns(path, &bytes, &patterns_lower, &mut violations);
        if !is_binary(path) {
            match std::str::from_utf8(&bytes) {
                Ok(text) => check_text_chars(path, text, &mut violations),
                Err(err) => violations.push(format!("{path} is not valid UTF-8: {err}")),
            }
        }
    }

    assert!(
        violations.is_empty(),
        "scrub gate failed with {} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}
