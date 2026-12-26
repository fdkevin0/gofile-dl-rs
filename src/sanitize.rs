//! Cross-platform filename sanitization, Unicode emoji stripping, path-traversal
//! confinement, and GoFile incremental folder-rename normalization.
//!
//! ## Safety Guarantees
//!
//! 1. **CJK / Kana / Hangul Preservation**: [`strip_emojis`] restricts removal to
//!    genuine emoji/symbol/pictograph blocks while preserving world scripts.
//! 2. **Traversal Hardening**: [`safe_child_path`] ensures remote GoFile item names
//!    can never resolve to `.`, `..`, or escape their parent download directory.

use crate::error::GoFileError;
use std::path::{Path, PathBuf};

/// Default pipe-separated folder prefixes stripped in incremental sync mode.
pub const DEFAULT_FOLDER_PATTERNS: &str = "⭐NEW FILES in |NEW FILES in |⭐";

const fn is_emoji_codepoint(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x24C2
            | 0x2500..=0x2BEF
            | 0xFE0F
            | 0x1F1E0..=0x1F251
            | 0x1F300..=0x1F64F
            | 0x1F680..=0x1F6FF
            | 0x1F900..=0x1FAFF
    )
}

/// Removes emojis and decorative pictographs while collapsing consecutive whitespace.
///
/// Preserves CJK, Japanese Kana, Korean Hangul, Cyrillic, and Latin characters.
///
/// # Examples
///
/// ```
/// use gofile_dl::sanitize::strip_emojis;
///
/// assert_eq!(strip_emojis("  ⭐ Episode 01 🎬.mkv  "), "Episode 01 .mkv");
/// assert_eq!(strip_emojis("⭐ 日本語 Movie 🎬.mkv"), "日本語 Movie .mkv");
/// ```
#[must_use]
pub fn strip_emojis(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = true;
    for ch in text.chars() {
        if is_emoji_codepoint(ch) {
            continue;
        }
        let is_ws = ch.is_whitespace() || matches!(ch, '\x1c'..='\x1f');
        if is_ws {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Zero-allocation check for universal/Windows reserved device stems (`CON`, `PRN`,
/// `AUX`, `NUL`, `CLOCK$`, `COM0..9`, `LPT0..9`, `COM¹..³`, `LPT¹..³`).
#[inline]
fn is_reserved_stem(stem: &str) -> bool {
    let b = stem.as_bytes();
    match b.len() {
        3 => {
            b.eq_ignore_ascii_case(b"CON")
                || b.eq_ignore_ascii_case(b"PRN")
                || b.eq_ignore_ascii_case(b"AUX")
                || b.eq_ignore_ascii_case(b"NUL")
        }
        4 => {
            b[3].is_ascii_digit()
                && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
        }
        5 => {
            (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
                && matches!(&b[3..], b"\xc2\xb9" | b"\xc2\xb2" | b"\xc2\xb3")
        }
        6 => b.eq_ignore_ascii_case(b"CLOCK$"),
        _ => false,
    }
}

/// Sanitizes a single filename component for universal Linux/macOS/Windows compatibility,
/// matching `pathvalidate.sanitize_filename` semantics.
///
/// # Examples
///
/// ```
/// use gofile_dl::sanitize::sanitize_filename;
///
/// assert_eq!(sanitize_filename("a/b\\c:d*e?f\"g<h>i|j"), "abcdefghij");
/// assert_eq!(sanitize_filename("  leading_trailing  "), "leading_trailing");
/// assert_eq!(sanitize_filename("CON"), "CON_");
/// assert_eq!(sanitize_filename("con.tar.gz"), "con_.tar.gz");
/// ```
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let mut filtered = String::with_capacity(name.len());
    for ch in name.chars() {
        let cp = ch as u32;
        let forbidden = cp <= 0x1F
            || cp == 0x7F
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        if forbidden {
            continue;
        }
        if filtered.len() + ch.len_utf8() > 255 {
            break;
        }
        filtered.push(ch);
    }

    if filtered.is_empty() {
        return filtered;
    }

    if filtered.starts_with(' ') {
        let trimmed = filtered.trim_matches(' ');
        return if trimmed == "." || trimmed == ".." {
            trimmed.to_string()
        } else {
            trimmed.trim_end_matches([' ', '.']).to_string()
        };
    }

    let stem = filtered.split('.').next().unwrap_or("");
    if is_reserved_stem(stem) {
        let mut out = String::with_capacity(filtered.len() + 1);
        out.push_str(stem);
        out.push('_');
        out.push_str(&filtered[stem.len()..]);
        while out.len() > 255 {
            out.pop();
        }
        return out;
    }

    if filtered == "." || filtered == ".." {
        return filtered;
    }

    filtered.trim_end_matches([' ', '.']).to_string()
}

/// Safely resolves `raw_name` as a direct child inside `parent_dir`, rejecting empty,
/// `.`, or `..` traversal components.
///
/// # Errors
///
/// Returns [`GoFileError::PathSafety`] if `raw_name` sanitizes to an empty string,
/// `.`, or `..` when no `fallback_id` is available.
///
/// # Examples
///
/// ```
/// use gofile_dl::sanitize::safe_child_path;
/// use std::path::Path;
///
/// let p = safe_child_path(Path::new("/tmp/downloads"), "../etc/passwd", false, "id123456").unwrap();
/// assert_eq!(p, Path::new("/tmp/downloads/..etcpasswd"));
///
/// let dot = safe_child_path(Path::new("/tmp/downloads"), "..", false, "id123456").unwrap();
/// assert_eq!(dot, Path::new("/tmp/downloads/item_id123456"));
/// ```
pub fn safe_child_path(
    parent_dir: &Path,
    raw_name: &str,
    strip_emoji_flag: bool,
    fallback_id: &str,
) -> Result<PathBuf, GoFileError> {
    let raw_candidate = if strip_emoji_flag {
        resolve_emoji_stripped_name(raw_name, fallback_id)
    } else {
        raw_name.to_string()
    };

    let mut candidate = sanitize_filename(&raw_candidate);
    if candidate.is_empty() || candidate == "." || candidate == ".." {
        let prefix: String = fallback_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(8)
            .collect();
        if prefix.is_empty() {
            return Err(GoFileError::PathSafety(format!(
                "refusing unsafe child name: {raw_name:?}"
            )));
        }
        candidate = format!("item_{prefix}");
    }

    Ok(parent_dir.join(candidate))
}

fn resolve_emoji_stripped_name(raw_name: &str, fallback_id: &str) -> String {
    let stripped = strip_emojis(raw_name);
    let stem_wiped = !raw_name.trim_start().starts_with('.') && stripped.starts_with('.');
    if !stripped.is_empty() && !stem_wiped {
        return stripped;
    }
    let ext = Path::new(raw_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", sanitize_filename(e)))
        .unwrap_or_default();
    let prefix: String = fallback_id.chars().take(8).collect();
    format!("item_{prefix}{ext}")
}

/// Case-insensitive folder prefix stripper for incremental rename matching.
///
/// # Examples
///
/// ```
/// use gofile_dl::sanitize::FolderNormalizer;
///
/// assert_eq!(FolderNormalizer::new(None).normalize("⭐NEW FILES in Show S01"), "Show S01");
/// assert_eq!(
///     FolderNormalizer::new(Some("🔥HOT |⭐NEW FILES in ")).normalize("🔥HOT Show S01"),
///     "Show S01"
/// );
/// ```
#[derive(Debug, Clone)]
pub struct FolderNormalizer {
    custom_prefixes: Vec<Vec<String>>,
}

impl FolderNormalizer {
    /// Builds a normalizer with optional pipe-delimited `custom_patterns` (applied in
    /// reverse pipe order before the built-in GoFile `"NEW FILES in"` prefixes).
    #[must_use]
    pub fn new(custom_patterns: Option<&str>) -> Self {
        let mut custom_prefixes: Vec<Vec<String>> = custom_patterns
            .into_iter()
            .flat_map(|c| c.split('|'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|item| {
                item.split(' ')
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .filter(|tokens: &Vec<String>| !tokens.is_empty())
            .collect();
        custom_prefixes.reverse();
        Self { custom_prefixes }
    }

    /// Strips matching prefixes sequentially and returns a trimmed slice.
    #[must_use]
    pub fn normalize<'a>(&self, name: &'a str) -> &'a str {
        let mut cur = name;
        for tokens in &self.custom_prefixes {
            if let Some(rest) = strip_tokens_ci(cur, tokens) {
                cur = rest;
            }
        }
        if let Some(rest) = cur
            .strip_prefix('⭐')
            .and_then(|s| strip_new_files_in(s.trim_start()))
        {
            cur = rest;
        }
        if let Some(rest) = strip_new_files_in(cur) {
            cur = rest;
        }
        if let Some(rest) = cur.strip_prefix('⭐') {
            cur = rest.trim_start();
        }
        if let Some(rest) = cur
            .starts_with('*')
            .then(|| strip_new_files_in(cur.trim_start_matches('*').trim_start()))
            .flatten()
        {
            cur = rest;
        }
        if cur.starts_with('*') {
            cur = cur.trim_start_matches('*').trim_start();
        }
        cur.trim()
    }
}

fn strip_new_files_in(s: &str) -> Option<&str> {
    let rest = strip_prefix_ci(s, "NEW FILES in")?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

fn strip_tokens_ci<'a>(mut s: &'a str, tokens: &[String]) -> Option<&'a str> {
    for tok in tokens {
        s = strip_prefix_ci(s, tok)?.trim_start();
    }
    Some(s)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let mut s_chars = s.chars();
    for p_ch in prefix.chars() {
        let s_ch = s_chars.next()?;
        if !s_ch.to_lowercase().eq(p_ch.to_lowercase()) {
            return None;
        }
    }
    Some(s_chars.as_str())
}
