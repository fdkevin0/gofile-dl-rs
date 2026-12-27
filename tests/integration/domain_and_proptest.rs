//! Domain unit tests, CJK & traversal regression tests, and `proptest`
//! property-based fuzzing suites.

use gofile_dl::client::{ContentChild, ContentNode};
use gofile_dl::sanitize::{safe_child_path, sanitize_filename, strip_emojis, FolderNormalizer};
use gofile_dl::token::{
    generate_website_token_at, parse_content_id, DEFAULT_LANGUAGE, DEFAULT_USER_AGENT,
};
use gofile_dl::tracker::DownloadTracker;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn test_parse_content_id_cases() {
    assert_eq!(
        parse_content_id("https://gofile.io/d/abc123"),
        Some("abc123")
    );
    assert_eq!(
        parse_content_id("http://www.gofile.io/d/XyZ9/"),
        Some("XyZ9")
    );
    assert_eq!(
        parse_content_id("https://gofile.io/d/abc123?x=1#f"),
        Some("abc123")
    );
    assert_eq!(parse_content_id("abc123"), Some("abc123"));
    assert_eq!(parse_content_id("https://example.com/nope"), None);
    assert_eq!(
        parse_content_id("https://evil.com/gofile.io/d/abc123"),
        None
    );
    assert_eq!(parse_content_id("   "), None);
}

#[test]
fn test_strip_emojis_preserves_cjk_kana_hangul() {
    // Regression test for legacy Bug #4 (`\U000024C2-\U0001F251` CJK erasure).
    let input = "  ⭐ 日本語 テスト 한국어 中文 🎬 Episode 01 🚀.mkv  ";
    assert_eq!(
        strip_emojis(input),
        "日本語 テスト 한국어 中文 Episode 01 .mkv"
    );
    assert_eq!(strip_emojis("🎬🚀✨"), "");
}

#[test]
fn test_sanitize_and_safe_child_path_blocks_traversal() {
    assert_eq!(sanitize_filename("CON"), "CON_");
    assert_eq!(sanitize_filename("con.tar.gz"), "con_.tar.gz");
    assert_eq!(sanitize_filename("CLOCK$"), "CLOCK$_");
    assert_eq!(sanitize_filename("a/b\\c:d*e?f\"g<h>i|j"), "abcdefghij");
    assert_eq!(sanitize_filename("trailing. "), "trailing");

    let base = Path::new("/tmp/gofile_safe");
    let p_dotdot = safe_child_path(base, "..", false, "cid99999999").unwrap();
    assert_eq!(p_dotdot, base.join("item_cid99999"));

    let p_emoji_only = safe_child_path(base, "🎬🚀.mp4", true, "abcdef12345").unwrap();
    assert_eq!(p_emoji_only, base.join("item_abcdef12.mp4"));

    assert!(safe_child_path(base, "..", false, "///").is_err());
}

#[test]
fn test_content_node_children_and_legacy_contents_fallback() {
    let mut legacy_map = BTreeMap::new();
    legacy_map.insert(
        "k1".to_string(),
        ContentChild {
            item_type: "file".to_string(),
            name: "a.bin".to_string(),
            link: Some("https://store/a.bin".to_string()),
            size: Some(42),
            md5: None,
        },
    );
    let node = ContentNode {
        node_type: "folder".to_string(),
        name: "Folder".to_string(),
        link: None,
        size: None,
        md5: None,
        password_status: "passwordOk".to_string(),
        children_count: None,
        children: BTreeMap::new(),
        contents: legacy_map,
    };
    assert_eq!(node.effective_children().len(), 1);
}

#[test]
fn test_tracker_persistence_and_renamed_folder_resolution() {
    let dir = tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(dl_dir.join("Show S01")).unwrap();

    let mut tracker = DownloadTracker::with_config_dir(
        &cfg_dir,
        "content42",
        Some("🔥HOT |⭐NEW FILES in |NEW FILES in |⭐"),
    )
    .unwrap();
    assert!(tracker.is_empty());
    tracker.mark_downloaded("f10", "ep01.mkv").unwrap();
    assert_eq!(tracker.len(), 1);

    let matched = tracker
        .find_existing_folder("⭐NEW FILES in Show S01", &dl_dir)
        .unwrap();
    assert_eq!(matched, dl_dir.join("Show S01"));

    // Reload from persisted JSON file
    let reloaded = DownloadTracker::with_config_dir(
        &cfg_dir,
        "content42",
        Some("🔥HOT |⭐NEW FILES in |NEW FILES in |⭐"),
    )
    .unwrap();
    assert!(reloaded.is_downloaded("f10", "ep01.mkv"));
    assert!(!reloaded.is_downloaded("f10", "ep02.mkv"));
}

#[test]
fn test_folder_normalizer_builtin_and_custom_prefix_rules() {
    let default_norm = FolderNormalizer::new(None);
    assert_eq!(
        default_norm.normalize("*** NEW FILES in Drama S02"),
        "Drama S02"
    );
    assert_eq!(default_norm.normalize("*** Drama S02"), "Drama S02");
    assert_eq!(default_norm.normalize("⭐ Drama S02"), "Drama S02");
    assert_eq!(
        default_norm.normalize("new files in Drama S02"),
        "Drama S02"
    );
    // Missing whitespace after "in" must not strip into the folder name.
    assert_eq!(
        default_norm.normalize("⭐NEW FILES inShow"),
        "NEW FILES inShow"
    );

    // Later pipe entries take precedence before earlier entries; spaces allow arbitrary whitespace.
    let custom = FolderNormalizer::new(Some("🔥HOT |⭐NEW FILES in "));
    assert_eq!(
        custom.normalize("🔥HOT ⭐ NEW FILES in Series_S01 "),
        "Series_S01"
    );
    assert_eq!(
        custom.normalize("⭐NEW   FILES   in 🔥HOT Series_S01"),
        "Series_S01"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_sanitize_filename_invariants(s in "\\PC{0,320}") {
        let out = sanitize_filename(&s);
        prop_assert!(out.len() <= 255);
        let valid_chars = out.chars().all(|ch| {
            let cp = ch as u32;
            cp > 0x1F
                && cp != 0x7F
                && !matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        });
        prop_assert!(valid_chars);
    }

    #[test]
    fn prop_safe_child_path_never_escapes_parent(
        raw_name in "\\PC{0,120}",
        strip_flag in any::<bool>(),
        id in "[A-Za-z0-9]{4,16}"
    ) {
        let parent = Path::new("/tmp/proptest_root");
        let joined = safe_child_path(parent, &raw_name, strip_flag, &id).unwrap();
        prop_assert_eq!(joined.parent(), Some(parent));
        let fname = joined.file_name().unwrap().to_string_lossy();
        prop_assert!(fname != "." && fname != ".." && !fname.is_empty());
    }

    #[test]
    fn prop_website_token_64_hex_and_window_sensitivity(
        tok in "[A-Za-z0-9]{8,32}",
        ts in 1_600_000_000_i64..2_000_000_000_i64,
        salt in "[a-f0-9]{6,16}"
    ) {
        let wt0 = generate_website_token_at(&tok, ts, 0, DEFAULT_USER_AGENT, DEFAULT_LANGUAGE, &salt);
        let wt1 = generate_website_token_at(&tok, ts, -1, DEFAULT_USER_AGENT, DEFAULT_LANGUAGE, &salt);
        prop_assert_eq!(wt0.len(), 64);
        prop_assert!(wt0.bytes().all(|b| b.is_ascii_hexdigit()));
        prop_assert_ne!(wt0, wt1);
    }

    #[test]
    fn prop_normalize_folder_idempotent_after_strip(base in "[A-Za-z0-9_]{3,24}") {
        let norm = FolderNormalizer::new(None);
        let prefixed = format!("⭐NEW FILES in {base}");
        let once = norm.normalize(&prefixed);
        let twice = norm.normalize(once);
        prop_assert_eq!(once, base.as_str());
        prop_assert_eq!(twice, base.as_str());
    }
}
