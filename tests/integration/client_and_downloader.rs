//! Offline deterministic tests for `GoFileClient` protocol fallbacks and
//! `downloader` streaming edge cases (HTTP 206 vs 200 resume, chunked 0-byte
//! transfers, retry exhaustion integrity, incremental sync, pause/cancel).

use gofile_dl::client::{
    extract_embedded_content_json, ByteStreamResponse, GoFileClient, HttpTransport,
};
use gofile_dl::downloader::{
    download_file, execute_download, DownloadOptions, DownloadSummary, NoopHooks, ProgressHooks,
};
use gofile_dl::error::GoFileError;
use gofile_dl::token::WebsiteTokenConfig;
use gofile_dl::tracker::DownloadTracker;
use std::collections::VecDeque;
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;

struct ScriptedStream {
    status: u16,
    content_length: Option<u64>,
    body: Vec<u8>,
}

#[derive(Default)]
struct MockTransport {
    posts: Mutex<VecDeque<Result<String, GoFileError>>>,
    gets: Mutex<VecDeque<Result<String, GoFileError>>>,
    streams: Mutex<VecDeque<Result<ScriptedStream, GoFileError>>>,
    seen_ranges: Mutex<Vec<String>>,
    stream_calls: AtomicUsize,
    sleeps: AtomicUsize,
}

impl HttpTransport for MockTransport {
    fn post_text(&self, _url: &str, _headers: &[(&str, &str)]) -> Result<String, GoFileError> {
        self.posts
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(r#"{"status":"ok","data":{"token":"tok_mock"}}"#.to_string()))
    }

    fn get_text(
        &self,
        _url: &str,
        _headers: &[(&str, &str)],
        _query: &[(&str, &str)],
    ) -> Result<String, GoFileError> {
        self.gets
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(GoFileError::ContentNotFound("empty queue".to_string())))
    }

    fn open_stream(
        &self,
        _url: &str,
        headers: &[(&str, &str)],
    ) -> Result<ByteStreamResponse, GoFileError> {
        self.stream_calls.fetch_add(1, Ordering::Relaxed);
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("Range") {
                self.seen_ranges.lock().unwrap().push(v.to_string());
            }
        }
        let item = self
            .streams
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(GoFileError::Authentication(
                    "no scripted stream".to_string(),
                ))
            })?;
        Ok(ByteStreamResponse {
            status: item.status,
            content_length: item.content_length,
            reader: Box::new(Cursor::new(item.body)),
        })
    }

    fn backoff_sleep(&self, _duration: Duration) {
        self.sleeps.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn test_client_rate_limit_backoff_and_window_fallback() {
    let mock = MockTransport::default();
    mock.gets.lock().unwrap().extend([
        // Attempt 0: error-notPremium triggers immediate window_offset = -1 retry
        Ok(r#"{"status":"error-notPremium","data":{}}"#.to_string()),
        // Attempt 1: error-rateLimit triggers backoff sleep
        Ok(r#"{"status":"error-rateLimit","data":{}}"#.to_string()),
        // Attempt 2: succeeds!
        Ok(r#"{"status":"ok","data":{"type":"folder","name":"Recovered","passwordStatus":"passwordOk","children":{}}}"#.to_string()),
    ]);

    let mut client = GoFileClient::new(mock, None, WebsiteTokenConfig::default());
    let node = client.fetch_contents("cid_recover", Some("pw123")).unwrap();
    assert_eq!(node.name, "Recovered");
    assert_eq!(client.transport().sleeps.load(Ordering::Relaxed), 1);
}

#[test]
fn test_client_web_html_embedded_fallback_and_errors() {
    let html = r#"<html><script>window.contentData = {"type":"file","name":"fallback.bin","link":"https://store/fb.bin","passwordStatus":"passwordOk"};</script></html>"#;
    let parsed = extract_embedded_content_json(html).unwrap();
    assert_eq!(parsed.name, "fallback.bin");

    let mock = MockTransport::default();
    mock.gets.lock().unwrap().extend([
        Ok(r#"{"status":"error-notPremium"}"#.to_string()),
        Ok(r#"{"status":"error-notPremium"}"#.to_string()),
        // Web fallback Step 1: GET gofile.io/d/id HTML
        Ok(html.to_string()),
        // Web fallback Step 2: API still says error-notPremium, so HTML JSON extractor wins
        Ok(r#"{"status":"error-notPremium"}"#.to_string()),
    ]);
    let mut client = GoFileClient::new(mock, None, WebsiteTokenConfig::default());
    let node = client.fetch_contents("cid_web", None).unwrap();
    assert_eq!(node.name, "fallback.bin");

    // Password error check
    let mock_pw = MockTransport::default();
    mock_pw.gets.lock().unwrap().push_back(Ok(
        r#"{"status":"ok","data":{"type":"folder","name":"Locked","passwordStatus":"passwordRequired"}}"#
            .to_string(),
    ));
    let mut client_pw = GoFileClient::new(mock_pw, None, WebsiteTokenConfig::default());
    assert!(matches!(
        client_pw.fetch_contents("locked1", None),
        Err(GoFileError::Password(_))
    ));
}

#[test]
fn test_bugfix_zero_or_missing_content_length_never_divides_by_zero() {
    // Regression test for legacy Bug #1 (`ZeroDivisionError` in `run.py:989`).
    let tmp = tempdir().unwrap();
    let mock = MockTransport::default();
    mock.streams.lock().unwrap().extend([
        Ok(ScriptedStream {
            status: 200,
            content_length: None, // chunked transfer without Content-Length
            body: b"chunked-payload".to_vec(),
        }),
        Ok(ScriptedStream {
            status: 200,
            content_length: Some(0), // explicit 0-byte file
            body: Vec::new(),
        }),
    ]);

    let client = GoFileClient::new(mock, Some("tok".to_string()), WebsiteTokenConfig::default());
    let opts = DownloadOptions::new(tmp.path());

    let f1 = tmp.path().join("chunked.bin");
    download_file(&client, "https://store/1", &f1, &opts, &NoopHooks).unwrap();
    assert_eq!(std::fs::read(&f1).unwrap(), b"chunked-payload");

    let f2 = tmp.path().join("empty.bin");
    download_file(&client, "https://store/2", &f2, &opts, &NoopHooks).unwrap();
    assert!(std::fs::read(&f2).unwrap().is_empty());
}

#[test]
fn test_bugfix_http_206_append_vs_200_truncate_resume_integrity() {
    // Regression test for legacy Bug #2 (silent file corruption when server returns 200 OK).
    let tmp = tempdir().unwrap();
    let mock = MockTransport::default();
    mock.streams.lock().unwrap().extend([
        // Case A: server honors Range with 206 Partial Content
        Ok(ScriptedStream {
            status: 206,
            content_length: Some(6),
            body: b" world".to_vec(),
        }),
        // Case B: server ignores Range and returns 200 OK with full payload
        Ok(ScriptedStream {
            status: 200,
            content_length: Some(11),
            body: b"hello world".to_vec(),
        }),
    ]);

    let client = GoFileClient::new(mock, Some("tok".to_string()), WebsiteTokenConfig::default());
    let opts = DownloadOptions::new(tmp.path());

    let dest_206 = tmp.path().join("resumed_206.txt");
    std::fs::write(tmp.path().join("resumed_206.txt.part"), b"hello").unwrap();
    download_file(&client, "https://store/206", &dest_206, &opts, &NoopHooks).unwrap();
    assert_eq!(std::fs::read(&dest_206).unwrap(), b"hello world");

    let dest_200 = tmp.path().join("fallback_200.txt");
    std::fs::write(tmp.path().join("fallback_200.txt.part"), b"hello").unwrap();
    download_file(&client, "https://store/200", &dest_200, &opts, &NoopHooks).unwrap();
    assert_eq!(std::fs::read(&dest_200).unwrap(), b"hello world");
    assert_eq!(
        client.transport().seen_ranges.lock().unwrap().as_slice(),
        &["bytes=5-", "bytes=5-"]
    );
}

#[derive(Default)]
struct RecordingHooks {
    events: Mutex<Vec<(String, i32)>>,
    paused_once: AtomicBool,
    cancelled: AtomicBool,
}

impl ProgressHooks for RecordingHooks {
    fn on_file_progress(
        &self,
        file_path: &Path,
        progress: i32,
        _size: Option<u64>,
        _retry_info: Option<&str>,
    ) {
        let name = file_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        self.events.lock().unwrap().push((name, progress));
    }

    fn is_paused(&self) -> bool {
        // Return true once to exercise the pause polling loop, then unpause.
        self.paused_once.swap(false, Ordering::SeqCst)
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

#[test]
fn test_bugfix_failed_download_not_marked_complete_in_incremental_tracker() {
    // Regression test for legacy Bug #3 (`run.py:852-868` poisoning DownloadTracker on failure).
    let tmp = tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let out_dir = tmp.path().join("out");

    let mock = MockTransport::default();
    mock.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "⭐ Batch",
            "children": {
                "good1": {"type": "file", "name": "ok.bin", "link": "https://store/ok.bin"},
                "bad1":  {"type": "file", "name": "broken.bin", "link": "https://store/broken.bin"}
            }
        }
    }"#
    .to_string()));
    mock.streams.lock().unwrap().extend([
        Err(GoFileError::Authentication("502 bad gateway".to_string())),
        Err(GoFileError::Authentication("502 bad gateway".to_string())),
        Ok(ScriptedStream {
            status: 200,
            content_length: Some(4),
            body: b"DATA".to_vec(),
        }),
    ]);

    let mut client = GoFileClient::new(mock, None, WebsiteTokenConfig::default());
    let mut opts = DownloadOptions::new(&out_dir);
    opts.retry_attempts = 1;
    opts.retry_delay_secs = 0;
    opts.strip_emojis = true;
    opts.incremental = true;
    opts.throttle_kbps = Some(100_000);
    opts.config_dir = Some(cfg_dir.clone());

    let hooks = Arc::new(RecordingHooks {
        events: Mutex::new(Vec::new()),
        paused_once: AtomicBool::new(true),
        cancelled: AtomicBool::new(false),
    });

    // Note: BTreeMap iterates keys alphabetically ("bad1" then "good1").
    let summary = execute_download(
        &mut client,
        "https://gofile.io/d/batch99",
        &opts,
        hooks.as_ref(),
    )
    .unwrap();
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(summary.files_failed, 1);
    assert_eq!(summary.root_name, "Batch");

    let recorded = hooks.events.lock().unwrap().clone();
    // `broken.bin` must end at `-2` (Failed), NEVER `100`!
    let broken_last = recorded
        .iter()
        .rfind(|(n, _)| n == "broken.bin")
        .map(|(_, p)| *p);
    assert_eq!(broken_last, Some(-2));

    // Second incremental run: `ok.bin` is skipped, `broken.bin` is retried and succeeds!
    client.transport().gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "⭐ Batch",
            "children": {
                "good1": {"type": "file", "name": "ok.bin", "link": "https://store/ok.bin"},
                "bad1":  {"type": "file", "name": "broken.bin", "link": "https://store/broken.bin"}
            }
        }
    }"#
    .to_string()));
    client
        .transport()
        .streams
        .lock()
        .unwrap()
        .push_back(Ok(ScriptedStream {
            status: 200,
            content_length: Some(7),
            body: b"RECOVER".to_vec(),
        }));

    let summary2 = execute_download(&mut client, "batch99", &opts, &NoopHooks).unwrap();
    assert_eq!(summary2.files_skipped, 1);
    assert_eq!(summary2.files_downloaded, 1);
    assert_eq!(summary2.files_failed, 0);
}

#[test]
fn test_nested_subfolders_empty_and_linkless_children() {
    let tmp = tempdir().unwrap();
    let mock = MockTransport::default();
    mock.gets.lock().unwrap().extend([
        Ok(
            r#"{"status":"ok","data":{"type":"folder","name":"Root","children":{
                "sub_a":{"type":"folder","name":"EmptySub"},
                "sub_b":{"type":"folder","name":"FilesSub"}
            }}}"#
                .to_string(),
        ),
        Ok(
            r#"{"status":"ok","data":{"type":"folder","name":"EmptySub","children":{}}}"#
                .to_string(),
        ),
        Ok(
            r#"{"status":"ok","data":{"type":"folder","name":"FilesSub","children":{
                "f_nolink":{"type":"file","name":"nolink.bin"},
                "f_ok":{"type":"file","name":"nested.bin","link":"https://store/nested"}
            }}}"#
                .to_string(),
        ),
    ]);
    mock.streams.lock().unwrap().push_back(Ok(ScriptedStream {
        status: 200,
        content_length: Some(3),
        body: b"TWO".to_vec(),
    }));

    let mut client =
        GoFileClient::new(mock, Some("tok".to_string()), WebsiteTokenConfig::default());
    let opts = DownloadOptions::new(tmp.path());
    let summary = execute_download(&mut client, "root1234", &opts, &NoopHooks).unwrap();
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(summary.files_failed, 1);
    assert!(tmp.path().join("Root/EmptySub").is_dir());
    assert_eq!(
        std::fs::read(tmp.path().join("Root/FilesSub/nested.bin")).unwrap(),
        b"TWO"
    );
}

#[test]
fn test_embedded_json_scanner_referer_retry_and_root_file_errors() {
    use gofile_dl::transport::extract_embedded_content_json;

    // `var content = {...}`, invalid first match skipped, and `};` inside JSON string preserved.
    let html_var = r#"<script>contentData = {not valid}; var  content = {"type":"file","name":"a};b.zip","link":"https://s/1"};</script>"#;
    let parsed = extract_embedded_content_json(html_var).unwrap();
    assert_eq!(parsed.name, "a};b.zip");

    // `retry_api_with_page_referer` success path, `error-notFound`, `error-rateLimit` exhaustion,
    // and linkless root file error propagation in `download_tracked_file`.
    let mock = MockTransport::default();
    mock.gets.lock().unwrap().extend([
        // Web fallback succeeds on referer-retried API call -> returns linkless root file.
        Ok(r#"{"status":"error-notPremium"}"#.to_string()),
        Ok(r#"{"status":"error-notPremium"}"#.to_string()),
        Ok("<html></html>".to_string()),
        Ok(r#"{"status":"ok","data":{"type":"file","name":"nolink.bin"}}"#.to_string()),
        // error-notFound
        Ok(r#"{"status":"error-notFound"}"#.to_string()),
        // error-rateLimit exhausted across all 4 attempts
        Ok(r#"{"status":"error-rateLimit"}"#.to_string()),
        Ok(r#"{"status":"error-rateLimit"}"#.to_string()),
        Ok(r#"{"status":"error-rateLimit"}"#.to_string()),
        Ok(r#"{"status":"error-rateLimit"}"#.to_string()),
    ]);

    let tmp = tempdir().unwrap();
    let mut client = GoFileClient::new(mock, None, WebsiteTokenConfig::default());
    let opts = DownloadOptions::new(tmp.path());
    assert!(matches!(
        execute_download(&mut client, "webok1", &opts, &NoopHooks),
        Err(GoFileError::Download { .. })
    ));
    assert!(matches!(
        client.fetch_contents("missing1", None),
        Err(GoFileError::ContentNotFound(_))
    ));
    assert!(matches!(
        client.fetch_contents("rl1", None),
        Err(GoFileError::RateLimited(_))
    ));
}

#[test]
fn test_md5_verified_skip_and_redownload_on_mismatch() {
    // MD5("hello")       = 5d41402abc4b2a76b9719d911017c592 (5 bytes)
    // MD5("world")       = 7d793037a0760186574b0282f2f435e7 (5 bytes)
    // MD5("hello world") = 5eb63bbbe01eeed093cb22bb8f5acdc3 (11 bytes)

    // 1. Existing child file with matching size & MD5 (case-insensitive hex) skips HTTP stream,
    //    cleans up stale `.part`, and records completion in incremental tracker.
    let tmp = tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let out_dir = tmp.path().join("out");
    let root_dir = out_dir.join("Album");
    std::fs::create_dir_all(&root_dir).unwrap();
    let existing = root_dir.join("match.bin");
    let stale_part = root_dir.join("match.bin.part");
    std::fs::write(&existing, b"hello").unwrap();
    std::fs::write(&stale_part, b"stale").unwrap();

    let mock_skip = MockTransport::default();
    mock_skip.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "Album",
            "children": {
                "f1": {
                    "type": "file",
                    "name": "match.bin",
                    "link": "https://store/match.bin",
                    "size": 5,
                    "md5": "5D41402ABC4B2A76b9719d911017c592"
                }
            }
        }
    }"#
    .to_string()));
    let mut client_skip = GoFileClient::new(
        mock_skip,
        Some("tok".to_string()),
        WebsiteTokenConfig::default(),
    );
    let mut opts_inc = DownloadOptions::new(&out_dir);
    opts_inc.incremental = true;
    opts_inc.config_dir = Some(cfg_dir.clone());

    let s_skip = execute_download(&mut client_skip, "md5folder1", &opts_inc, &NoopHooks).unwrap();
    assert_eq!(s_skip.files_skipped, 1);
    assert_eq!(s_skip.files_downloaded, 0);
    assert_eq!(
        client_skip.transport().stream_calls.load(Ordering::Relaxed),
        0
    );
    assert!(!stale_part.exists());
    assert_eq!(std::fs::read(&existing).unwrap(), b"hello");
    let tracker = DownloadTracker::with_config_dir(&cfg_dir, "md5folder1", None).unwrap();
    assert!(tracker.is_downloaded("f1", "match.bin"));

    // 2. Existing file with matching size (5) but mismatched MD5 re-downloads and overwrites.
    let mock_hash_mismatch = MockTransport::default();
    mock_hash_mismatch.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "Album",
            "children": {
                "f1": {
                    "type": "file",
                    "name": "match.bin",
                    "link": "https://store/match.bin",
                    "size": 5,
                    "md5": "7d793037a0760186574b0282f2f435e7"
                }
            }
        }
    }"#
    .to_string()));
    mock_hash_mismatch
        .streams
        .lock()
        .unwrap()
        .push_back(Ok(ScriptedStream {
            status: 200,
            content_length: Some(5),
            body: b"world".to_vec(),
        }));
    let mut client_hash = GoFileClient::new(
        mock_hash_mismatch,
        Some("tok".to_string()),
        WebsiteTokenConfig::default(),
    );
    let opts_plain = DownloadOptions::new(&out_dir);
    let s_hash = execute_download(&mut client_hash, "md5folder2", &opts_plain, &NoopHooks).unwrap();
    assert_eq!(s_hash.files_skipped, 0);
    assert_eq!(s_hash.files_downloaded, 1);
    assert_eq!(
        client_hash.transport().stream_calls.load(Ordering::Relaxed),
        1
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"world");

    // 3. Existing file with mismatched size re-downloads and overwrites.
    std::fs::write(&existing, b"hi").unwrap();
    let mock_size_mismatch = MockTransport::default();
    mock_size_mismatch.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "Album",
            "children": {
                "f1": {
                    "type": "file",
                    "name": "match.bin",
                    "link": "https://store/match.bin",
                    "size": 5,
                    "md5": "5d41402abc4b2a76b9719d911017c592"
                }
            }
        }
    }"#
    .to_string()));
    mock_size_mismatch
        .streams
        .lock()
        .unwrap()
        .push_back(Ok(ScriptedStream {
            status: 200,
            content_length: Some(5),
            body: b"hello".to_vec(),
        }));
    let mut client_size = GoFileClient::new(
        mock_size_mismatch,
        Some("tok".to_string()),
        WebsiteTokenConfig::default(),
    );
    let s_size = execute_download(&mut client_size, "md5folder3", &opts_plain, &NoopHooks).unwrap();
    assert_eq!(s_size.files_skipped, 0);
    assert_eq!(s_size.files_downloaded, 1);
    assert_eq!(
        client_size.transport().stream_calls.load(Ordering::Relaxed),
        1
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"hello");

    // 4. Single-file root share (`ContentNode`) with matching MD5 skips cleanly.
    let root_file = out_dir.join("solo.bin");
    std::fs::write(&root_file, b"hello world").unwrap();
    let mock_root = MockTransport::default();
    mock_root.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "file",
            "name": "solo.bin",
            "link": "https://store/solo.bin",
            "size": 11,
            "md5": "5EB63BBBE01EEED093CB22BB8F5ACDC3"
        }
    }"#
    .to_string()));
    let mut client_root = GoFileClient::new(
        mock_root,
        Some("tok".to_string()),
        WebsiteTokenConfig::default(),
    );
    let s_root = execute_download(&mut client_root, "md5root1", &opts_plain, &NoopHooks).unwrap();
    assert_eq!(s_root.files_skipped, 1);
    assert_eq!(s_root.files_downloaded, 0);
    assert_eq!(
        client_root.transport().stream_calls.load(Ordering::Relaxed),
        0
    );
    assert_eq!(s_root.root_name, "solo.bin");
    assert_eq!(s_root.root_path, root_file);
}

#[cfg(unix)]
#[test]
fn test_md5_skip_rejects_symlink_and_replaces_with_regular_file() {
    let tmp = tempdir().unwrap();
    let outside_file = tmp.path().join("outside.bin");
    std::fs::write(&outside_file, b"hello").unwrap();

    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let dest = out_dir.join("solo.bin");
    std::os::unix::fs::symlink(&outside_file, &dest).unwrap();

    let mock = MockTransport::default();
    mock.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "file",
            "name": "solo.bin",
            "link": "https://store/solo.bin",
            "size": 5,
            "md5": "5d41402abc4b2a76b9719d911017c592"
        }
    }"#
    .to_string()));
    mock.streams.lock().unwrap().push_back(Ok(ScriptedStream {
        status: 200,
        content_length: Some(5),
        body: b"hello".to_vec(),
    }));

    let mut client =
        GoFileClient::new(mock, Some("tok".to_string()), WebsiteTokenConfig::default());
    let opts = DownloadOptions::new(&out_dir);
    let summary = execute_download(&mut client, "md5sym1", &opts, &NoopHooks).unwrap();
    assert_eq!(summary.files_skipped, 0);
    assert_eq!(summary.files_downloaded, 1);
    assert_eq!(client.transport().stream_calls.load(Ordering::Relaxed), 1);

    let meta = std::fs::symlink_metadata(&dest).unwrap();
    assert!(!meta.file_type().is_symlink());
    assert!(meta.file_type().is_file());
    assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
}

#[derive(Default)]
struct SummaryCaptureHooks {
    summary: Mutex<Option<DownloadSummary>>,
}

impl ProgressHooks for SummaryCaptureHooks {
    fn on_summary(&self, summary: &DownloadSummary) {
        *self.summary.lock().unwrap() = Some(summary.clone());
    }
}

#[test]
fn test_incremental_sync_redownloads_stale_md5_and_missing_local_file() {
    // MD5("world") = 7d793037a0760186574b0282f2f435e7 (5 bytes)
    let tmp = tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let out_dir = tmp.path().join("out");
    let folder = out_dir.join("SyncBox");
    std::fs::create_dir_all(&folder).unwrap();

    // Existing file with stale content, missing tracked file, and existing unhashed tracked file.
    std::fs::write(folder.join("stale.bin"), b"hello").unwrap();
    std::fs::write(folder.join("unhashed.bin"), b"keep").unwrap();

    let mut tracker = DownloadTracker::with_config_dir(&cfg_dir, "syncbox1", None).unwrap();
    tracker.mark_downloaded("f_stale", "stale.bin").unwrap();
    tracker.mark_downloaded("f_deleted", "deleted.bin").unwrap();
    tracker
        .mark_downloaded("f_unhashed", "unhashed.bin")
        .unwrap();

    let mock = MockTransport::default();
    mock.gets.lock().unwrap().push_back(Ok(r#"{
        "status": "ok",
        "data": {
            "type": "folder",
            "name": "SyncBox",
            "children": {
                "f_deleted": {
                    "type": "file",
                    "name": "deleted.bin",
                    "link": "https://store/deleted.bin",
                    "size": 3
                },
                "f_stale": {
                    "type": "file",
                    "name": "stale.bin",
                    "link": "https://store/stale.bin",
                    "size": 5,
                    "md5": "7d793037a0760186574b0282f2f435e7"
                },
                "f_unhashed": {
                    "type": "file",
                    "name": "unhashed.bin",
                    "link": "https://store/unhashed.bin",
                    "size": 4
                }
            }
        }
    }"#
    .to_string()));
    // BTreeMap iterates keys alphabetically: f_deleted, f_stale, f_unhashed.
    mock.streams.lock().unwrap().extend([
        Ok(ScriptedStream {
            status: 200,
            content_length: Some(3),
            body: b"NEW".to_vec(),
        }),
        Ok(ScriptedStream {
            status: 200,
            content_length: Some(5),
            body: b"world".to_vec(),
        }),
    ]);

    let mut client =
        GoFileClient::new(mock, Some("tok".to_string()), WebsiteTokenConfig::default());
    let mut opts = DownloadOptions::new(&out_dir);
    opts.incremental = true;
    opts.config_dir = Some(cfg_dir);
    let hooks = SummaryCaptureHooks::default();

    let summary = execute_download(&mut client, "syncbox1", &opts, &hooks).unwrap();
    assert_eq!(summary.files_downloaded, 2);
    assert_eq!(summary.files_skipped, 1);
    assert_eq!(summary.files_failed, 0);
    assert_eq!(client.transport().stream_calls.load(Ordering::Relaxed), 2);
    assert_eq!(std::fs::read(folder.join("stale.bin")).unwrap(), b"world");
    assert_eq!(std::fs::read(folder.join("deleted.bin")).unwrap(), b"NEW");
    assert_eq!(std::fs::read(folder.join("unhashed.bin")).unwrap(), b"keep");
    assert_eq!(hooks.summary.lock().unwrap().as_ref(), Some(&summary));
}
