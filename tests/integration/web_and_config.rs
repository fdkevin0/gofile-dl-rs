//! Integration tests for `AppConfig`, Basic Auth, stateless HMAC CSRF, path-confined
//! `/browse`, and the complete `axum` HTTP task lifecycle.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use gofile_dl::config::{AppConfig, AuthConfig, CsrfConfig};
use gofile_dl::downloader::{DownloadSummary, ProgressHooks};
use gofile_dl::error::GoFileError;
use gofile_dl::security::{generate_csrf_token, verify_basic_auth, verify_csrf_token};
use gofile_dl::tasks::{StartTaskRequest, TaskManager, TaskStatus, TaskWorkerFn};
use gofile_dl::web::{build_router, WebAppState};
use http_body_util::BodyExt;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tower::ServiceExt;

type StepFn = Box<
    dyn FnOnce(StartTaskRequest, Arc<AppConfig>, Arc<dyn ProgressHooks>) -> Result<(), GoFileError>
        + Send,
>;

fn scripted_worker(steps: Vec<StepFn>) -> TaskWorkerFn {
    let queue = Arc::new(Mutex::new(VecDeque::from(steps)));
    Arc::new(move |req, cfg, hooks| {
        let step = queue.lock().unwrap().pop_front().unwrap();
        step(req, cfg, hooks)
    })
}

fn build_test_app(
    base_dir: &Path,
    auth_enabled: bool,
    worker: TaskWorkerFn,
) -> (axum::Router, Arc<AppConfig>) {
    let (router, cfg, _) = build_test_app_with_tasks(base_dir, auth_enabled, worker);
    (router, cfg)
}

fn build_test_app_with_tasks(
    base_dir: &Path,
    auth_enabled: bool,
    worker: TaskWorkerFn,
) -> (axum::Router, Arc<AppConfig>, TaskManager) {
    let mut cfg = AppConfig {
        base_dir: base_dir.to_path_buf(),
        secret_key: "test-secret-key-999".to_string(),
        ..AppConfig::default()
    };
    cfg.auth.enabled = auth_enabled;
    cfg.auth.username = "admin".to_string();
    cfg.auth.password = "s3cr3t".to_string();
    let cfg_arc = Arc::new(cfg);
    let tasks = TaskManager::with_worker(Arc::clone(&cfg_arc), worker);
    let state = WebAppState {
        config: Arc::clone(&cfg_arc),
        tasks: tasks.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    };
    (build_router(state), cfg_arc, tasks)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn test_config_retries_clamp_and_security_rejections() {
    let mut cfg = AppConfig::default();
    let env = HashMap::from([
        ("DEFAULT_RETRIES".to_string(), "99".to_string()),
        ("MAX_CONCURRENT_DOWNLOADS".to_string(), "0".to_string()),
    ]);
    cfg.apply_env_map(&env).unwrap();
    assert_eq!(cfg.default_retries, 10);
    assert_eq!(cfg.max_concurrent_downloads, 1);

    cfg.apply_env_map(&HashMap::from([(
        "MAX_CONCURRENT_DOWNLOADS".to_string(),
        "3".to_string(),
    )]))
    .unwrap();
    assert_eq!(cfg.max_concurrent_downloads, 3);

    let strict_csrf = CsrfConfig {
        enabled: true,
        time_limit: 10,
    };
    assert!(!verify_csrf_token("malformed", "sec", &strict_csrf));
    assert!(!verify_csrf_token(
        "notanumber.nonce.sig",
        "sec",
        &strict_csrf
    ));
    assert!(!verify_csrf_token("100.nonce.sig", "sec", &strict_csrf));

    // Reject non-canonical uppercase hex and `+`-prefixed hex signatures (valid HMAC for
    // `"1700000000.n0"` with secret `"sec"` starts with byte `0x00`).
    let no_expiry = CsrfConfig {
        enabled: true,
        time_limit: 0,
    };
    let canonical =
        "1700000000.n0.0079f773b54b0efa5f764bf62fe3dd06605726b6b172d00e7c497d2191578456";
    let upper = "1700000000.n0.0079F773B54B0EFA5F764BF62FE3DD06605726B6B172D00E7C497D2191578456";
    let plus_prefixed =
        "1700000000.n0.+079f773b54b0efa5f764bf62fe3dd06605726b6b172d00e7c497d2191578456";
    assert!(verify_csrf_token(canonical, "sec", &no_expiry));
    assert!(!verify_csrf_token(upper, "sec", &no_expiry));
    assert!(!verify_csrf_token(plus_prefixed, "sec", &no_expiry));

    let auth = AuthConfig {
        enabled: true,
        username: "u".to_string(),
        password: "p".to_string(),
    };
    assert!(!verify_basic_auth(Some("Bearer xyz"), &auth));
    assert!(!verify_basic_auth(Some("Basic !!!not_base64!!!"), &auth));
    assert!(!verify_basic_auth(Some("Basic dXNlcm9ubHk="), &auth));
}

#[tokio::test]
async fn test_health_basic_auth_and_index_csrf_rendering() {
    let tmp = tempdir().unwrap();
    let worker: TaskWorkerFn = Arc::new(|_req, _cfg, _hooks| Ok(()));
    let (app, cfg) = build_test_app(tmp.path(), true, worker);

    // `/health` is unauthenticated for Docker container probes.
    let res_health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_health.status(), StatusCode::OK);
    let h_json = read_json(res_health).await;
    assert_eq!(h_json["status"], "ok");
    assert_eq!(h_json["application"]["version"], "0.1.0-test");
    assert_eq!(h_json["directories"]["writable"], true);

    // Protected `/tasks` without credentials returns 401 + WWW-Authenticate
    let res_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(res_unauth
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Basic"));

    // Valid Basic Auth renders `/` with injected CSRF token
    let creds = BASE64_STD.encode("admin:s3cr3t");
    let res_idx = app
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::AUTHORIZATION, format!("Basic {creds}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_idx.status(), StatusCode::OK);
    let html = String::from_utf8(
        res_idx
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("{{ csrf_token() }}"));
    let _ = cfg;
}

#[tokio::test]
async fn test_web_task_lifecycle_multipart_post_root_and_browse_confinement() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("alpha")).unwrap();
    std::fs::create_dir_all(tmp.path().join("beta")).unwrap();

    let (t2_started_tx, t2_started_rx) = mpsc::channel::<()>();
    let (t2_release_tx, t2_release_rx) = mpsc::channel::<()>();
    let worker = scripted_worker(vec![
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("dl_folder");
            let target_dir = cfg.base_dir.join("dl_folder");
            std::fs::create_dir_all(&target_dir)?;
            let fpath = target_dir.join("sample.bin");
            std::fs::write(&fpath, b"12345678")?;
            hooks.on_file_progress(&fpath, 50, Some(8), None);
            hooks.on_overall_progress(100, "dl_folder");
            Ok(())
        }),
        Box::new(move |_req, _cfg, hooks| {
            hooks.on_name("active_folder");
            t2_started_tx.send(()).unwrap();
            let _ = t2_release_rx.recv();
            Err(GoFileError::Cancelled)
        }),
    ]);

    let (app, cfg, tasks) = build_test_app_with_tasks(tmp.path(), false, worker);
    let csrf = generate_csrf_token(&cfg.secret_key);

    // 1. CSRF missing -> 400 Bad Request
    let bad_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Fabc123"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::BAD_REQUEST);

    // 2. Regression test for Bug #5: `POST /` starts task directly (202) instead of 302 -> 405!
    let body_form = format!(
        "csrf_token={csrf}&url=https%3A%2F%2Fgofile.io%2Fd%2Fabc123&retries=2&incremental=true"
    );
    let res_post_root = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_post_root.status(), StatusCode::ACCEPTED);
    let tid1 = read_json(res_post_root).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid1, Duration::from_secs(5)));

    // 3. Multipart form-data on `/start` (matching browser `new FormData(form)`)
    let boundary = "----GoFileTestBoundary";
    let mp_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\nhttps://gofile.io/d/xyz987\r\n--{boundary}--\r\n"
    );
    let res_mp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .header("X-CSRFToken", &csrf)
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_mp.status(), StatusCode::ACCEPTED);
    let tid2 = read_json(res_mp).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    t2_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // 4. Check `/progress/{id}`
    let res_prog = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/progress/{tid1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_prog.status(), StatusCode::OK);

    // 5a. Completed task (`tid1`) must NOT resurrect into `paused` on `/pause/{tid1}`
    let res_pause_completed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/pause/{tid1}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_pause_completed.status(), StatusCode::OK);
    let pause_completed_json = read_json(res_pause_completed).await;
    assert_eq!(pause_completed_json["paused"], false);
    assert_eq!(pause_completed_json["status"], "completed");

    // 5b. Toggle `/pause/{tid2}` on active task, `/cancel/{tid2}`, `/remove/{tid2}`, and `/delete/{tid1}`
    let res_pause = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/pause/{tid2}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_pause.status(), StatusCode::OK);
    assert_eq!(read_json(res_pause).await["paused"], true);

    let res_cancel = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/cancel/{tid2}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_cancel.status(), StatusCode::OK);
    let _ = t2_release_tx.send(());
    assert!(tasks.wait_for_task(&tid2, Duration::from_secs(5)));

    let res_remove = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/remove/{tid2}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_remove.status(), StatusCode::OK);

    let res_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/delete/{tid1}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_delete.status(), StatusCode::OK);
    assert!(!tmp.path().join("dl_folder").exists());

    // 6. `/browse` directory confinement against `../../etc` escape attempt
    let res_browse_escape = app
        .oneshot(
            Request::builder()
                .uri("/browse?path=../../..")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_browse_escape.status(), StatusCode::OK);
    let b_json = read_json(res_browse_escape).await;
    assert_eq!(b_json["at_base"], true);
    assert_eq!(b_json["directories"], serde_json::json!(["alpha", "beta"]));
}

#[test]
fn task_expiry_pruning_evicts_expired_terminal_tasks() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&config_dir).unwrap();
    let seeded = serde_json::json!({
        "version": 1,
        "tasks": {
            "expired-task": {
                "snapshot": {
                    "progress": 100,
                    "overall_progress": 100,
                    "current_folder": "Old",
                    "download_speed": 0.0,
                    "status": "completed",
                    "error_message": "",
                    "url": "https://gofile.io/d/Old1",
                    "name": "Old",
                    "timestamp": 1.0,
                    "files": [],
                    "paused": false
                },
                "request": {
                    "url": "https://gofile.io/d/Old1",
                    "retries": 1,
                    "strip_emojis": false,
                    "incremental": false,
                    "folder_pattern": "NEW"
                }
            },
            "fresh-task": {
                "snapshot": {
                    "progress": 100,
                    "overall_progress": 100,
                    "current_folder": "Fresh",
                    "download_speed": 0.0,
                    "status": "completed",
                    "error_message": "",
                    "url": "https://gofile.io/d/Fresh1",
                    "name": "Fresh",
                    "timestamp": 9_999_999_999.0,
                    "files": [],
                    "paused": false
                },
                "request": {
                    "url": "https://gofile.io/d/Fresh1",
                    "retries": 1,
                    "strip_emojis": false,
                    "incremental": false,
                    "folder_pattern": "NEW"
                }
            }
        }
    });
    std::fs::write(
        config_dir.join("tasks.json"),
        serde_json::to_string(&seeded).unwrap(),
    )
    .unwrap();

    let cfg = AppConfig {
        base_dir: tmp.path().to_path_buf(),
        config_dir: Some(config_dir),
        task_expiry: 60,
        ..AppConfig::default()
    };
    let mgr = TaskManager::with_worker(Arc::new(cfg), Arc::new(|_, _, _| Ok(())));

    let remaining = mgr.list_tasks();
    assert!(!remaining.contains_key("expired-task"));
    assert!(remaining.contains_key("fresh-task"));
}

#[tokio::test]
async fn tasks_endpoint_rotates_x_csrf_token_header() {
    let tmp = tempdir().unwrap();
    let worker: TaskWorkerFn = Arc::new(|_req, _cfg, _hooks| Ok(()));
    let (app, _cfg) = build_test_app(tmp.path(), false, worker);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let rotated = res
        .headers()
        .get("X-CSRF-Token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!rotated.is_empty());

    // Rotated header token must authorize a subsequent mutating request.
    let res_start = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRF-Token", &rotated)
                .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2FRotate1"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_start.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn retry_endpoint_restarts_failed_task_with_original_request_and_enforces_csrf() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let (req_tx, req_rx) = mpsc::channel::<StartTaskRequest>();
    let req_tx1 = req_tx.clone();
    let req_tx2 = req_tx;

    let worker = scripted_worker(vec![
        Box::new(move |req, cfg, hooks| {
            req_tx1.send(req).unwrap();
            hooks.on_name("RetryFolder");
            let failed_file = cfg.base_dir.join("RetryFolder").join("broken.bin");
            hooks.on_file_progress(&failed_file, -2, Some(1024), None);
            Err(GoFileError::Download {
                message: "simulated drop".to_string(),
                filename: "broken.bin".to_string(),
                url: "https://gofile.io/d/retry01".to_string(),
            })
        }),
        Box::new(move |req, cfg, hooks| {
            req_tx2.send(req).unwrap();
            hooks.on_name("RetryFolder");
            let ok_file = cfg.base_dir.join("RetryFolder").join("ok.bin");
            hooks.on_file_progress(&ok_file, 100, Some(2048), None);
            hooks.on_overall_progress(100, "RetryFolder");
            Ok(())
        }),
    ]);

    let (app, cfg, tasks) = build_test_app_with_tasks(tmp.path(), false, worker);
    let csrf = generate_csrf_token(&cfg.secret_key);

    // Start task with rich options that must survive retry.
    let form = format!(
        "csrf_token={csrf}&url=https%3A%2F%2Fgofile.io%2Fd%2Fretry01&directory=sub&password=pw123&throttle=500&retries=4&strip_emojis=true&incremental=true&folder_pattern=HOT%7CNEW&premium_token=prem-tok"
    );
    let res_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_start.status(), StatusCode::ACCEPTED);
    let tid = read_json(res_start).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    let first_req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let snapshot_failed = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/tasks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(snapshot_failed[&tid]["status"], "error");
    assert!(snapshot_failed[&tid]["error_message"]
        .as_str()
        .unwrap()
        .contains("simulated drop"));

    // Missing CSRF token on /retry/{id} returns 400.
    let res_no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_no_csrf.status(), StatusCode::BAD_REQUEST);

    // Unknown task ID returns 404.
    let res_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/retry/does-not-exist")
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_missing.status(), StatusCode::NOT_FOUND);

    // Retry failed task in place and verify original request fields are preserved.
    let res_retry = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_retry.status(), StatusCode::ACCEPTED);
    let retry_json = read_json(res_retry).await;
    assert_eq!(retry_json["task_id"], tid);
    assert_eq!(retry_json["status"], "queued");

    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    let second_req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(second_req.url, first_req.url);
    assert_eq!(second_req.directory, first_req.directory);
    assert_eq!(second_req.password, first_req.password);
    assert_eq!(second_req.throttle_kbps, first_req.throttle_kbps);
    assert_eq!(second_req.retries, first_req.retries);
    assert_eq!(second_req.strip_emojis, first_req.strip_emojis);
    assert_eq!(second_req.incremental, first_req.incremental);
    assert_eq!(second_req.folder_pattern, first_req.folder_pattern);
    assert_eq!(second_req.premium_token, first_req.premium_token);

    let snapshot_ok = read_json(
        app.oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(snapshot_ok[&tid]["status"], "completed");
    assert_eq!(snapshot_ok[&tid]["error_message"], "");
    assert_eq!(snapshot_ok[&tid]["files"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot_ok[&tid]["files"][0]["progress"], 100);
}

#[tokio::test]
async fn retry_endpoint_rejects_active_task_and_isolates_cancelled_stale_worker() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let (started1_tx, started1_rx) = mpsc::channel::<()>();
    let (release1_tx, release1_rx) = mpsc::channel::<()>();
    let (events_tx, events_rx) = mpsc::channel::<&'static str>();
    let events_tx1 = events_tx.clone();
    let events_tx2 = events_tx;

    let worker = scripted_worker(vec![
        Box::new(move |_req, _cfg, hooks| {
            started1_tx.send(()).unwrap();
            release1_rx.recv().unwrap();
            // Stale progress callback after retry must be ignored.
            hooks.on_name("StaleAttempt");
            events_tx1.send("attempt1_exited").unwrap();
            Err(GoFileError::Cancelled)
        }),
        Box::new(move |_req, _cfg, hooks| {
            events_tx2.send("attempt2_started").unwrap();
            hooks.on_name("FreshAttempt");
            hooks.on_overall_progress(100, "FreshAttempt");
            Ok(())
        }),
    ]);

    let (app, cfg, tasks) = build_test_app_with_tasks(tmp.path(), false, worker);
    let csrf = generate_csrf_token(&cfg.secret_key);

    let res_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Fcancelretry"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_start.status(), StatusCode::ACCEPTED);
    let tid = read_json(res_start).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    started1_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Retrying while active must return 409 Conflict.
    let res_conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_conflict.status(), StatusCode::CONFLICT);

    // Cancel task while worker 1 is still unwinding, then immediately retry.
    let res_cancel = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/cancel/{tid}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_cancel.status(), StatusCode::OK);

    let res_retry = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_retry.status(), StatusCode::ACCEPTED);

    // Release worker 1; worker 2 must only start after worker 1 exits, and stale finalization must not clobber attempt 2.
    release1_tx.send(()).unwrap();
    assert_eq!(
        events_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "attempt1_exited"
    );
    assert_eq!(
        events_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "attempt2_started"
    );
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));

    let tasks_json = read_json(
        app.oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(tasks_json[&tid]["status"], "completed");
    assert_eq!(tasks_json[&tid]["name"], "FreshAttempt");
}

#[tokio::test]
async fn task_persistence_survives_restart_recovers_interrupted_and_scrubs_secrets() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();

    let cfg_arc = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        secret_key: "persist-secret-key".to_string(),
        ..AppConfig::default()
    });
    let csrf = generate_csrf_token(&cfg_arc.secret_key);

    // Instance 1: Task A completes (writing a file), Task B stays blocked to simulate mid-download restart.
    let (b_started_tx, b_started_rx) = mpsc::channel::<()>();
    let (b_release_tx, b_release_rx) = mpsc::channel::<()>();
    let worker1 = scripted_worker(vec![
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("SavedFolder");
            let folder = cfg.base_dir.join("SavedFolder");
            std::fs::create_dir_all(&folder)?;
            let fpath = folder.join("clip.bin");
            std::fs::write(&fpath, b"payload")?;
            hooks.on_file_progress(&fpath, 100, Some(7), None);
            hooks.on_overall_progress(100, "SavedFolder");
            Ok(())
        }),
        Box::new(move |_req, _cfg, hooks| {
            hooks.on_name("InFlightFolder");
            b_started_tx.send(()).unwrap();
            let _ = b_release_rx.recv();
            Err(GoFileError::Cancelled)
        }),
    ]);

    let tasks1 = TaskManager::with_worker(Arc::clone(&cfg_arc), worker1);
    let app1 = build_router(WebAppState {
        config: Arc::clone(&cfg_arc),
        tasks: tasks1.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    });

    let res_a = app1
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(
                    "url=https%3A%2F%2Fgofile.io%2Fd%2Fdone01&password=super-secret-pw&premium_token=secret-prem-token&retries=5&incremental=true",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_a.status(), StatusCode::ACCEPTED);
    let tid_a = read_json(res_a).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks1.wait_for_task(&tid_a, Duration::from_secs(5)));

    let res_b = app1
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(
                    "url=https%3A%2F%2Fgofile.io%2Fd%2Finflight02&retries=4&strip_emojis=true",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_b.status(), StatusCode::ACCEPTED);
    let tid_b = read_json(res_b).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    b_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Verify tasks.json exists and does not persist plaintext secrets.
    let raw_store = std::fs::read_to_string(config_dir.join("tasks.json")).unwrap();
    assert!(!raw_store.contains("super-secret-pw"));
    assert!(!raw_store.contains("secret-prem-token"));

    // Release instance 1's blocked thread only after snapshotting tasks.json for instance 2.
    let store_copy = config_dir.join("tasks.json");
    let saved_before_release = std::fs::read(&store_copy).unwrap();
    let _ = b_release_tx.send(());
    assert!(tasks1.wait_for_task(&tid_b, Duration::from_secs(5)));
    std::fs::write(&store_copy, saved_before_release).unwrap();

    // Instance 2: simulates container restart reading CONFIG_DIR/tasks.json.
    let (retry_req_tx, retry_req_rx) = mpsc::channel::<StartTaskRequest>();
    let worker2: TaskWorkerFn = Arc::new(
        move |req: StartTaskRequest, _cfg: Arc<AppConfig>, hooks: Arc<dyn ProgressHooks>| {
            retry_req_tx.send(req).unwrap();
            hooks.on_name("RecoveredFolder");
            hooks.on_overall_progress(100, "RecoveredFolder");
            Ok(())
        },
    );
    let tasks2 = TaskManager::with_worker(Arc::clone(&cfg_arc), worker2);
    let app2 = build_router(WebAppState {
        config: Arc::clone(&cfg_arc),
        tasks: tasks2.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    });

    let restored = read_json(
        app2.clone()
            .oneshot(
                Request::builder()
                    .uri("/tasks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(restored[&tid_a]["status"], "completed");
    assert_eq!(restored[&tid_a]["name"], "SavedFolder");
    assert_eq!(restored[&tid_a]["files"].as_array().unwrap().len(), 1);
    assert_eq!(restored[&tid_b]["status"], "error");
    assert_eq!(restored[&tid_b]["name"], "InFlightFolder");
    assert_eq!(
        restored[&tid_b]["error_message"],
        "Interrupted by server restart"
    );

    // Retry recovered task B after restart.
    let res_retry_b = app2
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid_b}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_retry_b.status(), StatusCode::ACCEPTED);
    assert!(tasks2.wait_for_task(&tid_b, Duration::from_secs(5)));
    let retried_req = retry_req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(retried_req.url, "https://gofile.io/d/inflight02");
    assert_eq!(retried_req.retries, 4);
    assert!(retried_req.strip_emojis);

    // Delete restored task A's files from disk using persisted out_path.
    assert!(base_dir.join("SavedFolder").exists());
    let res_del_a = app2
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/delete/{tid_a}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_a.status(), StatusCode::OK);
    assert!(!base_dir.join("SavedFolder").exists());

    // Instance 3: deleted task A stays gone, retried task B stays completed.
    let tasks3 = TaskManager::with_worker(Arc::clone(&cfg_arc), Arc::new(|_, _, _| Ok(())));
    let final_map = tasks3.list_tasks();
    assert!(!final_map.contains_key(&tid_a));
    assert_eq!(final_map[&tid_b].status, TaskStatus::Completed);
    assert_eq!(final_map[&tid_b].name, "RecoveredFolder");
}

#[test]
fn task_persistence_ignores_corrupt_store_and_unconfined_out_path() {
    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");
    let outside_file = tmp.path().join("outside_keep.txt");
    let inside_sentinel = base_dir.join("sentinel_keep.txt");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(&outside_file, b"must-not-delete").unwrap();
    std::fs::write(&inside_sentinel, b"base-dir-must-survive").unwrap();

    let cfg = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        ..AppConfig::default()
    });

    // Corrupt JSON does not prevent startup.
    std::fs::write(config_dir.join("tasks.json"), "{not valid json").unwrap();
    let mgr_corrupt = TaskManager::with_worker(Arc::clone(&cfg), Arc::new(|_, _, _| Ok(())));
    assert!(mgr_corrupt.list_tasks().is_empty());

    // Tampered out_path outside base_dir OR equal to base_dir ("", ".", <base_dir>) must be stripped on load.
    let make_entry = |out_path: String| {
        serde_json::json!({
            "snapshot": {
                "progress": 100,
                "overall_progress": 100,
                "current_folder": "N/A",
                "download_speed": 0.0,
                "status": "completed",
                "error_message": "",
                "url": "https://gofile.io/d/safe01",
                "name": "safe01",
                "timestamp": 9_999_999_999.0,
                "files": [],
                "paused": false
            },
            "out_path": out_path,
            "request": {
                "url": "https://gofile.io/d/safe01",
                "retries": 3,
                "strip_emojis": false,
                "incremental": false,
                "folder_pattern": "NEW"
            }
        })
    };
    let tampered = serde_json::json!({
        "version": 1,
        "tasks": {
            "outside-id": make_entry(outside_file.to_string_lossy().into_owned()),
            "empty-out-path": make_entry(String::new()),
            "dot-out-path": make_entry(".".to_string()),
            "base-dir-out-path": make_entry(base_dir.to_string_lossy().into_owned())
        }
    });
    std::fs::write(
        config_dir.join("tasks.json"),
        serde_json::to_string(&tampered).unwrap(),
    )
    .unwrap();

    let mgr_tampered = TaskManager::with_worker(cfg, Arc::new(|_, _, _| Ok(())));
    let loaded = mgr_tampered.list_tasks();
    assert!(loaded.contains_key("outside-id"));
    assert!(loaded.contains_key("empty-out-path"));
    assert!(loaded.contains_key("dot-out-path"));
    assert!(loaded.contains_key("base-dir-out-path"));

    let _ = mgr_tampered.delete_task_files("outside-id").unwrap();
    let _ = mgr_tampered.delete_task_files("empty-out-path").unwrap();
    let _ = mgr_tampered.delete_task_files("dot-out-path").unwrap();
    let _ = mgr_tampered.delete_task_files("base-dir-out-path").unwrap();

    assert!(outside_file.exists());
    assert!(base_dir.exists());
    assert!(inside_sentinel.exists());
}

#[tokio::test]
async fn clear_completed_endpoint_removes_only_succeeded_tasks_keeps_files_and_persists() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();

    let (active_started_tx, active_started_rx) = mpsc::channel::<()>();
    let (active_release_tx, active_release_rx) = mpsc::channel::<()>();

    let worker = scripted_worker(vec![
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("CleanDone");
            let dir = cfg.base_dir.join("CleanDone");
            std::fs::create_dir_all(&dir)?;
            let fpath = dir.join("file.bin");
            std::fs::write(&fpath, b"downloaded-content")?;
            hooks.on_file_progress(&fpath, 100, Some(18), None);
            hooks.on_overall_progress(100, "CleanDone");
            Ok(())
        }),
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("PartialDone");
            let ok_path = cfg.base_dir.join("PartialDone").join("ok.bin");
            let fail_path = cfg.base_dir.join("PartialDone").join("bad.bin");
            hooks.on_file_progress(&ok_path, 100, Some(10), None);
            hooks.on_file_progress(&fail_path, -2, Some(10), None);
            hooks.on_overall_progress(100, "PartialDone");
            Ok(())
        }),
        Box::new(|_req, _cfg, hooks| {
            hooks.on_name("FailedTask");
            Err(GoFileError::Download {
                message: "boom".to_string(),
                filename: "a.bin".to_string(),
                url: "https://gofile.io/d/fail03".to_string(),
            })
        }),
        Box::new(move |_req, _cfg, hooks| {
            hooks.on_name("RunningTask");
            active_started_tx.send(()).unwrap();
            let _ = active_release_rx.recv();
            Ok(())
        }),
    ]);

    let cfg = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        secret_key: "clear-completed-secret".to_string(),
        ..AppConfig::default()
    });
    let tasks = TaskManager::with_worker(Arc::clone(&cfg), worker);
    let app = build_router(WebAppState {
        config: Arc::clone(&cfg),
        tasks: tasks.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    });
    let csrf = generate_csrf_token(&cfg.secret_key);

    // Start 4 tasks: clean completed, partially-failed completed, error, and active running.
    let tid_ok = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/start")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("X-CSRFToken", &csrf)
                    .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Fok01"))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid_ok, Duration::from_secs(5)));

    let tid_partial = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/start")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("X-CSRFToken", &csrf)
                    .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Fpartial02"))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid_partial, Duration::from_secs(5)));

    let tid_fail = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/start")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("X-CSRFToken", &csrf)
                    .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Ffail03"))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid_fail, Duration::from_secs(5)));

    let tid_active = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/start")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("X-CSRFToken", &csrf)
                    .body(Body::from("url=https%3A%2F%2Fgofile.io%2Fd%2Factive04"))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    active_started_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap();

    // Clear completed removes only tid_ok (keeps partial, error, active, and downloaded files).
    let res_clear = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/tasks/clear-completed")
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_clear.status(), StatusCode::OK);
    assert_eq!(read_json(res_clear).await["removed"], 1);

    // Second clear reports 0 removed.
    let res_clear_again = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/tasks/clear-completed")
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_clear_again.status(), StatusCode::OK);
    assert_eq!(read_json(res_clear_again).await["removed"], 0);

    let remaining = read_json(
        app.oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    let remaining_obj = remaining.as_object().unwrap();
    assert!(!remaining_obj.contains_key(&tid_ok));
    assert!(remaining_obj.contains_key(&tid_partial));
    assert!(remaining_obj.contains_key(&tid_fail));
    assert!(remaining_obj.contains_key(&tid_active));
    assert!(base_dir.join("CleanDone").join("file.bin").exists());

    // Finish active task and verify cleared state persists across restart.
    active_release_tx.send(()).unwrap();
    assert!(tasks.wait_for_task(&tid_active, Duration::from_secs(5)));

    let restarted = TaskManager::with_worker(cfg, Arc::new(|_, _, _| Ok(())));
    let persisted_map = restarted.list_tasks();
    assert!(!persisted_map.contains_key(&tid_ok));
    assert!(persisted_map.contains_key(&tid_partial));
    assert!(persisted_map.contains_key(&tid_fail));
    assert_eq!(persisted_map[&tid_active].status, TaskStatus::Completed);
}

#[tokio::test]
async fn password_required_error_allows_supplying_password_and_cards_expose_dest_dir() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(base_dir.join("vault")).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();

    let (req_tx, req_rx) = mpsc::channel::<StartTaskRequest>();
    let tx1 = req_tx.clone();
    let tx2 = req_tx.clone();
    let tx3 = req_tx;
    let worker = scripted_worker(vec![
        Box::new(move |req, _cfg, _hooks| {
            tx1.send(req).unwrap();
            Err(GoFileError::Password("passwordRequired".to_string()))
        }),
        Box::new(move |req, _cfg, _hooks| {
            tx2.send(req).unwrap();
            Err(GoFileError::Password("passwordWrong".to_string()))
        }),
        Box::new(move |req, _cfg, hooks| {
            tx3.send(req).unwrap();
            hooks.on_name("UnlockedFolder");
            hooks.on_overall_progress(100, "UnlockedFolder");
            Ok(())
        }),
    ]);

    let cfg = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        secret_key: "pw-retry-secret".to_string(),
        ..AppConfig::default()
    });
    let tasks = TaskManager::with_worker(Arc::clone(&cfg), worker);
    let app = build_router(WebAppState {
        config: Arc::clone(&cfg),
        tasks: tasks.clone(),
        template_path: None,
        app_version: "0.1.1-test".to_string(),
    });
    let csrf = generate_csrf_token(&cfg.secret_key);

    // 1. Start without password -> fails with `Password error: passwordRequired`, exposes `password_required: true` and `directory`.
    let res_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(
                    "url=https%3A%2F%2Fgofile.io%2Fd%2Flocked01&directory=vault&retries=5&strip_emojis=true",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_start.status(), StatusCode::ACCEPTED);
    let tid = read_json(res_start).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    let first_req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first_req.password, None);

    let expected_dest = std::fs::canonicalize(base_dir.join("vault"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let snap1 = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/tasks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(snap1[&tid]["status"], "error");
    assert_eq!(
        snap1[&tid]["error_message"],
        "Password error: passwordRequired"
    );
    assert_eq!(snap1[&tid]["password_required"], true);
    assert_eq!(snap1[&tid]["directory"], expected_dest);

    // 2. Malformed JSON on `/retry/{id}` returns 400 Bad Request.
    let res_bad_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRFToken", &csrf)
                .body(Body::from("{not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_bad_json.status(), StatusCode::BAD_REQUEST);

    // 3. Retry with wrong password via JSON -> fails with `passwordWrong`, stays `password_required: true`.
    let res_wrong = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(r#"{"password":"wrong-pw"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_wrong.status(), StatusCode::ACCEPTED);
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    let second_req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(second_req.password.as_deref(), Some("wrong-pw"));

    let snap2 = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/tasks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(snap2[&tid]["status"], "error");
    assert_eq!(
        snap2[&tid]["error_message"],
        "Password error: passwordWrong"
    );
    assert_eq!(snap2[&tid]["password_required"], true);

    // 4. Retry with correct password via JSON -> completes, clears `password_required`, preserves options, and never persists plaintext password.
    let res_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(r#"{"password":"good-secret"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ok.status(), StatusCode::ACCEPTED);
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    let third_req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(third_req.password.as_deref(), Some("good-secret"));
    assert_eq!(third_req.retries, 5);
    assert!(third_req.strip_emojis);
    assert_eq!(third_req.directory, first_req.directory);

    let snap3 = read_json(
        app.oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(snap3[&tid]["status"], "completed");
    assert_eq!(snap3[&tid]["error_message"], "");
    assert_eq!(snap3[&tid]["password_required"], false);
    assert_eq!(snap3[&tid]["directory"], expected_dest);

    let raw_store = std::fs::read_to_string(config_dir.join("tasks.json")).unwrap();
    assert!(!raw_store.contains("good-secret"));
    assert!(!raw_store.contains("wrong-pw"));

    // 5. Legacy persisted `tasks.json` missing `password_required` and `directory` recovers both on load.
    let legacy_store = serde_json::json!({
        "version": 1,
        "tasks": {
            "legacy-locked": {
                "snapshot": {
                    "progress": 100,
                    "overall_progress": 0,
                    "current_folder": "N/A",
                    "download_speed": 0.0,
                    "status": "error",
                    "error_message": "Password error: passwordRequired",
                    "url": "https://gofile.io/d/legacy99",
                    "name": "legacy99",
                    "timestamp": 9_999_999_999.0,
                    "files": [],
                    "paused": false
                },
                "request": {
                    "url": "https://gofile.io/d/legacy99",
                    "directory": "vault",
                    "retries": 3,
                    "strip_emojis": false,
                    "incremental": false,
                    "folder_pattern": "NEW"
                }
            }
        }
    });
    std::fs::write(
        config_dir.join("tasks.json"),
        serde_json::to_string(&legacy_store).unwrap(),
    )
    .unwrap();
    let recovered = TaskManager::with_worker(cfg, Arc::new(|_, _, _| Ok(())));
    let loaded = recovered.list_tasks();
    assert!(loaded["legacy-locked"].password_required);
    assert_eq!(
        loaded["legacy-locked"].directory.as_deref(),
        Some(expected_dest.as_str())
    );
}

#[tokio::test]
async fn start_endpoint_creates_single_batch_task_with_serial_deduplicated_subtasks() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempdir().unwrap();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let seen_urls = Arc::new(Mutex::new(Vec::<String>::new()));

    let (if_w, ms_w, su_w) = (
        Arc::clone(&in_flight),
        Arc::clone(&max_seen),
        Arc::clone(&seen_urls),
    );
    let worker: TaskWorkerFn = Arc::new(move |req, cfg, hooks| {
        let cur = if_w.fetch_add(1, Ordering::SeqCst) + 1;
        ms_w.fetch_max(cur, Ordering::SeqCst);
        su_w.lock().unwrap().push(req.url.clone());
        let slug = req.url.rsplit('/').next().unwrap_or("item");
        hooks.on_name(slug);
        hooks.on_overall_progress(100, slug);
        hooks.on_summary(&DownloadSummary {
            root_name: slug.to_string(),
            root_path: cfg.base_dir.join(slug),
            files_downloaded: 1,
            files_skipped: 0,
            files_failed: 0,
        });
        if_w.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    });

    let (app, cfg, tasks) = build_test_app_with_tasks(tmp.path(), false, worker);
    let csrf = generate_csrf_token(&cfg.secret_key);
    let boundary = "----GoFileMultiBoundary";
    let urls = "https://gofile.io/d/alpha1\r\n\r\n  https://gofile.io/d/beta2 https://gofile.io/d/gamma3 \r\nalpha1\r\n";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\n{urls}\r\n--{boundary}--\r\n"
    );
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .header("X-CSRFToken", &csrf)
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    let payload = read_json(res).await;
    let tid = payload["task_id"].as_str().unwrap();
    assert_eq!(payload["subtask_count"], 3);
    assert!(tasks.wait_for_task(tid, Duration::from_secs(5)));
    assert_eq!(max_seen.load(Ordering::SeqCst), 1);
    assert_eq!(
        *seen_urls.lock().unwrap(),
        vec![
            "https://gofile.io/d/alpha1",
            "https://gofile.io/d/beta2",
            "https://gofile.io/d/gamma3",
        ]
    );

    let map = tasks.list_tasks();
    assert_eq!(map.len(), 1);
    assert_eq!(map[tid].status, TaskStatus::Completed);
    assert_eq!(map[tid].files_downloaded, 3);
    assert_eq!(map[tid].subtasks.len(), 3);
}

#[tokio::test]
async fn start_endpoint_rejects_empty_url_malformed_multipart_and_unsupported_content_type() {
    let tmp = tempdir().unwrap();
    let (app, cfg, _) = build_test_app_with_tasks(tmp.path(), false, Arc::new(|_, _, _| Ok(())));
    let csrf = generate_csrf_token(&cfg.secret_key);

    let r_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from("url=+++"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_empty.status(), StatusCode::BAD_REQUEST);

    let r_bad_mp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "multipart/form-data")
                .header("X-CSRFToken", &csrf)
                .body(Body::from("not-multipart"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_mp.status(), StatusCode::BAD_REQUEST);

    let r_unsupported = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "text/plain")
                .header("X-CSRFToken", &csrf)
                .body(Body::from("url=https://gofile.io/d/abc"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_unsupported.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn retry_completed_task_reports_sync_summary_zeroes_skip_speed_and_loads_legacy_store() {
    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();

    let worker = scripted_worker(vec![
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("UpdatesBox");
            let f1 = cfg.base_dir.join("UpdatesBox").join("a.bin");
            hooks.on_file_progress(&f1, 100, Some(2048), None);
            hooks.on_overall_progress(100, "UpdatesBox");
            hooks.on_summary(&DownloadSummary {
                root_name: "UpdatesBox".to_string(),
                root_path: cfg.base_dir.join("UpdatesBox"),
                files_downloaded: 2,
                files_skipped: 0,
                files_failed: 0,
            });
            Ok(())
        }),
        Box::new(|_req, cfg, hooks| {
            hooks.on_name("UpdatesBox");
            let f1 = cfg.base_dir.join("UpdatesBox").join("a.bin");
            hooks.on_file_progress(&f1, 100, Some(4096), None);
            hooks.on_overall_progress(100, "UpdatesBox");
            hooks.on_summary(&DownloadSummary {
                root_name: "UpdatesBox".to_string(),
                root_path: cfg.base_dir.join("UpdatesBox"),
                files_downloaded: 0,
                files_skipped: 2,
                files_failed: 0,
            });
            Ok(())
        }),
    ]);

    let cfg = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        secret_key: "updates-secret-key".to_string(),
        ..AppConfig::default()
    });
    let tasks = TaskManager::with_worker(Arc::clone(&cfg), worker);
    let app = build_router(WebAppState {
        config: Arc::clone(&cfg),
        tasks: tasks.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    });
    let csrf = generate_csrf_token(&cfg.secret_key);

    // 1. Initial download finishes with 2 files downloaded.
    let res_start = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/start")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(
                    "url=https%3A%2F%2Fgofile.io%2Fd%2Fupd01&incremental=true",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_start.status(), StatusCode::ACCEPTED);
    let tid = read_json(res_start).await["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));

    let snap1 = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/tasks")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(snap1[&tid]["status"], "completed");
    assert_eq!(snap1[&tid]["files_downloaded"], 2);
    assert_eq!(snap1[&tid]["files_skipped"], 0);

    // 2. Check Updates (POST /retry/{id}) re-runs completed task in place and zeroes speed when all skipped.
    let res_check = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}"))
                .header("X-CSRFToken", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_check.status(), StatusCode::ACCEPTED);
    assert_eq!(read_json(res_check).await["task_id"], tid);
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));

    let snap2 = read_json(
        app.oneshot(
            Request::builder()
                .uri("/tasks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(snap2[&tid]["status"], "completed");
    assert_eq!(snap2[&tid]["files_downloaded"], 0);
    assert_eq!(snap2[&tid]["files_skipped"], 2);
    assert_eq!(snap2[&tid]["download_speed"], 0.0);

    // 3. Legacy persisted `tasks.json` missing `files_downloaded` and `files_skipped` defaults both to 0.
    let legacy_store = serde_json::json!({
        "version": 1,
        "tasks": {
            "legacy-done": {
                "snapshot": {
                    "progress": 100,
                    "overall_progress": 100,
                    "current_folder": "Legacy",
                    "download_speed": 0.0,
                    "status": "completed",
                    "error_message": "",
                    "url": "https://gofile.io/d/legacy01",
                    "name": "Legacy",
                    "timestamp": 9_999_999_999.0,
                    "files": [],
                    "paused": false
                },
                "request": {
                    "url": "https://gofile.io/d/legacy01",
                    "retries": 3,
                    "strip_emojis": false,
                    "incremental": true,
                    "folder_pattern": "NEW"
                }
            }
        }
    });
    std::fs::write(
        config_dir.join("tasks.json"),
        serde_json::to_string(&legacy_store).unwrap(),
    )
    .unwrap();
    let recovered = TaskManager::with_worker(cfg, Arc::new(|_, _, _| Ok(())));
    let loaded = recovered.list_tasks();
    assert_eq!(loaded["legacy-done"].files_downloaded, 0);
    assert_eq!(loaded["legacy-done"].files_skipped, 0);
}

#[test]
fn bounded_pool_queues_tasks_and_skips_paused_without_blocking() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let (a_started_tx, a_started_rx) = mpsc::channel::<()>();
    let (a_release_tx, a_release_rx) = mpsc::channel::<()>();
    let (ran_tx, ran_rx) = mpsc::channel::<String>();

    let (tx_a, tx_c, tx_b) = (ran_tx.clone(), ran_tx.clone(), ran_tx);
    let worker = scripted_worker(vec![
        Box::new(move |req, _, _| {
            a_started_tx.send(()).unwrap();
            a_release_rx.recv().unwrap();
            tx_a.send(req.url).unwrap();
            Ok(())
        }),
        Box::new(move |req, _, _| {
            tx_c.send(req.url).unwrap();
            Ok(())
        }),
        Box::new(move |req, _, _| {
            tx_b.send(req.url).unwrap();
            Ok(())
        }),
    ]);

    let cfg = Arc::new(AppConfig {
        base_dir: tmp.path().to_path_buf(),
        ..AppConfig::default()
    });
    let mgr = TaskManager::with_worker(cfg, worker);

    let tid_a = mgr.start_task(StartTaskRequest::new("https://gofile.io/d/qA"));
    a_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let tid_b = mgr.start_task(StartTaskRequest::new("https://gofile.io/d/qB"));
    let tid_c = mgr.start_task(StartTaskRequest::new("https://gofile.io/d/qC"));

    let snap = mgr.list_tasks();
    assert_eq!(snap[&tid_a].status, TaskStatus::Running);
    assert_eq!(snap[&tid_b].status, TaskStatus::Queued);
    assert_eq!(snap[&tid_c].status, TaskStatus::Queued);

    // Pause B while queued -> C runs ahead of paused B once A finishes.
    assert_eq!(mgr.toggle_pause(&tid_b), Some((true, TaskStatus::Paused)));
    a_release_tx.send(()).unwrap();
    assert!(mgr.wait_for_task(&tid_a, Duration::from_secs(5)));
    assert!(mgr.wait_for_task(&tid_c, Duration::from_secs(5)));
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "https://gofile.io/d/qA"
    );
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "https://gofile.io/d/qC"
    );
    assert_eq!(mgr.list_tasks()[&tid_b].status, TaskStatus::Paused);

    assert_eq!(mgr.toggle_pause(&tid_b), Some((false, TaskStatus::Queued)));
    assert!(mgr.wait_for_task(&tid_b, Duration::from_secs(5)));
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "https://gofile.io/d/qB"
    );
    assert_eq!(mgr.list_tasks()[&tid_b].status, TaskStatus::Completed);
}

#[tokio::test]
async fn batch_partial_failure_subtask_unlock_retry_failed_delete_and_v2_recovery() {
    use std::sync::mpsc;

    let tmp = tempdir().unwrap();
    let base_dir = tmp.path().join("data");
    let config_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&config_dir).unwrap();

    let (ran_tx, ran_rx) = mpsc::channel::<(String, Option<String>)>();
    let (t1, t2, t3, t4, t5) = (
        ran_tx.clone(),
        ran_tx.clone(),
        ran_tx.clone(),
        ran_tx.clone(),
        ran_tx,
    );
    let worker = scripted_worker(vec![
        Box::new(move |req, cfg, hooks| {
            t1.send((req.url, req.password)).unwrap();
            hooks.on_name("DirOne");
            std::fs::create_dir_all(cfg.base_dir.join("DirOne"))?;
            Ok(())
        }),
        Box::new(move |req, _, _| {
            t2.send((req.url, req.password)).unwrap();
            Err(GoFileError::Password("passwordRequired".to_string()))
        }),
        Box::new(move |req, _, _| {
            t3.send((req.url, req.password)).unwrap();
            Err(GoFileError::ContentNotFound("net3".to_string()))
        }),
        // Subtask 2 password unlock
        Box::new(move |req, cfg, hooks| {
            t4.send((req.url, req.password)).unwrap();
            hooks.on_name("DirTwo");
            std::fs::create_dir_all(cfg.base_dir.join("DirTwo"))?;
            Ok(())
        }),
        // Parent Retry Failed -> only sub-3 runs
        Box::new(move |req, cfg, hooks| {
            t5.send((req.url, req.password)).unwrap();
            hooks.on_name("DirThree");
            std::fs::create_dir_all(cfg.base_dir.join("DirThree"))?;
            Ok(())
        }),
    ]);

    let cfg = Arc::new(AppConfig {
        base_dir: base_dir.clone(),
        config_dir: Some(config_dir.clone()),
        secret_key: "batch-secret".to_string(),
        ..AppConfig::default()
    });
    let tasks = TaskManager::with_worker(Arc::clone(&cfg), worker);
    let app = build_router(WebAppState {
        config: Arc::clone(&cfg),
        tasks: tasks.clone(),
        template_path: None,
        app_version: "0.1.0-test".to_string(),
    });
    let csrf = generate_csrf_token(&cfg.secret_key);

    let tid = tasks.start_batch(
        StartTaskRequest::new("https://gofile.io/d/p1"),
        vec![
            "https://gofile.io/d/p1".to_string(),
            "https://gofile.io/d/p2".to_string(),
            "https://gofile.io/d/p3".to_string(),
        ],
    );
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap().0,
        "https://gofile.io/d/p1"
    );
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap().0,
        "https://gofile.io/d/p2"
    );
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap().0,
        "https://gofile.io/d/p3"
    );

    let snap = tasks.list_tasks();
    assert_eq!(snap[&tid].status, TaskStatus::Partial);
    assert!(snap[&tid].subtasks[1].password_required);
    assert_eq!(tasks.clear_completed_tasks(), 0);

    // Unlock sub-2 via HTTP endpoint -> only sub-2 runs.
    let res_unlock = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/retry/{tid}/sub-2"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRFToken", &csrf)
                .body(Body::from(r#"{"password":"pw2"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unlock.status(), StatusCode::ACCEPTED);
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        (
            "https://gofile.io/d/p2".to_string(),
            Some("pw2".to_string())
        )
    );

    // Reload from v2 tasks.json before retrying sub-3: sub-1 & sub-2 stay Completed, sub-3 stays Error.
    let reloaded = TaskManager::with_worker(Arc::clone(&cfg), Arc::new(|_, _, _| Ok(())));
    let loaded_snap = reloaded.list_tasks();
    assert_eq!(loaded_snap[&tid].status, TaskStatus::Partial);
    assert_eq!(loaded_snap[&tid].subtasks[0].status, TaskStatus::Completed);
    assert_eq!(loaded_snap[&tid].subtasks[1].status, TaskStatus::Completed);
    assert_eq!(loaded_snap[&tid].subtasks[2].status, TaskStatus::Error);

    // Parent Retry Failed runs only sub-3 -> Completed, then Delete removes all 3 folders.
    assert_eq!(
        tasks.retry_task_with_password(&tid, None),
        gofile_dl::tasks::RetryTaskStatus::Restarted
    );
    assert!(tasks.wait_for_task(&tid, Duration::from_secs(5)));
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(5)).unwrap().0,
        "https://gofile.io/d/p3"
    );
    assert_eq!(tasks.list_tasks()[&tid].status, TaskStatus::Completed);

    assert!(tasks.delete_task_files(&tid).unwrap().is_some());
    assert!(!base_dir.join("DirOne").exists());
    assert!(!base_dir.join("DirTwo").exists());
    assert!(!base_dir.join("DirThree").exists());
}
