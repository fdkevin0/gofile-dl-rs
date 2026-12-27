//! Thread-safe download task registry, bounded FIFO worker pool, and atomic
//! `tasks.json` persistence under `CONFIG_DIR`.

pub use crate::browse::{
    browse_confined_directory, check_directory_writable, derive_initial_task_name,
    resolve_confined_output_dir, FileProgressRecord, StartTaskRequest, TaskSnapshot, TaskStatus,
};

use crate::client::{GoFileClient, ReqwestTransport};
use crate::config::AppConfig;
use crate::downloader::{execute_download, DownloadOptions, DownloadSummary, ProgressHooks};
use crate::error::GoFileError;
use crate::token::WebsiteTokenConfig;
use crate::transfer::remove_path_and_part;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use uuid::Uuid;

const TASK_STORE_FILENAME: &str = "tasks.json";
const TASK_STORE_VERSION: u32 = 2;
const INTERRUPTED_RESTART_MSG: &str = "Interrupted by server restart";

/// Outcome of attempting to retry an existing task or subtask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryTaskStatus {
    Restarted,
    AlreadyActive,
    NotFound,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedTaskStore {
    #[serde(default = "default_store_version")]
    version: u32,
    #[serde(default)]
    tasks: HashMap<String, PersistedTask>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedTask {
    snapshot: TaskSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    out_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subtask_out_paths: Vec<Option<PathBuf>>,
    request: StartTaskRequest,
}

const fn default_store_version() -> u32 {
    1
}

struct ManagedTask {
    request: StartTaskRequest,
    out_base: PathBuf,
    snapshot: TaskSnapshot,
    subtask_passwords: Vec<Option<String>>,
    attempt: u64,
    running_worker: bool,
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    completion: Arc<(Mutex<bool>, Condvar)>,
}

impl ManagedTask {
    fn target_mut(&mut self, sub_idx: Option<usize>) -> Option<&mut TaskSnapshot> {
        match sub_idx {
            None => Some(&mut self.snapshot),
            Some(i) => self.snapshot.subtasks.get_mut(i),
        }
    }

    fn sync_parent_from_subtasks(&mut self) {
        if self.snapshot.subtasks.is_empty() {
            return;
        }
        let paused = self.paused.load(Ordering::Relaxed);
        let (mut done, mut failed, mut cancelled, mut running, mut queued, mut pct_sum) =
            (0_usize, 0_usize, 0_usize, 0_usize, 0_usize, 0_usize);
        let (mut speed, mut dl_count, mut skip_count) = (0.0_f64, 0_usize, 0_usize);
        let mut active_name = None;

        for sub in &self.snapshot.subtasks {
            dl_count += sub.files_downloaded;
            skip_count += sub.files_skipped;
            match sub.status {
                TaskStatus::Completed => {
                    done += 1;
                    pct_sum += 100;
                }
                TaskStatus::Partial | TaskStatus::Error => {
                    failed += 1;
                    pct_sum += 100;
                }
                TaskStatus::Cancelled => {
                    cancelled += 1;
                    pct_sum += 100;
                }
                TaskStatus::Running | TaskStatus::Paused => {
                    running += 1;
                    pct_sum += usize::from(sub.overall_progress.max(sub.progress));
                    if !paused {
                        speed += sub.download_speed;
                    }
                    if active_name.is_none() {
                        active_name = Some(sub.name.clone());
                    }
                }
                TaskStatus::Queued => queued += 1,
            }
        }

        let total = self.snapshot.subtasks.len();
        let batch_pct = (pct_sum / total).min(100) as u8;
        self.snapshot.paused = paused;
        self.snapshot.status = if running > 0 || queued > 0 {
            if paused {
                TaskStatus::Paused
            } else if running > 0 || done > 0 || failed > 0 || cancelled > 0 {
                TaskStatus::Running
            } else {
                TaskStatus::Queued
            }
        } else if failed == 0 && cancelled == 0 {
            TaskStatus::Completed
        } else if failed > 0 {
            if done > 0 {
                TaskStatus::Partial
            } else {
                TaskStatus::Error
            }
        } else {
            TaskStatus::Cancelled
        };
        self.snapshot.progress = batch_pct;
        self.snapshot.overall_progress = batch_pct;
        self.snapshot.download_speed = speed;
        self.snapshot.current_folder =
            active_name.unwrap_or_else(|| format!("{done}/{total} completed"));
        self.snapshot.error_message = if failed > 0 {
            format!("{failed} of {total} subtasks failed")
        } else {
            String::new()
        };
        self.snapshot.files_downloaded = dl_count;
        self.snapshot.files_skipped = skip_count;
    }
}

struct RegistryState {
    tasks: HashMap<String, ManagedTask>,
    queue: VecDeque<String>,
    active_workers: usize,
}

struct TaskJob {
    task_id: String,
    attempt: u64,
    out_base: PathBuf,
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    completion: Arc<(Mutex<bool>, Condvar)>,
}

/// Pluggable task execution callback (allows offline deterministic worker tests).
pub type TaskWorkerFn = Arc<
    dyn Fn(StartTaskRequest, Arc<AppConfig>, Arc<dyn ProgressHooks>) -> Result<(), GoFileError>
        + Send
        + Sync,
>;

/// Thread-safe download task registry and bounded FIFO worker pool.
#[derive(Clone)]
pub struct TaskManager {
    state: Arc<RwLock<RegistryState>>,
    config: Arc<AppConfig>,
    custom_worker: Option<TaskWorkerFn>,
    store_path: Option<PathBuf>,
    persist_lock: Arc<Mutex<()>>,
}

impl TaskManager {
    /// Creates a manager backed by live [`ReqwestTransport`] worker threads.
    #[must_use]
    pub fn new(config: Arc<AppConfig>) -> Self {
        Self::build(config, None)
    }

    /// Creates a manager with a custom worker closure (ideal for deterministic tests).
    #[must_use]
    pub fn with_worker(config: Arc<AppConfig>, worker: TaskWorkerFn) -> Self {
        Self::build(config, Some(worker))
    }

    fn build(config: Arc<AppConfig>, custom_worker: Option<TaskWorkerFn>) -> Self {
        let store_path = effective_config_dir(config.config_dir.as_deref())
            .map(|dir| dir.join(TASK_STORE_FILENAME));
        let (initial_tasks, recovered) = store_path.as_deref().map_or_else(
            || (HashMap::new(), false),
            |p| load_persisted_tasks(p, &config),
        );
        let mgr = Self {
            state: Arc::new(RwLock::new(RegistryState {
                tasks: initial_tasks,
                queue: VecDeque::new(),
                active_workers: 0,
            })),
            config,
            custom_worker,
            store_path,
            persist_lock: Arc::new(Mutex::new(())),
        };
        mgr.prune_expired_tasks();
        if recovered {
            mgr.persist_tasks();
        }
        mgr
    }

    fn persist_tasks(&self) {
        persist_tasks_to_disk(&self.state, self.store_path.as_deref(), &self.persist_lock);
    }

    /// Evicts terminal tasks older than `config.task_expiry`.
    pub fn prune_expired_tasks(&self) {
        let ttl = self.config.task_expiry;
        if ttl == 0 {
            return;
        }
        let changed = {
            let Ok(mut s) = self.state.write() else {
                return;
            };
            let before = s.tasks.len();
            let cutoff = now_epoch_secs() - (ttl as f64);
            s.tasks
                .retain(|_, t| !t.snapshot.status.is_terminal() || t.snapshot.timestamp > cutoff);
            s.tasks.len() < before
        };
        if changed {
            self.persist_tasks();
        }
    }

    /// Registers a single-URL download task and returns `task_id`.
    #[must_use]
    pub fn start_task(&self, req: StartTaskRequest) -> String {
        let url = req.url.clone();
        self.start_batch(req, vec![url])
    }

    /// Registers a parent task owning one or more GoFile URLs and enqueues it.
    #[must_use]
    pub fn start_batch(&self, base_req: StartTaskRequest, urls: Vec<String>) -> String {
        self.prune_expired_tasks();
        let task_id = Uuid::new_v4().to_string();
        let urls = if urls.is_empty() {
            vec![base_req.url.clone()]
        } else {
            urls
        };
        let out_base =
            resolve_confined_output_dir(&self.config.base_dir, base_req.directory.as_deref())
                .unwrap_or_else(|_| self.config.base_dir.clone());
        let dir_str = Some(out_base.to_string_lossy().into_owned());
        let now = now_epoch_secs();

        let (mut snapshot, subtask_passwords) = if urls.len() == 1 {
            let name = derive_initial_task_name(&urls[0], base_req.directory.as_deref());
            (
                queued_snapshot(None, urls[0].clone(), name, dir_str, now),
                Vec::new(),
            )
        } else {
            let explicit_subdir = base_req
                .directory
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter(|_| {
                    fs::canonicalize(&self.config.base_dir).map_or(true, |canon| out_base != canon)
                });
            let batch_title = explicit_subdir.map_or_else(
                || format!("Batch Download ({} links)", urls.len()),
                |dir| {
                    format!(
                        "{} ({} links)",
                        derive_initial_task_name("", Some(dir)),
                        urls.len()
                    )
                },
            );
            let pw = base_req.password.clone().filter(|s| !s.is_empty());
            let passwords = vec![pw; urls.len()];
            let subtasks: Vec<TaskSnapshot> = urls
                .into_iter()
                .enumerate()
                .map(|(i, url)| {
                    let name = derive_initial_task_name(&url, None);
                    queued_snapshot(Some(format!("sub-{}", i + 1)), url, name, None, now)
                })
                .collect();
            let mut parent = queued_snapshot(None, String::new(), batch_title, dir_str, now);
            parent.subtasks = subtasks;
            (parent, passwords)
        };
        snapshot.timestamp = now;

        if let Ok(mut s) = self.state.write() {
            let mut task = ManagedTask {
                request: base_req,
                out_base,
                snapshot,
                subtask_passwords,
                attempt: 0,
                running_worker: false,
                cancelled: Arc::new(AtomicBool::new(false)),
                paused: Arc::new(AtomicBool::new(false)),
                completion: Arc::new((Mutex::new(false), Condvar::new())),
            };
            task.sync_parent_from_subtasks();
            s.tasks.insert(task_id.clone(), task);
            s.queue.push_back(task_id.clone());
        }
        self.persist_tasks();
        self.ensure_workers();
        task_id
    }

    /// Restarts a terminal task in place (`Completed` re-runs all subtasks for Check Updates;
    /// `Partial`/`Error`/`Cancelled` re-queues only non-completed subtasks).
    #[must_use]
    pub fn retry_task_with_password(
        &self,
        task_id: &str,
        password: Option<String>,
    ) -> RetryTaskStatus {
        let supplied = password.filter(|s| !s.is_empty());
        {
            let Ok(mut s) = self.state.write() else {
                return RetryTaskStatus::NotFound;
            };
            let s = &mut *s;
            let Some(task) = s.tasks.get_mut(task_id) else {
                return RetryTaskStatus::NotFound;
            };
            if !task.snapshot.status.is_terminal() {
                return RetryTaskStatus::AlreadyActive;
            }
            let rerun_all = task.snapshot.status.is_clearable();
            task.attempt = task.attempt.saturating_add(1);
            task.cancelled = Arc::new(AtomicBool::new(false));
            task.paused = Arc::new(AtomicBool::new(false));
            set_completion(&task.completion, false);

            if task.snapshot.subtasks.is_empty() {
                if let Some(pw) = supplied {
                    task.request.password = Some(pw);
                }
                reset_snapshot_for_queue(&mut task.snapshot);
            } else {
                for (i, sub) in task.snapshot.subtasks.iter_mut().enumerate() {
                    if rerun_all || !sub.status.is_clearable() {
                        if let Some(ref pw) = supplied {
                            if sub.password_required {
                                if let Some(slot) = task.subtask_passwords.get_mut(i) {
                                    *slot = Some(pw.clone());
                                }
                            }
                        }
                        reset_snapshot_for_queue(sub);
                    }
                }
                task.sync_parent_from_subtasks();
            }
            enqueue_unique(&mut s.queue, task_id);
        }
        self.persist_tasks();
        self.ensure_workers();
        RetryTaskStatus::Restarted
    }

    /// Re-queues a single terminal subtask inside `task_id` (optionally supplying its password).
    #[must_use]
    pub fn retry_subtask_with_password(
        &self,
        task_id: &str,
        subtask_id: &str,
        password: Option<String>,
    ) -> RetryTaskStatus {
        let supplied = password.filter(|s| !s.is_empty());
        {
            let Ok(mut s) = self.state.write() else {
                return RetryTaskStatus::NotFound;
            };
            let s = &mut *s;
            let Some(task) = s.tasks.get_mut(task_id) else {
                return RetryTaskStatus::NotFound;
            };
            let Some(idx) = task
                .snapshot
                .subtasks
                .iter()
                .position(|st| st.id.as_deref() == Some(subtask_id))
            else {
                return RetryTaskStatus::NotFound;
            };
            if !task.snapshot.subtasks[idx].status.is_terminal() {
                return RetryTaskStatus::AlreadyActive;
            }
            if let Some(pw) = supplied {
                if let Some(slot) = task.subtask_passwords.get_mut(idx) {
                    *slot = Some(pw);
                }
            }
            reset_snapshot_for_queue(&mut task.snapshot.subtasks[idx]);
            if !task.running_worker {
                task.attempt = task.attempt.saturating_add(1);
                task.cancelled = Arc::new(AtomicBool::new(false));
                task.paused = Arc::new(AtomicBool::new(false));
                set_completion(&task.completion, false);
                enqueue_unique(&mut s.queue, task_id);
            }
            task.sync_parent_from_subtasks();
        }
        self.persist_tasks();
        self.ensure_workers();
        RetryTaskStatus::Restarted
    }

    /// Blocks until `task_id` reaches a terminal quiescent state or `timeout` elapses.
    #[must_use]
    pub fn wait_for_task(&self, task_id: &str, timeout: Duration) -> bool {
        let completion = {
            let Ok(s) = self.state.read() else {
                return false;
            };
            let Some(task) = s.tasks.get(task_id) else {
                return false;
            };
            Arc::clone(&task.completion)
        };
        wait_completion(&completion, timeout)
    }

    fn ensure_workers(&self) {
        let max_workers = self.config.max_concurrent_downloads.max(1);
        let to_spawn = {
            let Ok(mut s) = self.state.write() else {
                return;
            };
            if s.active_workers >= max_workers {
                return;
            }
            let ready = s
                .queue
                .iter()
                .filter(|id| {
                    s.tasks.get(*id).is_some_and(|t| {
                        !t.running_worker
                            && !t.paused.load(Ordering::Relaxed)
                            && !t.cancelled.load(Ordering::Relaxed)
                    })
                })
                .count();
            let needed = ready.min(max_workers).saturating_sub(s.active_workers);
            s.active_workers += needed;
            needed
        };
        for _ in 0..to_spawn {
            let mgr = self.clone();
            std::thread::spawn(move || mgr.worker_loop());
        }
    }

    fn worker_loop(self) {
        let mut guest_client: Option<GoFileClient<ReqwestTransport>> = None;
        while let Some(job) = self.pop_next_runnable_task() {
            let _guard = JobGuard {
                mgr: self.clone(),
                task_id: job.task_id.clone(),
                completion: Arc::clone(&job.completion),
            };
            while let Some((sub_idx, req)) = self.begin_next_subtask(&job.task_id, job.attempt) {
                let res = self.run_subtask(&job, sub_idx, req, &mut guest_client);
                self.finish_subtask(&job.task_id, job.attempt, sub_idx, &job.cancelled, res);
            }
            self.finalize_task(&job.task_id, job.attempt, &job.cancelled);
        }
    }

    fn pop_next_runnable_task(&self) -> Option<TaskJob> {
        let Ok(mut s) = self.state.write() else {
            return None;
        };
        let s = &mut *s;
        // Prune removed or cancelled entries from queue while finding first non-paused task.
        s.queue.retain(|id| {
            s.tasks.get(id).is_some_and(|t| {
                !t.snapshot.status.is_terminal() && !t.cancelled.load(Ordering::Relaxed)
            })
        });
        let pos = s.queue.iter().position(|id| {
            s.tasks
                .get(id)
                .is_some_and(|t| !t.running_worker && !t.paused.load(Ordering::Relaxed))
        });
        let Some(idx) = pos else {
            s.active_workers = s.active_workers.saturating_sub(1);
            return None;
        };
        let task_id = s.queue.remove(idx)?;
        let task = s.tasks.get_mut(&task_id)?;
        task.running_worker = true;
        Some(TaskJob {
            task_id,
            attempt: task.attempt,
            out_base: task.out_base.clone(),
            cancelled: Arc::clone(&task.cancelled),
            paused: Arc::clone(&task.paused),
            completion: Arc::clone(&task.completion),
        })
    }

    fn begin_next_subtask(
        &self,
        task_id: &str,
        attempt: u64,
    ) -> Option<(Option<usize>, StartTaskRequest)> {
        let Ok(mut s) = self.state.write() else {
            return None;
        };
        let task = s.tasks.get_mut(task_id).filter(|t| t.attempt == attempt)?;
        if task.cancelled.load(Ordering::Relaxed) {
            return None;
        }
        if task.snapshot.subtasks.is_empty() {
            if task.snapshot.status != TaskStatus::Queued {
                return None;
            }
            task.snapshot.status = TaskStatus::Running;
            return Some((None, task.request.clone()));
        }
        let idx = task
            .snapshot
            .subtasks
            .iter()
            .position(|st| st.status == TaskStatus::Queued)?;
        let sub = &mut task.snapshot.subtasks[idx];
        sub.status = TaskStatus::Running;
        let mut req = task.request.clone();
        req.url.clone_from(&sub.url);
        req.password = task.subtask_passwords.get(idx).cloned().flatten();
        task.sync_parent_from_subtasks();
        Some((Some(idx), req))
    }

    fn run_subtask(
        &self,
        job: &TaskJob,
        sub_idx: Option<usize>,
        req: StartTaskRequest,
        guest_client: &mut Option<GoFileClient<ReqwestTransport>>,
    ) -> Result<(), GoFileError> {
        if job.cancelled.load(Ordering::Relaxed) {
            return Err(GoFileError::Cancelled);
        }
        let hooks: Arc<dyn ProgressHooks> = Arc::new(TaskProgressBridge {
            task_id: job.task_id.clone(),
            sub_idx,
            attempt: job.attempt,
            out_base: job.out_base.clone(),
            started_at: Instant::now(),
            state: Arc::clone(&self.state),
            store_path: self.store_path.clone(),
            persist_lock: Arc::clone(&self.persist_lock),
            cancelled: Arc::clone(&job.cancelled),
            paused: Arc::clone(&job.paused),
        });
        resolve_confined_output_dir(&self.config.base_dir, req.directory.as_deref())?;
        if let Some(worker) = &self.custom_worker {
            worker(req, Arc::clone(&self.config), hooks)
        } else {
            run_live_subtask(&req, &self.config, hooks.as_ref(), guest_client)
        }
    }

    fn finish_subtask(
        &self,
        task_id: &str,
        attempt: u64,
        sub_idx: Option<usize>,
        cancelled: &AtomicBool,
        result: Result<(), GoFileError>,
    ) {
        if let Ok(mut s) = self.state.write() {
            if let Some(task) = s.tasks.get_mut(task_id).filter(|t| t.attempt == attempt) {
                let is_cancelled = cancelled.load(Ordering::Relaxed);
                if let Some(snap) = task.target_mut(sub_idx) {
                    apply_subtask_result(snap, is_cancelled, result);
                }
                task.sync_parent_from_subtasks();
            }
        }
        if sub_idx.is_some() {
            self.persist_tasks();
        }
    }

    fn finalize_task(&self, task_id: &str, attempt: u64, cancelled: &AtomicBool) {
        if let Ok(mut s) = self.state.write() {
            if let Some(task) = s.tasks.get_mut(task_id).filter(|t| t.attempt == attempt) {
                if cancelled.load(Ordering::Relaxed) {
                    for sub in &mut task.snapshot.subtasks {
                        if sub.status.is_active() {
                            sub.status = TaskStatus::Cancelled;
                            sub.download_speed = 0.0;
                        }
                    }
                }
                task.sync_parent_from_subtasks();
            }
        }
        self.persist_tasks();
    }

    /// Returns a snapshot of all registered tasks keyed by `task_id`.
    #[must_use]
    pub fn list_tasks(&self) -> HashMap<String, TaskSnapshot> {
        self.prune_expired_tasks();
        let Ok(s) = self.state.read() else {
            return HashMap::new();
        };
        s.tasks
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot.clone()))
            .collect()
    }

    /// Returns the current progress percentage for `task_id`, if present.
    #[must_use]
    pub fn get_progress(&self, task_id: &str) -> Option<u8> {
        let s = self.state.read().ok()?;
        s.tasks.get(task_id).map(|t| t.snapshot.progress)
    }

    /// Counts tasks currently in `Queued`, `Running`, or `Paused` states.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let Ok(s) = self.state.read() else {
            return 0;
        };
        s.tasks
            .values()
            .filter(|t| t.snapshot.status.is_active())
            .count()
    }

    /// Toggles pause/resume state for `task_id`, returning `(paused, status)`.
    #[must_use]
    pub fn toggle_pause(&self, task_id: &str) -> Option<(bool, TaskStatus)> {
        let (res, resumed) = {
            let mut s = self.state.write().ok()?;
            let task = s.tasks.get_mut(task_id)?;
            if task.snapshot.status.is_terminal() {
                return Some((false, task.snapshot.status));
            }
            let next_paused = !task.paused.load(Ordering::Relaxed);
            task.paused.store(next_paused, Ordering::Relaxed);
            task.snapshot.paused = next_paused;
            if task.snapshot.subtasks.is_empty() {
                task.snapshot.status = if next_paused {
                    TaskStatus::Paused
                } else if task.running_worker {
                    TaskStatus::Running
                } else {
                    TaskStatus::Queued
                };
            } else {
                for sub in &mut task.snapshot.subtasks {
                    if sub.status == TaskStatus::Running && next_paused {
                        sub.status = TaskStatus::Paused;
                    } else if sub.status == TaskStatus::Paused && !next_paused {
                        sub.status = TaskStatus::Running;
                    }
                }
                task.sync_parent_from_subtasks();
            }
            ((next_paused, task.snapshot.status), !next_paused)
        };
        if resumed {
            self.ensure_workers();
        }
        Some(res)
    }

    /// Signals cancellation for `task_id`.
    #[must_use]
    pub fn cancel_task(&self, task_id: &str) -> bool {
        let (found, changed) = {
            let Ok(mut s) = self.state.write() else {
                return false;
            };
            let Some(task) = s.tasks.get_mut(task_id) else {
                return false;
            };
            if task.snapshot.status.is_terminal() {
                (true, false)
            } else {
                task.cancelled.store(true, Ordering::Relaxed);
                task.paused.store(false, Ordering::Relaxed);
                task.snapshot.paused = false;
                if task.snapshot.subtasks.is_empty() {
                    task.snapshot.status = TaskStatus::Cancelled;
                } else {
                    for sub in &mut task.snapshot.subtasks {
                        if sub.status.is_active() {
                            sub.status = TaskStatus::Cancelled;
                            sub.download_speed = 0.0;
                        }
                    }
                    task.sync_parent_from_subtasks();
                }
                if !task.running_worker {
                    set_completion(&task.completion, true);
                }
                (true, true)
            }
        };
        if changed {
            self.persist_tasks();
        }
        found
    }

    /// Removes `task_id` from the in-memory list without touching downloaded files.
    #[must_use]
    pub fn remove_task(&self, task_id: &str) -> bool {
        let removed = {
            let Ok(mut s) = self.state.write() else {
                return false;
            };
            if let Some(task) = s.tasks.remove(task_id) {
                task.cancelled.store(true, Ordering::Relaxed);
                task.paused.store(false, Ordering::Relaxed);
                true
            } else {
                false
            }
        };
        if removed {
            self.persist_tasks();
        }
        removed
    }

    /// Removes all cleanly succeeded (`TaskStatus::Completed`) tasks without touching files.
    #[must_use]
    pub fn clear_completed_tasks(&self) -> usize {
        let removed = {
            let Ok(mut s) = self.state.write() else {
                return 0;
            };
            let before = s.tasks.len();
            s.tasks.retain(|_, t| !t.snapshot.status.is_clearable());
            before.saturating_sub(s.tasks.len())
        };
        if removed > 0 {
            self.persist_tasks();
        }
        removed
    }

    /// Deletes downloaded files on disk for `task_id` (all subtasks) and removes the task.
    ///
    /// # Errors
    ///
    /// Returns [`GoFileError::Io`] if deletion fails for a reason other than `NotFound`.
    pub fn delete_task_files(&self, task_id: &str) -> Result<Option<String>, GoFileError> {
        let (paths, completion) = {
            let Ok(mut s) = self.state.write() else {
                return Ok(None);
            };
            let Some(removed) = s.tasks.remove(task_id) else {
                return Ok(None);
            };
            removed.cancelled.store(true, Ordering::Relaxed);
            removed.paused.store(false, Ordering::Relaxed);
            let mut unique_paths = HashSet::new();
            for p in removed.snapshot.out_path.iter().chain(
                removed
                    .snapshot
                    .subtasks
                    .iter()
                    .filter_map(|st| st.out_path.as_ref()),
            ) {
                if let Some(confined) = confine_deletable_out_path(&self.config.base_dir, p) {
                    unique_paths.insert(confined);
                }
            }
            (unique_paths, removed.completion)
        };
        self.persist_tasks();
        let _ = wait_completion(&completion, Duration::from_secs(5));

        let mut deleted_any = false;
        for path in paths {
            if remove_path_and_part(&path)? {
                deleted_any = true;
            }
        }
        let msg = if deleted_any {
            format!("Task {task_id} files deleted and task removed.")
        } else {
            "Files already removed or not found; task removed.".to_string()
        };
        Ok(Some(msg))
    }
}

struct JobGuard {
    mgr: TaskManager,
    task_id: String,
    completion: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        let should_signal = {
            let Ok(mut s) = self.mgr.state.write() else {
                set_completion(&self.completion, true);
                return;
            };
            let s = &mut *s;
            if let Some(task) = s.tasks.get_mut(&self.task_id) {
                task.running_worker = false;
                let has_queued = task.snapshot.status == TaskStatus::Queued
                    || task
                        .snapshot
                        .subtasks
                        .iter()
                        .any(|st| st.status == TaskStatus::Queued);
                if has_queued && !task.cancelled.load(Ordering::Relaxed) {
                    enqueue_unique(&mut s.queue, &self.task_id);
                }
                task.snapshot.status.is_terminal()
            } else {
                true
            }
        };
        if should_signal {
            set_completion(&self.completion, true);
        }
    }
}

fn enqueue_unique(queue: &mut VecDeque<String>, task_id: &str) {
    if !queue.iter().any(|id| id == task_id) {
        queue.push_back(task_id.to_string());
    }
}

fn queued_snapshot(
    id: Option<String>,
    url: String,
    name: String,
    directory: Option<String>,
    timestamp: f64,
) -> TaskSnapshot {
    TaskSnapshot {
        id,
        progress: 0,
        overall_progress: 0,
        current_folder: "N/A".to_string(),
        download_speed: 0.0,
        status: TaskStatus::Queued,
        error_message: String::new(),
        url,
        directory,
        name,
        timestamp,
        files: Vec::new(),
        paused: false,
        password_required: false,
        files_downloaded: 0,
        files_skipped: 0,
        subtasks: Vec::new(),
        out_path: None,
    }
}

fn reset_snapshot_for_queue(snap: &mut TaskSnapshot) {
    snap.status = TaskStatus::Queued;
    snap.progress = 0;
    snap.overall_progress = 0;
    snap.download_speed = 0.0;
    snap.error_message.clear();
    snap.password_required = false;
    snap.files.clear();
    snap.files_downloaded = 0;
    snap.files_skipped = 0;
    snap.paused = false;
}

fn apply_subtask_result(
    snap: &mut TaskSnapshot,
    is_cancelled: bool,
    result: Result<(), GoFileError>,
) {
    snap.download_speed = 0.0;
    snap.password_required = false;
    match result {
        Ok(()) if !is_cancelled => {
            snap.status = if snap.files.iter().any(|f| f.progress == -2) {
                TaskStatus::Partial
            } else {
                TaskStatus::Completed
            };
            snap.progress = 100;
            snap.overall_progress = 100;
        }
        Ok(()) | Err(GoFileError::Cancelled) => {
            snap.status = TaskStatus::Cancelled;
        }
        Err(_) if is_cancelled => {
            snap.status = TaskStatus::Cancelled;
        }
        Err(err) => {
            snap.password_required = matches!(err, GoFileError::Password(_));
            snap.error_message = err.to_string();
            snap.status = TaskStatus::Error;
            snap.progress = 100;
        }
    }
}

fn now_epoch_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn set_completion(completion: &(Mutex<bool>, Condvar), done: bool) {
    if let Ok(mut guard) = completion.0.lock() {
        *guard = done;
        if done {
            completion.1.notify_all();
        }
    }
}

fn wait_completion(completion: &(Mutex<bool>, Condvar), timeout: Duration) -> bool {
    let Ok(done_guard) = completion.0.lock() else {
        return false;
    };
    completion
        .1
        .wait_timeout_while(done_guard, timeout, |done| !*done)
        .is_ok_and(|(guard, _)| *guard)
}

fn confine_deletable_out_path(base_dir: &Path, candidate: &Path) -> Option<PathBuf> {
    let raw = candidate
        .to_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let canon_base = fs::canonicalize(base_dir).ok()?;
    let resolved = resolve_confined_output_dir(base_dir, Some(raw)).ok()?;
    (resolved != canon_base && resolved.starts_with(&canon_base)).then_some(resolved)
}

fn run_live_subtask(
    req: &StartTaskRequest,
    cfg: &AppConfig,
    hooks: &dyn ProgressHooks,
    guest_client: &mut Option<GoFileClient<ReqwestTransport>>,
) -> Result<(), GoFileError> {
    let out_dir = resolve_confined_output_dir(&cfg.base_dir, req.directory.as_deref())?;
    check_directory_writable(&out_dir)?;

    let opts = DownloadOptions {
        output_dir: out_dir,
        password: req.password.clone().filter(|s| !s.is_empty()),
        chunk_size: 8192,
        throttle_kbps: req.throttle_kbps,
        retry_attempts: req.retries.min(10),
        retry_delay_secs: cfg.retry_delay,
        strip_emojis: req.strip_emojis,
        incremental: req.incremental,
        folder_pattern: req.folder_pattern.clone(),
        config_dir: resolve_tracker_config_dir(cfg),
    };

    if let Some(prem) = req
        .premium_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let transport = ReqwestTransport::new(cfg.proxy.as_deref(), 45)?;
        let mut isolated = GoFileClient::new(
            transport,
            Some(prem.to_owned()),
            WebsiteTokenConfig::from_env(),
        );
        return execute_download(&mut isolated, &req.url, &opts, hooks).map(|_| ());
    }

    if guest_client.is_none() {
        let transport = ReqwestTransport::new(cfg.proxy.as_deref(), 45)?;
        *guest_client = Some(GoFileClient::new(
            transport,
            cfg.premium_token.clone(),
            WebsiteTokenConfig::from_env(),
        ));
    }
    let client = guest_client.as_mut().expect("client initialized");
    let res = execute_download(client, &req.url, &opts, hooks).map(|_| ());
    if matches!(res, Err(GoFileError::Authentication(_))) {
        *guest_client = None;
    }
    res
}

fn effective_config_dir(dir: Option<&Path>) -> Option<&Path> {
    dir.filter(|p| !p.to_string_lossy().trim().is_empty())
}

fn resolve_tracker_config_dir(cfg: &AppConfig) -> Option<PathBuf> {
    let dir = effective_config_dir(cfg.config_dir.as_deref())?;
    if check_directory_writable(dir).is_ok() {
        Some(dir.to_path_buf())
    } else {
        Some(cfg.base_dir.join(".gofile_config"))
    }
}

fn recover_snapshot_on_load(
    snap: &mut TaskSnapshot,
    base_dir: &Path,
    out_path: Option<PathBuf>,
) -> bool {
    snap.download_speed = 0.0;
    snap.paused = false;
    snap.out_path = out_path.and_then(|p| confine_deletable_out_path(base_dir, &p));
    if !snap.status.is_terminal() {
        snap.status = TaskStatus::Error;
        snap.error_message = INTERRUPTED_RESTART_MSG.to_string();
        snap.password_required = false;
        return true;
    }
    if snap.status == TaskStatus::Completed && snap.files.iter().any(|f| f.progress == -2) {
        snap.status = TaskStatus::Partial;
        return true;
    }
    if snap.status == TaskStatus::Error && snap.error_message.starts_with("Password error:") {
        snap.password_required = true;
    }
    false
}

fn load_persisted_tasks(path: &Path, config: &AppConfig) -> (HashMap<String, ManagedTask>, bool) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (HashMap::new(), false);
    };
    let Ok(store) = serde_json::from_str::<PersistedTaskStore>(&raw) else {
        return (HashMap::new(), false);
    };

    let mut out = HashMap::with_capacity(store.tasks.len());
    let mut recovered = store.version < TASK_STORE_VERSION;

    for (task_id, persisted) in store.tasks {
        let mut request = persisted.request;
        request.retries = request.retries.min(10);
        let out_base = resolve_confined_output_dir(&config.base_dir, request.directory.as_deref())
            .unwrap_or_else(|_| config.base_dir.clone());
        let mut snapshot = persisted.snapshot;
        if snapshot.directory.is_none() {
            snapshot.directory = Some(out_base.to_string_lossy().into_owned());
        }

        let subtask_passwords = vec![None; snapshot.subtasks.len()];
        if snapshot.subtasks.is_empty() {
            if recover_snapshot_on_load(&mut snapshot, &config.base_dir, persisted.out_path) {
                recovered = true;
            }
        } else {
            let mut sub_paths = persisted.subtask_out_paths.into_iter();
            for sub in &mut snapshot.subtasks {
                let p = sub_paths.next().flatten();
                if recover_snapshot_on_load(sub, &config.base_dir, p) {
                    recovered = true;
                }
            }
        }

        let mut task = ManagedTask {
            request,
            out_base,
            snapshot,
            subtask_passwords,
            attempt: 0,
            running_worker: false,
            cancelled: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            completion: Arc::new((Mutex::new(true), Condvar::new())),
        };
        task.sync_parent_from_subtasks();
        out.insert(task_id, task);
    }
    (out, recovered)
}

fn persist_tasks_to_disk(
    state: &RwLock<RegistryState>,
    store_path: Option<&Path>,
    persist_lock: &Mutex<()>,
) {
    let Some(path) = store_path else {
        return;
    };
    let Ok(_io_guard) = persist_lock.lock() else {
        return;
    };
    let payload = {
        let Ok(s) = state.read() else {
            return;
        };
        let tasks = s
            .tasks
            .iter()
            .map(|(id, task)| {
                let subtask_out_paths = task
                    .snapshot
                    .subtasks
                    .iter()
                    .map(|st| st.out_path.clone())
                    .collect();
                (
                    id.clone(),
                    PersistedTask {
                        snapshot: task.snapshot.clone(),
                        out_path: task.snapshot.out_path.clone(),
                        subtask_out_paths,
                        request: task.request.clone(),
                    },
                )
            })
            .collect();
        PersistedTaskStore {
            version: TASK_STORE_VERSION,
            tasks,
        }
    };
    let Ok(encoded) = serde_json::to_string_pretty(&payload) else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    if let Ok(mut tmp) = NamedTempFile::new_in(parent) {
        if tmp.write_all(encoded.as_bytes()).is_ok() {
            let _ = tmp.persist(path);
        }
    }
}

struct TaskProgressBridge {
    task_id: String,
    sub_idx: Option<usize>,
    attempt: u64,
    out_base: PathBuf,
    started_at: Instant,
    state: Arc<RwLock<RegistryState>>,
    store_path: Option<PathBuf>,
    persist_lock: Arc<Mutex<()>>,
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
}

impl TaskProgressBridge {
    fn mutate<F>(&self, persist: bool, f: F)
    where
        F: FnOnce(&mut TaskSnapshot),
    {
        let updated = {
            let Ok(mut s) = self.state.write() else {
                return;
            };
            let Some(task) = s
                .tasks
                .get_mut(&self.task_id)
                .filter(|t| t.attempt == self.attempt)
            else {
                return;
            };
            let Some(snap) = task.target_mut(self.sub_idx) else {
                return;
            };
            f(snap);
            task.sync_parent_from_subtasks();
            true
        };
        if persist && updated {
            persist_tasks_to_disk(&self.state, self.store_path.as_deref(), &self.persist_lock);
        }
    }
}

impl ProgressHooks for TaskProgressBridge {
    fn on_name(&self, name: &str) {
        self.mutate(true, |snap| {
            snap.name = name.to_string();
            snap.out_path = Some(self.out_base.join(name));
        });
    }

    fn on_progress(&self, percent: u8) {
        self.mutate(false, |snap| snap.progress = percent);
    }

    fn on_overall_progress(&self, percent: u8, folder_name: &str) {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        self.mutate(false, |snap| {
            snap.overall_progress = percent;
            snap.current_folder = folder_name.to_string();
            if elapsed > 0.0 {
                snap.download_speed = estimate_downloaded_bytes(&snap.files) / elapsed;
            }
        });
    }

    fn on_file_progress(
        &self,
        file_path: &Path,
        progress: i32,
        size: Option<u64>,
        retry_info: Option<&str>,
    ) {
        let key = file_path.to_string_lossy().into_owned();
        self.mutate(false, |snap| {
            upsert_file_record(&mut snap.files, key, progress, size, retry_info);
        });
    }

    fn on_summary(&self, summary: &DownloadSummary) {
        self.mutate(false, |snap| {
            snap.files_downloaded = summary.files_downloaded;
            snap.files_skipped = summary.files_skipped;
            if summary.files_downloaded == 0 {
                snap.download_speed = 0.0;
            }
        });
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

fn estimate_downloaded_bytes(files: &[FileProgressRecord]) -> f64 {
    files
        .iter()
        .filter_map(|f| Some((f.size? as f64 * f64::from(f.progress.max(0))) / 100.0))
        .sum()
}

fn upsert_file_record(
    files: &mut Vec<FileProgressRecord>,
    key: String,
    progress: i32,
    size: Option<u64>,
    retry_info: Option<&str>,
) {
    if let Some(rec) = files.iter_mut().find(|r| r.file == key) {
        rec.progress = progress;
        if size.is_some() {
            rec.size = size;
        }
        rec.retry_info = retry_info.map(str::to_owned);
    } else {
        files.push(FileProgressRecord {
            file: key,
            progress,
            size,
            retry_info: retry_info.map(str::to_owned),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_config_dir_handles_empty_writable_and_unwritable_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("data");
        let writable_cfg = tmp.path().join("cfg");
        let blocking_file = tmp.path().join("not_a_dir");
        fs::create_dir_all(&base_dir).unwrap();
        fs::create_dir_all(&writable_cfg).unwrap();
        fs::write(&blocking_file, b"file").unwrap();

        let cfg_none = AppConfig {
            base_dir: base_dir.clone(),
            config_dir: None,
            ..AppConfig::default()
        };
        assert_eq!(resolve_tracker_config_dir(&cfg_none), None);

        let cfg_empty = AppConfig {
            base_dir: base_dir.clone(),
            config_dir: Some(PathBuf::from("   ")),
            ..AppConfig::default()
        };
        assert_eq!(resolve_tracker_config_dir(&cfg_empty), None);

        let cfg_ok = AppConfig {
            base_dir: base_dir.clone(),
            config_dir: Some(writable_cfg.clone()),
            ..AppConfig::default()
        };
        assert_eq!(resolve_tracker_config_dir(&cfg_ok), Some(writable_cfg));

        let cfg_unwritable = AppConfig {
            base_dir: base_dir.clone(),
            config_dir: Some(blocking_file),
            ..AppConfig::default()
        };
        assert_eq!(
            resolve_tracker_config_dir(&cfg_unwritable),
            Some(base_dir.join(".gofile_config"))
        );
    }
}
