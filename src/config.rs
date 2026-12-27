//! Unified YAML, `.env`, and environment-variable configuration loader.
//!
//! Resolves download/server paths (`base_dir`, `config_dir`), authentication and
//! CSRF settings, retry parameters, and automatic terminal task eviction (`task_expiry`).

use crate::error::GoFileError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// HTTP Basic Authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AuthConfig {
    /// Whether HTTP Basic Authentication is enforced on protected routes.
    pub enabled: bool,
    /// Required Basic Auth username when `enabled` is `true`.
    pub username: String,
    /// Required Basic Auth password when `enabled` is `true`.
    pub password: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            username: "admin".to_string(),
            password: "change-me-in-production".to_string(),
        }
    }
}

/// Cross-Site Request Forgery (CSRF) token configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CsrfConfig {
    /// Whether mutating HTTP endpoints validate `X-CSRFToken` / `csrf_token`.
    pub enabled: bool,
    /// Token lifetime in seconds (default: `3600`).
    pub time_limit: u64,
}

impl Default for CsrfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            time_limit: 3600,
        }
    }
}

/// Top-level `gofile-dl` server and downloader configuration.
///
/// # Examples
///
/// ```
/// use gofile_dl::config::AppConfig;
/// use std::collections::HashMap;
///
/// let mut env = HashMap::new();
/// env.insert("PORT".to_string(), "8080".to_string());
/// env.insert("AUTH_ENABLED".to_string(), "true".to_string());
/// env.insert("TASK_EXPIRY".to_string(), "3600".to_string());
/// let mut cfg = AppConfig::default();
/// cfg.apply_env_map(&env).unwrap();
/// assert_eq!(cfg.port, 8080);
/// assert!(cfg.auth.enabled);
/// assert_eq!(cfg.task_expiry, 3600);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// TCP port for the web interface (default: `2355`).
    pub port: u16,
    /// Bind address for the web interface (default: `"0.0.0.0"`).
    pub host: String,
    /// Root download directory used by `/browse`, `/health`, and default downloads.
    pub base_dir: PathBuf,
    /// Optional persistent state directory (`CONFIG_DIR`) for `tasks.json` and trackers.
    pub config_dir: Option<PathBuf>,
    /// Secret key used to sign stateless CSRF tokens.
    pub secret_key: String,
    /// Default retry count for failed file transfers (`0..=10`).
    pub default_retries: u32,
    /// Delay in seconds between transfer retry attempts.
    pub retry_delay: u64,
    /// Default bandwidth limit in KB/s (`None` for unlimited).
    pub default_throttle: Option<u64>,
    /// Maximum number of concurrent download workers across all tasks (minimum `1`, default `1`).
    pub max_concurrent_downloads: usize,
    /// Seconds after which terminal (`completed`/`error`/`cancelled`) tasks are pruned (`0` = never).
    pub task_expiry: u64,
    /// Optional GoFile premium account token.
    pub premium_token: Option<String>,
    /// Optional HTTP/SOCKS5 proxy URL (`GOFILE_PROXY`).
    pub proxy: Option<String>,
    /// Basic authentication settings.
    pub auth: AuthConfig,
    /// CSRF protection settings.
    pub csrf: CsrfConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: 2355,
            host: "0.0.0.0".to_string(),
            base_dir: PathBuf::from("./output"),
            config_dir: None,
            secret_key: Uuid::new_v4().simple().to_string(),
            default_retries: 3,
            retry_delay: 5,
            default_throttle: None,
            max_concurrent_downloads: 1,
            task_expiry: 604_800,
            premium_token: None,
            proxy: None,
            auth: AuthConfig::default(),
            csrf: CsrfConfig::default(),
        }
    }
}

impl AppConfig {
    /// Loads configuration from `.env`, an optional `config.yml` file, and process
    /// environment variables (in increasing precedence order).
    ///
    /// # Errors
    ///
    /// Returns [`GoFileError::Config`] if YAML parsing or an environment override fails.
    pub fn load(config_path: Option<&Path>) -> Result<Self, GoFileError> {
        let _ = dotenvy::dotenv();
        let mut cfg = Self::load_yaml_or_default(config_path)?;
        let env_map: HashMap<String, String> = std::env::vars().collect();
        cfg.apply_env_map(&env_map)?;
        Ok(cfg)
    }

    fn load_yaml_or_default(config_path: Option<&Path>) -> Result<Self, GoFileError> {
        let Some(path) = config_path.filter(|p| p.exists()) else {
            return Ok(Self::default());
        };
        let raw = fs::read_to_string(path)?;
        let parsed = serde_yaml::from_str::<Option<Self>>(&raw).map_err(|e| {
            GoFileError::Config(format!(
                "Failed to parse YAML config '{}': {e}",
                path.display()
            ))
        })?;
        let mut cfg = parsed.unwrap_or_default();
        cfg.config_dir = cfg
            .config_dir
            .filter(|p| !p.to_string_lossy().trim().is_empty());
        cfg.max_concurrent_downloads = cfg.max_concurrent_downloads.max(1);
        Ok(cfg)
    }

    /// Applies environment overrides from an explicit key-value map (deterministic in tests).
    ///
    /// # Errors
    ///
    /// Returns [`GoFileError::Config`] if a numeric variable such as `PORT` cannot be parsed.
    pub fn apply_env_map(&mut self, env: &HashMap<String, String>) -> Result<(), GoFileError> {
        if let Some(v) = non_empty_env(env, "PORT") {
            self.port = v.parse::<u16>().map_err(|e| {
                GoFileError::Config(format!("Failed to parse PORT='{v}' as u16: {e}"))
            })?;
        }
        if let Some(v) = non_empty_env(env, "HOST") {
            self.host = v.to_string();
        }
        if let Some(v) = non_empty_env(env, "BASE_DIR") {
            self.base_dir = PathBuf::from(v);
        }
        if let Some(v) = non_empty_env(env, "CONFIG_DIR") {
            self.config_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = non_empty_env(env, "SECRET_KEY") {
            self.secret_key = v.to_string();
        }
        if let Some(v) = non_empty_env(env, "DEFAULT_RETRIES") {
            let parsed = v.parse::<u32>().map_err(|e| {
                GoFileError::Config(format!("Failed to parse DEFAULT_RETRIES='{v}': {e}"))
            })?;
            self.default_retries = parsed.min(10);
        }
        if let Some(v) = non_empty_env(env, "RETRY_DELAY") {
            self.retry_delay = v.parse::<u64>().map_err(|e| {
                GoFileError::Config(format!("Failed to parse RETRY_DELAY='{v}': {e}"))
            })?;
        }
        if let Some(v) = non_empty_env(env, "MAX_CONCURRENT_DOWNLOADS") {
            let parsed = v.parse::<usize>().map_err(|e| {
                GoFileError::Config(format!(
                    "Failed to parse MAX_CONCURRENT_DOWNLOADS='{v}': {e}"
                ))
            })?;
            self.max_concurrent_downloads = parsed.max(1);
        }
        if let Some(v) = non_empty_env(env, "TASK_EXPIRY") {
            self.task_expiry = v.parse::<u64>().map_err(|e| {
                GoFileError::Config(format!("Failed to parse TASK_EXPIRY='{v}': {e}"))
            })?;
        }
        if let Some(v) = non_empty_env(env, "GOFILE_PREMIUM_TOKEN") {
            self.premium_token = Some(v.to_string());
        }
        if let Some(v) = non_empty_env(env, "GOFILE_PROXY") {
            self.proxy = Some(v.to_string());
        }
        if let Some(v) = non_empty_env(env, "AUTH_ENABLED") {
            self.auth.enabled = v.eq_ignore_ascii_case("true") || v == "1";
        }
        if let Some(v) = non_empty_env(env, "AUTH_USERNAME") {
            self.auth.username = v.to_string();
        }
        if let Some(v) = non_empty_env(env, "AUTH_PASSWORD") {
            self.auth.password = v.to_string();
        }
        Ok(())
    }
}

fn non_empty_env<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_empty_config_dir_normalizes_to_none_and_invalid_yaml_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let yaml_empty = tmp.path().join("empty_cfg.yml");
        fs::write(&yaml_empty, "config_dir: \"   \"\n").unwrap();
        let parsed = AppConfig::load_yaml_or_default(Some(&yaml_empty)).unwrap();
        assert_eq!(parsed.config_dir, None);

        let bad_yaml = tmp.path().join("broken.yml");
        fs::write(&bad_yaml, "port: [unclosed\n").unwrap();
        assert!(matches!(
            AppConfig::load_yaml_or_default(Some(&bad_yaml)),
            Err(GoFileError::Config(_))
        ));
    }
}
