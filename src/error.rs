//! Strongly typed domain errors for GoFile authentication, content resolution,
//! bandwidth throttling, filesystem safety, and retryable HTTP downloads.

use std::io;

/// Unified error type for all `gofile-dl` library and runtime operations.
///
/// # Examples
///
/// ```
/// use gofile_dl::error::GoFileError;
///
/// let err = GoFileError::Download {
///     message: "connection reset".to_string(),
///     filename: "video.mkv".to_string(),
///     url: "https://store1.gofile.io/download/video.mkv".to_string(),
/// };
/// assert!(err.to_string().contains("video.mkv"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum GoFileError {
    /// Failed to obtain or validate an account or website token with GoFile.
    #[error("Authentication error: {0}")]
    Authentication(String),
    /// Requested content ID or share URL does not exist on GoFile (`error-notFound`).
    #[error("Content not found: {0}")]
    ContentNotFound(String),
    /// Content requires a password or the supplied password hash was rejected.
    #[error("Password error: {0}")]
    Password(String),
    /// Input URL or bare content identifier failed validation.
    #[error("Invalid GoFile URL or content ID: {0}")]
    InvalidUrl(String),
    /// GoFile's edge reset the TLS/TCP connection (IP or TLS fingerprint block).
    #[error("GoFile API edge reset connection during {0}; configure GOFILE_PROXY or use a residential IP")]
    EdgeBlocked(String),
    /// GoFile's guest API rate limiter rejected requests after backoff retries.
    #[error("GoFile rate limit persisted during {0}")]
    RateLimited(String),
    /// File transfer error tied to a specific filename and storage URL.
    #[error("{message}: {filename} ({url})")]
    Download {
        /// Human-readable error cause.
        message: String,
        /// Target local file path or name.
        filename: String,
        /// Remote download URL.
        url: String,
    },
    /// All configured retry attempts failed for an operation.
    #[error("Retry attempts exhausted ({attempts} tries) for '{target}': {last_error}")]
    RetryExhausted {
        /// Number of attempts executed before giving up.
        attempts: u32,
        /// Target resource description.
        target: String,
        /// Last error message recorded.
        last_error: String,
    },
    /// Operation was explicitly cancelled by caller or user signal.
    #[error("Download cancelled")]
    Cancelled,
    /// Invalid or unsafe filesystem path (e.g. traversal outside base directory).
    #[error("Path safety violation: {0}")]
    PathSafety(String),
    /// Configuration file or environment variable validation error.
    #[error("Configuration error: {0}")]
    Config(String),
    /// Underlying filesystem I/O failure.
    #[error("Filesystem I/O error: {0}")]
    Io(#[from] io::Error),
    /// JSON or YAML serialization/deserialization error.
    #[error("Serialization error: {0}")]
    Serialization(String),
}

impl From<serde_json::Error> for GoFileError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

/// Inspects an error message to detect GoFile API edge connection resets
/// (`reset by peer`, `connection aborted`, `err_empty_response`, `recv failure`,
/// `curl: (35)`, `curl: (56)`).
///
/// # Examples
///
/// ```
/// use gofile_dl::error::is_connection_reset_message;
///
/// assert!(is_connection_reset_message("Connection reset by peer (os error 104)"));
/// assert!(!is_connection_reset_message("HTTP 404 Not Found"));
/// ```
#[must_use]
pub fn is_connection_reset_message(message: &str) -> bool {
    const HINTS: [&str; 6] = [
        "reset by peer",
        "connection aborted",
        "err_empty_response",
        "recv failure",
        "curl: (35)",
        "curl: (56)",
    ];
    let lower = message.to_ascii_lowercase();
    HINTS.iter().any(|hint| lower.contains(hint))
}
