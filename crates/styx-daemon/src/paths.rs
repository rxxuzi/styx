//! OS-appropriate locations for the IPC endpoint and config (SPEC §16).
//!
//! Resolved via the `directories` crate so nothing is hardcoded: on Windows the
//! `%APPDATA%` / `%LOCALAPPDATA%` conventions, on Unix the XDG base dirs.

use std::path::PathBuf;

use directories::ProjectDirs;

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("", "rxxuzi", "styx")
}

/// The IPC endpoint a frontend dials and the daemon binds:
/// - **Windows**: a per-user named pipe (`\\.\pipe\styxd-<user>`); not a path.
/// - **Unix**: a socket under the XDG runtime dir if available, else the data
///   dir, else a temp fallback. The directory is locked to `0700` on bind.
#[must_use]
pub fn default_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
        let user: String = user.chars().filter(|c| *c != '\\').collect();
        format!(r"\\.\pipe\styxd-{user}")
    }
    #[cfg(unix)]
    {
        let base = project_dirs()
            .and_then(|d| {
                d.runtime_dir()
                    .map(std::path::Path::to_path_buf)
                    .or_else(|| Some(d.data_dir().to_path_buf()))
            })
            .unwrap_or_else(|| std::env::temp_dir().join("styx"));
        base.join("styxd.sock").to_string_lossy().into_owned()
    }
}

/// Path to the user's config file (`config.toml`) for `styx config edit`.
/// `None` if no home directory can be determined.
#[must_use]
pub fn config_file() -> Option<PathBuf> {
    project_dirs().map(|d| d.config_dir().join("config.toml"))
}

/// Path to the encrypted-at-rest store (`store.sxst`). `None` if no home
/// directory can be determined. The file is created only when the user opts into
/// persistence (`styx persist`); its absence means RAM-only.
#[must_use]
pub fn store_file() -> Option<PathBuf> {
    project_dirs().map(|d| d.data_dir().join("store.sxst"))
}
