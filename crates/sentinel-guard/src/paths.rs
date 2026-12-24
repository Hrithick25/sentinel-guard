//! Where SENTINEL keeps its state (pins, approvals, audit ledger, key).

use std::path::{Path, PathBuf};
use std::{env, fs, io};

/// `$SENTINEL_HOME`, else the platform's per-user data directory.
pub fn data_dir() -> PathBuf {
    if let Some(home) = env::var_os("SENTINEL_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    if cfg!(windows) {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Sentinel");
        }
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        return home.join("Library/Application Support/Sentinel");
    }
    env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"))
        .join("sentinel")
}

/// Owner-only access. On Windows the per-user profile directory already provides it.
pub fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Create `dir` and any missing parents, readable by the owner only. A directory that is
/// already there keeps its permissions: it may be shared, such as `/tmp`.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Write a file only its owner can read, from the moment it exists.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(path)?;
    restrict(path);
    io::Write::write_all(&mut f, bytes)
}

pub fn state_file() -> PathBuf {
    data_dir().join("state.json")
}

pub fn ledger_file() -> PathBuf {
    data_dir().join("audit.jsonl")
}

pub fn key_file() -> PathBuf {
    data_dir().join("ledger.key")
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_new_directories_are_made_private() {
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let base = env::temp_dir().join(format!("sentinel-paths-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&base).unwrap();
        create_private_dir(&base.join("new")).unwrap();
        assert_eq!((mode(&base), mode(&base.join("new"))), (0o755, 0o700));
        write_private(&base.join("file"), b"x").unwrap();
        assert_eq!(mode(&base.join("file")), 0o600);
        fs::remove_dir_all(&base).unwrap();
    }
}
