use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result};
use rustix::process::{Pid, test_kill_process};

const SCRATCH_PREFIX: &str = "seatbelt.";
const SCRATCH_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Temp directories that tools use without asking `TMPDIR`: `/tmp` by name, and
/// the per-user one through `confstr`, as `mktemp`, `xcrun` and clang do.
pub fn shared() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/tmp"), std::env::temp_dir()];
    dirs.extend(user_dir("DARWIN_USER_TEMP_DIR"));
    dirs.extend(user_dir("DARWIN_USER_CACHE_DIR").map(|dir| dir.join("clang")));
    dirs.retain(|dir| dir.is_absolute());
    dirs.sort();
    dirs.dedup();
    dirs
}

fn user_dir(name: &str) -> Option<PathBuf> {
    let output = Command::new("/usr/bin/getconf").arg(name).output().ok()?;
    let path = String::from_utf8(output.stdout).ok()?;
    (output.status.success() && path.starts_with('/')).then(|| PathBuf::from(path.trim_end()))
}

/// Named after this process, whose id the sandboxed command inherits.
pub fn scratch_path() -> PathBuf {
    std::env::temp_dir().join(format!("{SCRATCH_PREFIX}{}", std::process::id()))
}

pub fn create_scratch() -> Result<PathBuf> {
    sweep(&std::env::temp_dir());
    let path = scratch_path();
    // Our id is taken by us, so whatever is there belongs to a dead process.
    let _ = fs::remove_dir_all(&path);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .with_context(|| format!("cannot create temp dir {}", path.display()))?;
    Ok(path)
}

/// Nobody is left to clean up after `exec`, so each run removes old scratch
/// dirs. The age limit spares background processes that outlive the command.
fn sweep(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let dead = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(SCRATCH_PREFIX))
            .and_then(|pid| pid.parse().ok())
            .and_then(Pid::from_raw)
            .is_some_and(|pid| test_kill_process(pid).is_err());
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|time| time.elapsed().is_ok_and(|age| age > SCRATCH_MAX_AGE));
        if dead && old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn sweep_removes_only_old_dirs_of_dead_processes() {
        let dir = tempfile::tempdir().unwrap();
        let make = |name: &str, age: Duration| {
            let path = dir.path().join(name);
            fs::create_dir(&path).unwrap();
            let file = fs::File::open(&path).unwrap();
            file.set_modified(SystemTime::now() - age).unwrap();
            path
        };
        let old = SCRATCH_MAX_AGE * 2;
        // Above the largest process id macOS and Linux hand out.
        let dead_old = make("seatbelt.99999999", old);
        let dead_new = make("seatbelt.99999998", Duration::ZERO);
        let alive = make(&format!("seatbelt.{}", std::process::id()), old);
        let other = make("seatbelt.notes", old);
        sweep(dir.path());
        assert!(!dead_old.exists());
        assert!(dead_new.exists() && alive.exists() && other.exists());
    }
}
