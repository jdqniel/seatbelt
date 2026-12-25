use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_LINKS: u8 = 40;

/// Expand a leading `~` and anchor relative paths to `base`.
pub fn absolute(path: &Path, base: &Path, home: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => base.join(path),
    }
}

/// Resolve every symlink in an absolute path, as the kernel does before it asks
/// Seatbelt. Unlike `fs::canonicalize` this accepts paths that do not exist:
/// the existing part is resolved and the rest is appended.
pub fn canonical(path: &Path) -> PathBuf {
    resolve(path, 0)
}

fn resolve(path: &Path, links: u8) -> PathBuf {
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => {
                let next = current.join(name);
                current = match (fs::canonicalize(&next), fs::read_link(&next)) {
                    (Ok(real), _) => real,
                    // Dangling link: writing through it creates its target.
                    (Err(_), Ok(target)) if links < MAX_LINKS => {
                        resolve(&current.join(target), links + 1)
                    }
                    _ => next,
                };
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    current
}

/// The path itself with only its parent resolved: if it is a symlink, this is
/// the link and not what it points to.
pub fn entry(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => canonical(parent).join(name),
        _ => canonical(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn expands_home_and_relative_paths() {
        let (base, home) = (Path::new("/work"), Path::new("/home/me"));
        assert_eq!(
            absolute(Path::new("~/.ssh"), base, home),
            Path::new("/home/me/.ssh")
        );
        assert_eq!(
            absolute(Path::new("src"), base, home),
            Path::new("/work/src")
        );
        assert_eq!(absolute(Path::new("/etc"), base, home), Path::new("/etc"));
        // Only a whole `~` component means home.
        assert_eq!(absolute(Path::new("~x"), base, home), Path::new("/work/~x"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_macos_system_links() {
        assert_eq!(canonical(Path::new("/tmp")), Path::new("/private/tmp"));
        assert_eq!(
            canonical(Path::new("/var/does-not-exist/x")),
            Path::new("/private/var/does-not-exist/x")
        );
    }

    #[test]
    fn resolves_missing_tails_links_and_dots() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("real")).unwrap();
        symlink("real", root.join("link")).unwrap();
        symlink("real/later", root.join("dangling")).unwrap();
        symlink("loop", root.join("loop")).unwrap();

        assert_eq!(canonical(&root.join("link/a/b")), root.join("real/a/b"));
        assert_eq!(canonical(&root.join("dangling")), root.join("real/later"));
        assert_eq!(canonical(&root.join("link/a/../b")), root.join("real/b"));
        assert_eq!(canonical(&root.join("loop")), root.join("loop"));
        assert_eq!(entry(&root.join("link")), root.join("link"));
        assert_eq!(canonical(Path::new("/")), Path::new("/"));
        assert_eq!(entry(Path::new("/")), Path::new("/"));
    }
}
