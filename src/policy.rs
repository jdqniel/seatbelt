use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::Settings;
use crate::paths;
use crate::presets::{self, Preset};

/// Ordered from tightest to loosest, so combining presets is a `min`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Net {
    None,
    Localhost,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Rw,
    Ro,
}

/// A path as Seatbelt sees it. `target` has every symlink resolved; `entry` is
/// the link itself when the path is one, and equals `target` otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub entry: PathBuf,
    pub target: PathBuf,
    /// Match everything that starts with this string, not only this subtree.
    pub prefix: bool,
}

impl Location {
    pub fn new(path: &Path) -> Self {
        Location {
            entry: paths::entry(path),
            target: paths::canonical(path),
            prefix: false,
        }
    }

    /// Preset notation: relative to home, trailing `*` for a prefix match.
    fn from_preset(pattern: &str, home: &Path) -> Self {
        let (path, prefix) = match pattern.strip_suffix('*') {
            Some(path) => (path, true),
            None => (pattern, false),
        };
        Location {
            prefix,
            ..Location::new(&home.join(path))
        }
    }

    /// Both spellings, without repeating them when they are the same.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        let link = (self.entry != self.target).then_some(self.entry.as_path());
        std::iter::once(self.target.as_path()).chain(link)
    }

    fn is_within(&self, other: &Location) -> bool {
        other.paths().any(|parent| self.target.starts_with(parent))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub at: Location,
    pub access: Access,
    /// Asked for by the user, not by a preset.
    pub explicit: bool,
}

/// Facts about the machine and this invocation, passed in to keep `Policy::new`
/// a plain function of its inputs.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub home: PathBuf,
    pub cwd: PathBuf,
    /// Temp directories shared with the rest of the system.
    pub shared_temp: Vec<PathBuf>,
    /// Terminals this process is attached to.
    pub ttys: Vec<PathBuf>,
    /// Sockets of the SSH agent and tmux: blocked along with the secrets.
    pub agent_sockets: Vec<PathBuf>,
    /// Config files, which the sandbox must not be able to rewrite.
    pub config_files: Vec<PathBuf>,
}

#[derive(Debug)]
pub struct Policy {
    pub presets: Vec<Preset>,
    /// False when reads are limited to `grants` and system paths.
    pub read_all: bool,
    /// From least to most specific: the last match decides.
    pub grants: Vec<Grant>,
    pub deny_secrets: bool,
    pub secrets: Vec<Location>,
    /// Explicit grants at or below a secret, which reopen just that path.
    pub reopened: Vec<Grant>,
    /// Whether the keychain service may be used, not only its files.
    pub keychain: bool,
    pub deny: Vec<Location>,
    pub protected: Vec<Location>,
    pub net: Net,
    pub env_clean: bool,
    pub env_keep: Vec<String>,
    /// Whether TMPDIR must point to a directory of its own.
    pub private_temp: bool,
    pub ttys: Vec<PathBuf>,
}

impl Policy {
    /// `settings` must already hold absolute paths (`Settings::anchored`).
    pub fn new(settings: Settings, context: &Context) -> Policy {
        let specs: Vec<_> = settings.presets.iter().map(|p| p.spec()).collect();
        let no_preset_writes = specs.iter().any(|s| s.no_preset_writes);
        let read_all = !specs.iter().any(|s| s.limit_reads);
        let workspace = specs.iter().any(|s| s.workspace);

        let mut grants = Vec::new();
        let mut preset_grant = |at: Location, access: Access| {
            let access = if no_preset_writes { Access::Ro } else { access };
            grants.push(Grant {
                at,
                access,
                explicit: false,
            });
        };
        for spec in &specs {
            for path in spec.rw {
                preset_grant(Location::from_preset(path, &context.home), Access::Rw);
            }
            for path in spec.ro {
                preset_grant(Location::from_preset(path, &context.home), Access::Ro);
            }
        }
        if workspace || !read_all {
            let access = if workspace { Access::Rw } else { Access::Ro };
            preset_grant(Location::new(&context.cwd), access);
        }
        let private_temp = !workspace || no_preset_writes;
        if !private_temp {
            for path in &context.shared_temp {
                preset_grant(Location::new(path), Access::Rw);
            }
        }
        for (paths, access) in [(&settings.rw, Access::Rw), (&settings.ro, Access::Ro)] {
            grants.extend(paths.iter().map(|path| Grant {
                at: Location::new(path),
                access,
                explicit: true,
            }));
        }
        // Deeper paths later. On the same path the user beats a preset, and
        // read-only beats read-write.
        grants.sort_by_key(|g| (g.at.target.components().count(), g.explicit, g.access));
        grants.dedup();

        let deny_secrets = settings
            .deny_secrets
            .unwrap_or_else(|| specs.iter().any(|s| s.deny_secrets));
        let secrets: Vec<Location> = if deny_secrets {
            presets::SECRETS
                .iter()
                .map(|path| Location::new(&context.home.join(path)))
                .chain(context.agent_sockets.iter().map(|p| Location::new(p)))
                .collect()
        } else {
            Vec::new()
        };
        let reopened: Vec<Grant> = grants
            .iter()
            .filter(|g| g.explicit && secrets.iter().any(|secret| g.at.is_within(secret)))
            .cloned()
            .collect();

        let keychains = Location::new(&context.home.join(presets::KEYCHAINS));
        let keychain = if deny_secrets {
            reopened.iter().any(|g| g.at.is_within(&keychains))
        } else {
            read_all
        };

        Policy {
            read_all,
            keychain,
            grants,
            deny_secrets,
            secrets,
            reopened,
            deny: settings.deny.iter().map(|p| Location::new(p)).collect(),
            protected: context
                .config_files
                .iter()
                .map(|p| Location::new(p))
                .collect(),
            net: settings
                .net
                .or_else(|| specs.iter().filter_map(|s| s.net).min())
                .unwrap_or(Net::None),
            env_clean: settings
                .env_clean
                .unwrap_or_else(|| specs.iter().any(|s| s.env_clean)),
            env_keep: settings.env_keep,
            private_temp,
            ttys: context.ttys.clone(),
            presets: settings.presets,
        }
    }

    /// Directories that must not be renamed or removed. Seatbelt matches by
    /// path, so moving a parent would carry a protected file out of its rule.
    pub fn pinned(&self) -> Vec<PathBuf> {
        let writable: Vec<&Path> = self
            .grants
            .iter()
            .filter(|g| g.access == Access::Rw)
            .flat_map(|g| g.at.paths())
            .collect();
        let read_only = self
            .grants
            .iter()
            .filter(|g| g.access == Access::Ro)
            .map(|g| &g.at);
        let mut pinned: Vec<PathBuf> = self
            .secrets
            .iter()
            .chain(&self.deny)
            .chain(&self.protected)
            .chain(read_only)
            .flat_map(Location::paths)
            .flat_map(|path| path.ancestors().skip(1))
            .filter(|dir| writable.iter().any(|root| dir.starts_with(root)))
            .map(Path::to_path_buf)
            .collect();
        pinned.sort();
        pinned.dedup();
        pinned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Context {
        Context {
            home: "/h".into(),
            cwd: "/h/code/app".into(),
            shared_temp: vec!["/shared-tmp".into()],
            ..Context::default()
        }
    }

    fn policy(presets: &[Preset], change: impl FnOnce(&mut Settings)) -> Policy {
        let mut settings = Settings {
            presets: presets.to_vec(),
            ..Settings::default()
        };
        change(&mut settings);
        Policy::new(settings, &context())
    }

    /// Access that the ordered grants give to `path`.
    fn access(policy: &Policy, path: &str) -> Option<Access> {
        policy
            .grants
            .iter()
            .rfind(|g| Path::new(path).starts_with(&g.at.target))
            .map(|g| g.access)
    }

    #[test]
    fn without_presets_nothing_is_writable_and_there_is_no_network() {
        let p = policy(&[], |_| {});
        assert!(p.read_all && p.grants.is_empty() && p.private_temp);
        assert_eq!(p.net, Net::None);
        assert!(!p.deny_secrets && !p.env_clean);
    }

    #[test]
    fn agent_writes_the_workspace_and_blocks_secrets() {
        let p = policy(&[Preset::Agent], |_| {});
        assert_eq!(access(&p, "/h/code/app/src"), Some(Access::Rw));
        assert_eq!(access(&p, "/h/.claude/projects"), Some(Access::Rw));
        assert_eq!(access(&p, "/h/code/other"), None);
        assert_eq!(p.net, Net::Full);
        assert!(p.deny_secrets && !p.private_temp && !p.env_clean);
    }

    #[test]
    fn tightest_limit_wins_in_any_order() {
        for presets in [
            [Preset::Agent, Preset::Strict],
            [Preset::Strict, Preset::Agent],
        ] {
            let p = policy(&presets, |_| {});
            assert_eq!(p.net, Net::None);
            assert!(!p.read_all && p.env_clean && p.private_temp);
            assert!(p.grants.iter().all(|g| g.access == Access::Ro));
        }
    }

    #[test]
    fn readonly_cancels_preset_writes_but_not_explicit_ones() {
        let p = policy(&[Preset::Agent, Preset::Readonly], |s| {
            s.rw = vec!["/h/out".into()];
        });
        assert_eq!(access(&p, "/h/code/app"), Some(Access::Ro));
        assert_eq!(access(&p, "/h/out/x"), Some(Access::Rw));
        assert_eq!(p.net, Net::Full);
    }

    #[test]
    fn explicit_settings_beat_presets() {
        let p = policy(&[Preset::Strict], |s| {
            s.net = Some(Net::Full);
            s.deny_secrets = Some(false);
            s.env_clean = Some(false);
        });
        assert_eq!(p.net, Net::Full);
        assert!(!p.deny_secrets && !p.env_clean);
    }

    #[test]
    fn most_specific_grant_wins() {
        let p = policy(&[Preset::Rust], |s| {
            s.rw = vec!["/a/b/c".into(), "/same".into()];
            s.ro = vec!["/a/b".into(), "/same".into()];
        });
        assert_eq!(access(&p, "/a/b/x"), Some(Access::Ro));
        assert_eq!(access(&p, "/a/b/c/x"), Some(Access::Rw));
        assert_eq!(access(&p, "/same"), Some(Access::Ro));
        assert_eq!(access(&p, "/h/.cargo/registry"), Some(Access::Rw));
        assert_eq!(access(&p, "/h/.cargo/bin/rustc"), Some(Access::Ro));
    }

    #[test]
    fn only_a_grant_inside_a_secret_reopens_it() {
        let p = policy(&[Preset::Agent], |s| {
            s.rw = vec!["/h".into()];
            s.ro = vec!["/h/.ssh/known_hosts".into()];
        });
        let reopened: Vec<_> = p.reopened.iter().map(|g| g.at.target.clone()).collect();
        assert_eq!(reopened, [PathBuf::from("/h/.ssh/known_hosts")]);
    }

    #[test]
    fn parents_of_protected_paths_are_pinned() {
        let p = policy(&[], |s| {
            s.rw = vec!["/w".into()];
            s.deny = vec!["/w/a/b/secret".into(), "/elsewhere/x".into()];
        });
        assert_eq!(
            p.pinned(),
            ["/w", "/w/a", "/w/a/b"].map(PathBuf::from).to_vec()
        );
    }
}
