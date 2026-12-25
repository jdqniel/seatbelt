use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::paths;
use crate::policy::Net;
use crate::presets::Preset;

pub const PROJECT_FILE: &str = ".seatbelt.toml";
pub const USER_FILE: &str = ".config/seatbelt/config.toml";

/// What a user asked for, from a config file or from flags.
/// `None` means "not stated", which leaves the choice to the presets.
#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub presets: Vec<Preset>,
    pub rw: Vec<PathBuf>,
    pub ro: Vec<PathBuf>,
    pub deny: Vec<PathBuf>,
    pub deny_secrets: Option<bool>,
    pub net: Option<Net>,
    pub env_clean: Option<bool>,
    pub env_keep: Vec<String>,
}

impl Settings {
    pub fn parse(text: &str) -> Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// Lists add up; for single values `over` wins.
    pub fn merge(mut self, over: Settings) -> Settings {
        for preset in over.presets {
            if !self.presets.contains(&preset) {
                self.presets.push(preset);
            }
        }
        self.rw.extend(over.rw);
        self.ro.extend(over.ro);
        self.deny.extend(over.deny);
        self.env_keep.extend(over.env_keep);
        self.deny_secrets = over.deny_secrets.or(self.deny_secrets);
        self.net = over.net.or(self.net);
        self.env_clean = over.env_clean.or(self.env_clean);
        self
    }

    /// Expand `~` and anchor relative paths to `base`.
    pub fn anchored(mut self, base: &Path, home: &Path) -> Settings {
        for path in self.rw.iter_mut().chain(&mut self.ro).chain(&mut self.deny) {
            *path = paths::absolute(path, base, home);
        }
        self
    }
}

/// The config file that applies: the first that exists, never several at once.
pub fn discover(cwd: &Path, home: &Path) -> Option<PathBuf> {
    [cwd.join(PROJECT_FILE), home.join(USER_FILE)]
        .into_iter()
        .find(|path| path.is_file())
}

/// Relative paths in a project file are relative to that file. The user-wide
/// file has no project of its own, so there they are relative to `cwd`.
pub fn load(path: &Path, cwd: &Path, home: &Path) -> Result<Settings> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let settings =
        Settings::parse(&text).with_context(|| format!("invalid config {}", path.display()))?;
    let base = if path == home.join(USER_FILE) {
        cwd
    } else {
        path.parent().unwrap_or(cwd)
    };
    Ok(settings.anchored(base, home))
}

pub fn template(presets: &[Preset]) -> String {
    let names: Vec<String> = presets
        .iter()
        .map(|p| format!("\"{}\"", p.name()))
        .collect();
    format!(
        r#"# seatbelt policy for this project. See `seatbelt presets`.
# Relative paths are relative to this file; ~ is your home directory.

presets = [{}]

# rw = ["../shared-lib"]            # read and write
# ro = [".git/hooks"]               # read only, even inside an rw path
# deny = [".env"]                   # no access, beats everything else

# net = "localhost"                 # "full", "localhost" or "none"
# deny_secrets = true               # block ~/.ssh, ~/.aws, keychains...
# env_clean = true                  # start from a minimal environment
# env_keep = ["ANTHROPIC_API_KEY"]  # what to keep when env_clean is on
"#,
        names.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_override_values_and_extend_lists() {
        let file = Settings::parse(
            r#"
            presets = ["agent"]
            rw = ["a"]
            net = "none"
            env_clean = true
            deny_secrets = true
            "#,
        )
        .unwrap();
        let flags = Settings {
            presets: vec![Preset::Agent, Preset::Rust],
            rw: vec!["b".into()],
            net: Some(Net::Localhost),
            deny_secrets: Some(false),
            ..Settings::default()
        };
        let merged = file.merge(flags);
        assert_eq!(merged.presets, [Preset::Agent, Preset::Rust]);
        assert_eq!(merged.rw, [PathBuf::from("a"), "b".into()]);
        assert_eq!(merged.net, Some(Net::Localhost));
        assert_eq!(merged.deny_secrets, Some(false));
        assert_eq!(merged.env_clean, Some(true));
    }

    #[test]
    fn unknown_keys_are_errors() {
        // A typo such as `denny` must not silently weaken the policy.
        assert!(Settings::parse("denny = ['.env']").is_err());
        assert!(Settings::parse("net = 'github.com'").is_err());
    }

    #[test]
    fn paths_are_anchored_to_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(PROJECT_FILE);
        std::fs::write(&file, "rw = ['out', '~/x', '/abs']").unwrap();
        let settings = load(&file, Path::new("/elsewhere"), Path::new("/home/me")).unwrap();
        assert_eq!(
            settings.rw,
            [
                dir.path().join("out"),
                "/home/me/x".into(),
                PathBuf::from("/abs")
            ]
        );
    }

    #[test]
    fn project_file_beats_user_file() {
        let (cwd, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_eq!(discover(cwd.path(), home.path()), None);
        let user = home.path().join(USER_FILE);
        std::fs::create_dir_all(user.parent().unwrap()).unwrap();
        std::fs::write(&user, "").unwrap();
        assert_eq!(discover(cwd.path(), home.path()), Some(user));
        let project = cwd.path().join(PROJECT_FILE);
        std::fs::write(&project, "").unwrap();
        assert_eq!(discover(cwd.path(), home.path()), Some(project));
    }

    #[test]
    fn template_is_valid_with_every_option_enabled() {
        let text = template(&[Preset::Agent, Preset::Node]);
        assert_eq!(
            Settings::parse(&text).unwrap().presets,
            [Preset::Agent, Preset::Node]
        );
        let enabled: String = text
            .lines()
            .map(|line| match line.strip_prefix("# ") {
                Some(rest) if rest.contains(" = ") => format!("{rest}\n"),
                _ => format!("{line}\n"),
            })
            .collect();
        let settings = Settings::parse(&enabled).unwrap();
        assert_eq!(settings.net, Some(Net::Localhost));
        assert_eq!(settings.env_keep, ["ANTHROPIC_API_KEY"]);
    }
}
