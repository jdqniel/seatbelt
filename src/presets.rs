use clap::ValueEnum;
use serde::Deserialize;

use crate::policy::Net;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Agent,
    Node,
    Rust,
    Python,
    Readonly,
    Strict,
}

/// What a preset adds and which limits it sets. When presets are combined the
/// paths add up and the tightest limit wins, whatever the order.
pub struct Spec {
    pub about: &'static str,
    /// Read-write, relative to home unless absolute. A trailing `*` is a prefix.
    pub rw: &'static [&'static str],
    /// Readable but never writable, even inside one of the paths above.
    pub ro: &'static [&'static str],
    /// Current directory plus the shared temp dirs are writable.
    pub workspace: bool,
    /// Drops every write that comes from a preset.
    pub no_preset_writes: bool,
    /// Limits reads to system paths and explicitly granted ones.
    pub limit_reads: bool,
    pub net: Option<Net>,
    pub deny_secrets: bool,
    pub env_clean: bool,
}

const BASE: Spec = Spec {
    about: "",
    rw: &[],
    ro: &[],
    workspace: false,
    no_preset_writes: false,
    limit_reads: false,
    net: None,
    deny_secrets: false,
    env_clean: false,
};

impl Preset {
    pub fn name(self) -> &'static str {
        match self {
            Preset::Agent => "agent",
            Preset::Node => "node",
            Preset::Rust => "rust",
            Preset::Python => "python",
            Preset::Readonly => "readonly",
            Preset::Strict => "strict",
        }
    }

    pub fn spec(self) -> Spec {
        match self {
            Preset::Agent => Spec {
                about: "Claude Code, Codex, OpenCode: writes to the current directory, temp and agent state; full network; secrets blocked",
                rw: &[
                    ".claude",
                    ".claude.json*",
                    ".cache/claude*",
                    ".local/state/claude",
                    "Library/Caches/claude-cli-nodejs",
                    ".codex",
                    ".opencode",
                    ".config/opencode",
                    ".cache/opencode",
                    ".local/share/opencode",
                    ".local/state/opencode",
                ],
                ro: &[".local/share/claude", ".opencode/bin"],
                workspace: true,
                net: Some(Net::Full),
                deny_secrets: true,
                ..BASE
            },
            Preset::Node => Spec {
                about: "npm, pnpm, yarn, bun: writes to the current directory, temp and package caches; full network",
                rw: &[
                    ".npm",
                    ".pnpm-store",
                    ".yarn",
                    ".bun/install/cache",
                    ".cache/node",
                    ".cache/pnpm",
                    ".cache/yarn",
                    ".node-gyp",
                    "Library/Caches/node-gyp",
                    "Library/Caches/pnpm",
                    "Library/Caches/Yarn",
                    "Library/pnpm/store",
                ],
                ro: &[
                    ".bun",
                    ".nvm",
                    ".fnm",
                    ".volta",
                    ".asdf",
                    ".local/share/fnm",
                    ".local/share/mise",
                    "Library/pnpm",
                ],
                workspace: true,
                net: Some(Net::Full),
                ..BASE
            },
            Preset::Rust => Spec {
                about: "cargo: writes to the current directory, temp and ~/.cargo except its binaries and config; full network",
                rw: &[".cargo"],
                ro: &[
                    ".cargo/bin",
                    ".cargo/env",
                    ".cargo/config",
                    ".cargo/config.toml",
                    ".rustup",
                ],
                workspace: true,
                net: Some(Net::Full),
                ..BASE
            },
            Preset::Python => Spec {
                about: "pip, uv, poetry: writes to the current directory, temp and package caches; full network",
                rw: &[
                    ".cache/pip",
                    ".cache/uv",
                    ".cache/pypoetry",
                    "Library/Caches/pip",
                    "Library/Caches/uv",
                    "Library/Caches/pypoetry",
                ],
                ro: &[".pyenv", ".asdf", ".local/bin", ".local/share/uv"],
                workspace: true,
                net: Some(Net::Full),
                ..BASE
            },
            Preset::Readonly => Spec {
                about: "Cancels every write granted by other presets; only --rw paths and a private temp dir stay writable",
                no_preset_writes: true,
                ..BASE
            },
            Preset::Strict => Spec {
                about: "Untrusted code: reads system paths and the current directory only; no preset writes, no network, clean environment, secrets blocked",
                ro: &[".gitconfig", ".config/git"],
                no_preset_writes: true,
                limit_reads: true,
                net: Some(Net::None),
                deny_secrets: true,
                env_clean: true,
                ..BASE
            },
        }
    }
}

/// Readable under `strict`, on top of what Apple's own `system.sb` allows.
pub const SYSTEM_READS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/opt/homebrew",
    "/opt/local",
    "/nix/store",
    "/nix/var/nix/profiles",
    "/run",
    "/Applications",
    "/Library/Developer",
    "/Library/Frameworks",
    "/Library/Preferences",
    "/private/etc",
    "/private/var/db/xcode_select_link",
    "/private/var/run/current-system",
    "/private/var/run/resolv.conf",
    "/private/var/select",
];

pub const KEYCHAINS: &str = "Library/Keychains";

/// Blocked by `--deny-secrets`. Relative to home unless absolute.
pub const SECRETS: &[&str] = &[
    // Keys and password stores
    ".ssh",
    ".gnupg",
    ".password-store",
    ".passage",
    ".age",
    ".config/age",
    ".config/sops",
    ".config/op",
    ".1password",
    "Library/Group Containers/2BUA8C4S2C.com.1password",
    KEYCHAINS,
    // Clouds and infrastructure
    ".aws",
    ".azure",
    ".config/gcloud",
    ".oci",
    ".kube",
    ".infisical",
    ".vault-token",
    ".terraform.d/credentials.tfrc.json",
    ".terraformrc",
    ".databrickscfg",
    ".s3cfg",
    ".boto",
    // Code hosts and package registries
    ".config/gh",
    ".config/hub",
    ".config/glab-cli",
    ".git-credentials",
    ".config/git/credentials",
    ".netrc",
    ".npmrc",
    ".yarnrc.yml",
    ".pypirc",
    ".gem/credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".docker/config.json",
    ".config/containers/auth.json",
    // Databases
    ".pgpass",
    ".my.cnf",
    // Shell history and browser profiles
    ".zsh_history",
    ".bash_history",
    "Library/Cookies",
    "Library/Safari",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Chromium",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Arc",
    "Library/Application Support/Firefox",
    // Container daemons: talking to one is a way out of the sandbox
    "/var/run/docker.sock",
    ".docker/run",
    ".orbstack/run",
    ".colima",
];
