use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::config::Settings;
use crate::policy::Net;
use crate::presets::Preset;

#[derive(Parser)]
#[command(
    version,
    about = "Run AI agents and untrusted scripts in a native macOS sandbox"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run a command inside the sandbox
    Run {
        #[command(flatten)]
        policy: PolicyArgs,
        /// Print the effective policy and SBPL profile without running anything
        #[arg(long)]
        dry_run: bool,
        /// Command to run, usually after `--`
        #[arg(required = true, trailing_var_arg = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Print the generated SBPL profile
    #[command(visible_alias = "print")]
    Compile {
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// List the built-in presets
    Presets,
    /// Write a starter .seatbelt.toml in the current directory
    Init {
        /// Presets to put in the file (default: agent)
        #[arg(long, value_name = "PRESET")]
        preset: Vec<Preset>,
        /// Overwrite an existing file
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args, Default)]
pub struct PolicyArgs {
    /// Built-in preset; repeat to combine
    #[arg(long, value_name = "PRESET")]
    pub preset: Vec<Preset>,
    /// Allow reading and writing PATH (repeatable)
    #[arg(long, value_name = "PATH")]
    pub rw: Vec<PathBuf>,
    /// Allow reading PATH and forbid writing it (repeatable)
    #[arg(long, value_name = "PATH")]
    pub ro: Vec<PathBuf>,
    /// Forbid any access to PATH; beats every other flag (repeatable)
    #[arg(long, value_name = "PATH")]
    pub deny: Vec<PathBuf>,

    /// Block well-known credential files (default with agent and strict)
    #[arg(long, overrides_with = "allow_secrets")]
    pub deny_secrets: bool,
    /// Do not block credential files
    #[arg(long, overrides_with = "deny_secrets")]
    pub allow_secrets: bool,

    /// Block all networking, loopback and unix sockets included
    #[arg(long, group = "network")]
    pub no_net: bool,
    /// Allow loopback only
    #[arg(long, group = "network")]
    pub net_localhost: bool,
    /// Allow all networking
    #[arg(long, group = "network")]
    pub net: bool,

    /// Start from a minimal environment instead of inheriting everything
    #[arg(long)]
    pub env_clean: bool,
    /// Variable to keep with --env-clean; a trailing * matches a prefix (repeatable)
    #[arg(long, value_name = "VAR")]
    pub env_keep: Vec<String>,

    /// Config file (default: ./.seatbelt.toml, then ~/.config/seatbelt/config.toml)
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Ignore config files
    #[arg(long, conflicts_with = "config")]
    pub no_config: bool,
}

impl PolicyArgs {
    pub fn settings(&self) -> Settings {
        let net = if self.no_net {
            Some(Net::None)
        } else if self.net_localhost {
            Some(Net::Localhost)
        } else if self.net {
            Some(Net::Full)
        } else {
            None
        };
        let deny_secrets = match (self.deny_secrets, self.allow_secrets) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        };
        Settings {
            presets: self.preset.clone(),
            rw: self.rw.clone(),
            ro: self.ro.clone(),
            deny: self.deny.clone(),
            deny_secrets,
            net,
            env_clean: self.env_clean.then_some(true),
            env_keep: self.env_keep.clone(),
        }
    }
}
