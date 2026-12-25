pub mod cli;
pub mod config;
pub mod env;
pub mod paths;
pub mod policy;
pub mod presets;
pub mod sbpl;
mod temp;

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write, stdout};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use clap::ValueEnum;

use cli::PolicyArgs;
use policy::{Access, Context, Net, Policy};
use presets::Preset;

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

pub fn run(cli: cli::Cli) -> Result<()> {
    match cli.command {
        cli::Command::Run {
            policy,
            dry_run,
            command,
        } => {
            let policy = resolve(&policy)?;
            if dry_run {
                let scratch = policy.private_temp.then(temp::scratch_path);
                let profile = sbpl::compile(&policy, scratch.as_deref())?;
                print(&format!("{}\n{profile}", describe(&policy, &command)))
            } else {
                exec(&policy, &command)
            }
        }
        cli::Command::Compile { policy } => print(&sbpl::compile(&resolve(&policy)?, None)?),
        cli::Command::Presets => {
            let list: String = Preset::value_variants()
                .iter()
                .map(|p| format!("{:<9} {}\n", p.name(), p.spec().about))
                .collect();
            print(&list)
        }
        cli::Command::Init { preset, force } => init(preset, force),
    }
}

/// Like `print!`, but a closed pipe (`seatbelt print | head`) is not a panic.
fn print(text: &str) -> Result<()> {
    match stdout().write_all(text.as_bytes()) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.into()),
        _ => Ok(()),
    }
}

fn resolve(args: &PolicyArgs) -> Result<Policy> {
    let home = std::env::home_dir()
        .filter(|home| home.is_absolute())
        .context("cannot find the home directory; set HOME")?;
    let cwd = std::env::current_dir().context("cannot read the current directory")?;

    let config = match &args.config {
        Some(path) => Some(paths::absolute(path, &cwd, &home)),
        None if args.no_config => None,
        None => config::discover(&cwd, &home),
    };
    let from_file = match &config {
        Some(path) => {
            // A project file may come with an untrusted repo, so say it is used.
            eprintln!("seatbelt: using {}", path.display());
            config::load(path, &cwd, &home)?
        }
        None => config::Settings::default(),
    };
    let settings = from_file.merge(args.settings().anchored(&cwd, &home));

    let mut config_files = vec![cwd.join(config::PROJECT_FILE), home.join(config::USER_FILE)];
    config_files.extend(config);
    config_files.dedup();
    let context = Context {
        shared_temp: temp::shared(),
        ttys: attached_ttys(),
        agent_sockets: agent_sockets(),
        config_files,
        home,
        cwd,
    };
    let policy = Policy::new(settings, &context);
    if !policy.env_clean && !policy.env_keep.is_empty() {
        eprintln!("seatbelt: env_keep has no effect without --env-clean");
    }
    Ok(policy)
}

/// Both can act outside the sandbox: one signs with the user's keys, the other
/// types into the user's shells.
fn agent_sockets() -> Vec<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    let mut sockets = vec![PathBuf::from(format!("/tmp/tmux-{uid}"))];
    sockets.extend(std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from));
    // TMUX is "socket,server pid,session".
    if let Ok(tmux) = std::env::var("TMUX") {
        sockets.extend(tmux.split(',').next().map(PathBuf::from));
    }
    sockets.retain(|path| path.is_absolute());
    sockets
}

/// Programs such as Node reopen their terminal by name, which needs a rule of
/// its own even though the inherited descriptors already work.
fn attached_ttys() -> Vec<PathBuf> {
    let names = [
        rustix::termios::ttyname(std::io::stdin(), Vec::new()),
        rustix::termios::ttyname(std::io::stdout(), Vec::new()),
        rustix::termios::ttyname(std::io::stderr(), Vec::new()),
    ];
    let mut ttys: Vec<PathBuf> = names
        .into_iter()
        .flatten()
        .map(|name| OsString::from_vec(name.into_bytes()).into())
        .collect();
    ttys.sort();
    ttys.dedup();
    ttys
}

/// Replace this process with the sandboxed command, so that signals, job
/// control and the exit code need no forwarding.
fn exec(policy: &Policy, command: &[OsString]) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("this only works on macOS, which ships {SANDBOX_EXEC}");
    }
    let scratch = match policy.private_temp {
        true => Some(temp::create_scratch()?),
        false => None,
    };
    let profile = sbpl::compile(policy, scratch.as_deref())?;
    let mut child = Command::new(SANDBOX_EXEC);
    child
        .env_clear()
        .envs(env::filter(
            std::env::vars_os(),
            policy.env_clean,
            &policy.env_keep,
        ))
        .arg("-p")
        .arg(profile)
        .arg("--")
        .args(command);
    if let Some(scratch) = &scratch {
        child.env("TMPDIR", scratch);
    }
    Err(child.exec()).with_context(|| format!("cannot run {SANDBOX_EXEC}"))
}

fn init(mut presets: Vec<Preset>, force: bool) -> Result<()> {
    if presets.is_empty() {
        presets.push(Preset::Agent);
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = match options.open(config::PROJECT_FILE) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            bail!(
                "{} already exists; use --force to replace it",
                config::PROJECT_FILE
            )
        }
        result => result.with_context(|| format!("cannot write {}", config::PROJECT_FILE))?,
    };
    file.write_all(config::template(&presets).as_bytes())?;
    print(&format!("Wrote {}\n", config::PROJECT_FILE))
}

fn describe(policy: &Policy, command: &[OsString]) -> String {
    let words: Vec<_> = command.iter().map(|w| w.to_string_lossy()).collect();
    let presets: Vec<_> = policy.presets.iter().map(|p| p.name()).collect();
    let list = |access: Access| -> Vec<String> {
        policy
            .grants
            .iter()
            .filter(|g| g.access == access)
            .map(|g| {
                let star = if g.at.prefix { "*" } else { "" };
                format!("{}{star}", g.at.target.display())
            })
            .collect()
    };
    let env = if policy.env_clean {
        let mut kept = vec!["minimal".to_string()];
        kept.extend(policy.env_keep.iter().cloned());
        kept.join(" + ")
    } else {
        "inherited".into()
    };
    let rows = [
        ("command", vec![words.join(" ")]),
        ("presets", presets.iter().map(|p| p.to_string()).collect()),
        (
            "read",
            vec![
                if policy.read_all {
                    "everything not denied below"
                } else {
                    "system paths, plus rw and ro below"
                }
                .into(),
            ],
        ),
        ("rw", list(Access::Rw)),
        ("ro", list(Access::Ro)),
        (
            "deny",
            policy
                .deny
                .iter()
                .map(|at| at.target.display().to_string())
                .collect(),
        ),
        (
            "secrets",
            vec![
                if policy.deny_secrets {
                    "blocked"
                } else {
                    "NOT blocked"
                }
                .into(),
            ],
        ),
        (
            "reopened",
            policy
                .reopened
                .iter()
                .map(|g| g.at.target.display().to_string())
                .collect(),
        ),
        (
            "network",
            vec![
                match policy.net {
                    Net::Full => "full",
                    Net::Localhost => "localhost",
                    Net::None => "none",
                }
                .into(),
            ],
        ),
        ("env", vec![env]),
        (
            "temp",
            vec![
                if policy.private_temp {
                    "private"
                } else {
                    "shared"
                }
                .into(),
            ],
        ),
    ];
    let mut out = String::new();
    for (name, values) in rows {
        for (i, value) in values.iter().enumerate() {
            let label = if i == 0 { name } else { "" };
            out.push_str(format!("; {label:<9} {value}").trim_end());
            out.push('\n');
        }
    }
    out
}
