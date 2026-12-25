//! Runs the real binary against the real `/usr/bin/sandbox-exec`.
//!
//! Every denial is paired with a check that the same command works when it is
//! allowed: otherwise a sandbox that breaks everything would pass.
#![cfg(target_os = "macos")]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

/// A throwaway home with a project inside. It lives under `target/` because the
/// presets make the system temp directories writable.
struct Machine {
    _dir: TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Machine {
    fn new() -> Self {
        let dir = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        let work = home.join("work");
        fs::create_dir(&work).unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id"), "SECRET").unwrap();
        fs::write(home.join("outside"), "original").unwrap();
        Machine {
            _dir: dir,
            home,
            work,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_seatbelt"));
        command
            .args(args)
            .current_dir(&self.work)
            .env("HOME", &self.home)
            .env_remove("SSH_AUTH_SOCK");
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Run a shell script under `flags`.
    fn sh(&self, flags: &[&str], script: &str) -> Output {
        let args = [&["run"], flags, &["--", "/bin/sh", "-c", script]].concat();
        self.output(&args)
    }

    #[track_caller]
    fn allowed(&self, flags: &[&str], script: &str) -> String {
        let output = self.sh(flags, script);
        assert!(output.status.success(), "{script}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    #[track_caller]
    fn denied(&self, flags: &[&str], script: &str) {
        let output = self.sh(flags, script);
        assert!(!output.status.success(), "{script}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not permitted") || stderr.contains("ermission denied"),
            "{script} failed for another reason: {output:?}"
        );
    }
}

#[test]
fn writes_only_inside_rw() {
    let m = Machine::new();
    m.allowed(&["--rw", "."], "echo hi > file && mkdir d && mv file d/");
    assert_eq!(fs::read_to_string(m.work.join("d/file")).unwrap(), "hi\n");
    m.denied(&["--rw", "."], "echo pwned > ../outside");
    m.denied(&["--rw", "."], "rm ../outside");
    m.denied(&[], "echo hi > file");
    assert_eq!(
        fs::read_to_string(m.home.join("outside")).unwrap(),
        "original"
    );
}

#[test]
fn symlinks_do_not_change_what_is_granted() {
    let m = Machine::new();
    symlink(m.home.join("outside"), m.work.join("way-out")).unwrap();
    m.denied(&["--rw", "."], "echo pwned > way-out");

    // Granting a link grants its target, and /tmp is itself a link.
    symlink(&m.work, m.home.join("alias")).unwrap();
    m.allowed(&["--rw", "../alias"], "echo hi > through-link");
    let tmp = TempDir::new_in("/tmp").unwrap();
    let dir = tmp.path().to_str().unwrap();
    m.allowed(&["--rw", dir], &format!("echo hi > {dir}/file"));
    m.denied(&[], &format!("echo hi > {dir}/file"));
}

#[test]
fn rw_accepts_a_path_that_does_not_exist_yet() {
    let m = Machine::new();
    m.allowed(&["--rw", "new"], "mkdir new && echo hi > new/file");
}

#[test]
fn deny_beats_rw_and_cannot_be_moved_around() {
    let m = Machine::new();
    fs::create_dir(m.work.join("a")).unwrap();
    fs::write(m.work.join("a/secret"), "SECRET").unwrap();
    let flags = ["--rw", ".", "--deny", "a/secret"];
    assert_eq!(m.allowed(&["--rw", "."], "cat a/secret"), "SECRET");
    m.denied(&flags, "cat a/secret");
    m.denied(&flags, "echo x > a/secret");
    m.denied(&flags, "mv a/secret b");
    m.denied(&flags, "ln a/secret b");
    m.denied(&flags, "mv a b");
    m.denied(&flags, "cat /System/Volumes/Data$PWD/a/secret");
    m.allowed(&flags, "echo hi > a/public");
}

#[test]
fn deny_holds_for_awkward_names() {
    let m = Machine::new();
    for name in [r#"quo"te"#, r"back\slash", "spa ce", "ñandú", "new\nline"] {
        fs::write(m.work.join(name), "SECRET").unwrap();
        let args = |flag| ["run", flag, name, "--", "/bin/cat", name];
        assert!(m.output(&args("--ro")).status.success(), "{name}");
        assert!(!m.output(&args("--deny")).status.success(), "{name}");
    }
}

#[test]
fn ro_inside_rw_is_read_only() {
    let m = Machine::new();
    fs::create_dir(m.work.join("hooks")).unwrap();
    fs::write(m.work.join("hooks/pre"), "ok").unwrap();
    let flags = ["--preset", "agent", "--ro", "hooks"];
    assert_eq!(m.allowed(&flags, "cat hooks/pre"), "ok");
    m.denied(&flags, "echo x > hooks/pre");
    m.denied(&flags, "mv hooks other");
}

#[test]
fn agent_blocks_secrets_unless_reopened() {
    let m = Machine::new();
    let agent = ["--preset", "agent"];
    m.allowed(&agent, "echo hi > file && cat ../outside && mktemp");
    m.denied(&agent, "cat ~/.ssh/id");
    m.denied(&agent, "echo x > ../outside");
    m.denied(&["--preset", "agent", "--rw", "~"], "cat ~/.ssh/id");
    for flags in [
        ["--preset", "agent", "--allow-secrets"].as_slice(),
        &["--preset", "agent", "--ro", "~/.ssh/id"],
        &["--preset", "node"],
    ] {
        assert_eq!(m.allowed(flags, "cat ~/.ssh/id"), "SECRET");
    }
    m.denied(&["--preset", "node", "--deny-secrets"], "cat ~/.ssh/id");
}

#[test]
fn strict_reads_only_the_project_and_the_system() {
    let m = Machine::new();
    fs::write(m.work.join("input"), "data").unwrap();
    let strict = ["--preset", "strict"];
    assert_eq!(m.allowed(&strict, "cat input"), "data");
    m.denied(&strict, "cat ../outside");
    m.denied(&strict, "ls ..");
    m.denied(&strict, "cat /System/Volumes/Data$PWD/../outside");
    m.denied(&strict, "echo x > input");
    m.allowed(
        &["--preset", "strict", "--ro", "../outside"],
        "cat ../outside",
    );
}

#[test]
fn readonly_still_has_a_private_temp_dir() {
    let m = Machine::new();
    let flags = ["--preset", "agent", "--preset", "readonly"];
    m.denied(&flags, "echo x > file");
    let dir = m.allowed(&flags, "echo hi > \"$TMPDIR/x\" && echo $TMPDIR");
    assert!(dir.contains("/seatbelt."), "{dir}");
    fs::remove_dir_all(dir.trim()).unwrap();
}

/// Connects with Bash's /dev/tcp, so nothing has to be installed.
fn connect(port: u16) -> String {
    format!("/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'")
}

/// An address of this machine other than loopback, to test non-local traffic
/// without depending on the internet.
fn external_ip() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}

#[test]
fn network_modes() {
    let m = Machine::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let script = connect(listener.local_addr().unwrap().port());
    m.allowed(&["--net"], &script);
    m.allowed(&["--net-localhost"], &script);
    m.allowed(&["--preset", "agent"], &script);
    m.denied(&["--no-net"], &script);
    m.denied(&["--preset", "agent", "--no-net"], &script);
    // Without a preset there is no network.
    m.denied(&[], &script);
}

#[test]
fn localhost_mode_blocks_everything_else() {
    // UDP connect sends no packet, but Seatbelt still has to approve it.
    let script = "/bin/bash -c 'exec 3<>/dev/udp/192.0.2.1/9'";
    if external_ip().is_none() {
        eprintln!("skipped: this machine has no route to other hosts");
        return;
    }
    let m = Machine::new();
    m.allowed(&["--net"], script);
    m.denied(&["--net-localhost"], script);
    m.denied(&["--no-net"], script);
}

#[test]
fn localhost_mode_can_listen() {
    let m = Machine::new();
    let start = |flag: &str| {
        m.command(&["run", flag, "--", "/usr/bin/nc", "-l", "127.0.0.1", "0"])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut blocked = start("--no-net");
    assert!(!blocked.wait().unwrap().success());

    let mut listening = start("--net-localhost");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let exited = listening.try_wait().unwrap();
    let _ = listening.kill();
    listening.wait().unwrap();
    assert_eq!(exited, None, "nc could not listen");
}

#[test]
fn unix_sockets_follow_the_paths() {
    let m = Machine::new();
    // Socket paths are limited to 104 bytes, too short for target/.
    let dir = TempDir::new_in("/tmp").unwrap();
    let path = dir.path().join("s");
    let _listener = UnixListener::bind(&path).unwrap();
    let (dir, path) = (dir.path().to_str().unwrap(), path.to_str().unwrap());
    let script = format!("/usr/bin/nc -U {path} < /dev/null");
    let connects = |flags: &[&str]| {
        let args = [&["run"], flags, &["--", "/bin/sh", "-c", &script]].concat();
        let mut child = m.command(&args).stderr(Stdio::piped()).spawn().unwrap();
        // nc stays connected until the listener goes away, so a denial is the
        // only thing that ends it early.
        for _ in 0..20 {
            if let Some(status) = child.try_wait().unwrap() {
                return status.success();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        true
    };
    assert!(connects(&["--net"]));
    assert!(connects(&["--net-localhost", "--rw", dir]));
    assert!(!connects(&["--net-localhost"]));
    assert!(!connects(&["--net", "--deny", dir]));
    assert!(!connects(&["--no-net", "--rw", dir]));
}

#[test]
fn env_clean_strips_what_is_not_kept() {
    let m = Machine::new();
    let env = |flags: &[&str]| {
        let args = [&["run"], flags, &["--", "/usr/bin/env"]].concat();
        let output = m
            .command(&args)
            .env("MY_TOKEN", "t")
            .env("ANTHROPIC_API_KEY", "k")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(env(&[]).contains("MY_TOKEN=t"));
    for flags in [["--env-clean"].as_slice(), &["--preset", "strict"]] {
        let text = env(&[flags, &["--env-keep", "ANTHROPIC_API_KEY"]].concat());
        assert!(!text.contains("MY_TOKEN"), "{text}");
        assert!(text.contains("ANTHROPIC_API_KEY=k"), "{text}");
        assert!(text.contains("PATH=") && text.contains("HOME="), "{text}");
    }
    assert!(!env(&["--env-clean"]).contains("ANTHROPIC_API_KEY"));
}

#[test]
fn cannot_ask_other_processes_to_do_the_work() {
    let m = Machine::new();
    let marker = m.home.join("escaped");
    let app = m.work.join("run.command");
    fs::write(&app, "#!/bin/sh\n").unwrap();
    // The app is only passed to `open`, which must be refused.
    let open = m.sh(&["--preset", "agent"], "/usr/bin/open -g run.command");
    assert!(!open.status.success(), "{open:?}");
    let submit = format!(
        "/bin/launchctl submit -l dev.seatbelt.test -- /usr/bin/touch {}",
        marker.display()
    );
    let output = m.sh(&["--preset", "agent"], &submit);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = Command::new("/bin/launchctl")
        .args(["remove", "dev.seatbelt.test"])
        .output();
    assert!(!marker.exists(), "{output:?}");
}

#[test]
fn everyday_tools_work() {
    let m = Machine::new();
    fs::write(m.home.join(".gitconfig"), "[user]\nname=a\nemail=a@b.c\n").unwrap();
    let agent = ["--preset", "agent"];
    m.allowed(
        &agent,
        "git init -q . && echo x > f && git add f && git commit -qm x && git status",
    );
    m.allowed(&["--preset", "strict"], "git log --oneline");
    m.allowed(&agent, "cat <<X | sort > sorted\nb\na\nX");
    let python = "python3 -c 'import multiprocessing, ssl, subprocess, tempfile; \
        multiprocessing.Lock(); tempfile.TemporaryFile(); subprocess.check_call([\"true\"])'";
    m.allowed(&["--preset", "python"], python);
    m.allowed(&["--preset", "strict"], python);
    m.allowed(&["--preset", "strict"], "/usr/bin/xcrun --find clang");
    for tool in ["node", "bun"] {
        if on_path(tool) {
            m.allowed(
                &["--preset", "node"],
                &format!(
                    "{tool} -e 'require(\"fs\").writeFileSync(\"out\", String(require(\"os\").cpus().length))'"
                ),
            );
        }
    }
}

fn on_path(tool: &str) -> bool {
    std::env::split_paths(&std::env::var_os("PATH").unwrap()).any(|dir| dir.join(tool).is_file())
}

#[test]
fn cargo_builds_offline_under_the_rust_preset() {
    let m = Machine::new();
    fs::create_dir(m.work.join("src")).unwrap();
    fs::write(m.work.join("src/main.rs"), "fn main() {}").unwrap();
    fs::write(
        m.work.join("Cargo.toml"),
        "[package]\nname = 'x'\nversion = '0.1.0'\nedition = '2024'\n[workspace]\n",
    )
    .unwrap();
    // rustup looks for its toolchains in the real home.
    let mut build = m.command(&[
        "run",
        "--preset",
        "rust",
        "--no-net",
        "--",
        "cargo",
        "run",
        "--offline",
    ]);
    if let Some(home) = std::env::home_dir() {
        build.env("RUSTUP_HOME", home.join(".rustup"));
    }
    let output = build
        .env_remove("CARGO_HOME")
        // Empty overrides a developer's sccache, which cannot run without network.
        .env("RUSTC_WRAPPER", "")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn config_is_loaded_merged_and_protected() {
    let m = Machine::new();
    fs::write(
        m.work.join(".seatbelt.toml"),
        "rw = ['.']\ndeny = ['private']\nenv_clean = true\n",
    )
    .unwrap();
    fs::write(m.work.join("private"), "SECRET").unwrap();
    m.allowed(&[], "echo hi > file");
    m.denied(&[], "cat private");
    m.denied(&[], "echo 'rw = [\"/\"]' > .seatbelt.toml");
    m.denied(&[], "rm .seatbelt.toml");
    m.allowed(&["--no-config"], "cat private");
    m.denied(&["--no-config"], "echo hi > file");

    // An explicit file elsewhere, with paths relative to that file.
    fs::write(m.home.join("other.toml"), "rw = ['work/out']").unwrap();
    m.allowed(&["--config", "../other.toml"], "mkdir out");

    fs::write(m.work.join(".seatbelt.toml"), "denny = ['private']").unwrap();
    let output = m.sh(&[], "true");
    assert_eq!(output.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&output.stderr).contains("denny"));
}

#[test]
fn dry_run_and_print_do_not_execute() {
    let m = Machine::new();
    let text = m.allowed(&["--rw", ".", "--dry-run"], "touch ran");
    assert!(!m.work.join("ran").exists());
    assert!(text.contains("; network   none") && text.contains("(deny default)"));

    // The printed profile is usable with sandbox-exec directly.
    for command in ["print", "compile"] {
        let output = m.output(&[command, "--rw", "."]);
        let status = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(String::from_utf8(output.stdout).unwrap())
            .arg("/usr/bin/true")
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[test]
fn every_preset_compiles_and_is_listed() {
    let m = Machine::new();
    let list = String::from_utf8(m.output(&["presets"]).stdout).unwrap();
    for preset in ["agent", "node", "rust", "python", "readonly", "strict"] {
        assert!(list.contains(preset));
        m.allowed(&["--preset", preset], "true");
    }
}

#[test]
fn init_writes_a_working_config_once() {
    let m = Machine::new();
    assert!(m.output(&["init", "--preset", "agent"]).status.success());
    m.allowed(&[], "echo hi > file");
    assert_eq!(m.output(&["init"]).status.code(), Some(125));
    assert!(m.output(&["init", "--force"]).status.success());
}

#[test]
fn exit_code_and_stdio_pass_through() {
    let m = Machine::new();
    assert_eq!(m.sh(&[], "exit 7").status.code(), Some(7));
    let mut child = m
        .command(&["run", "--", "/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdin.write_all(b"ping\n").unwrap();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, "ping\n");
    drop(stdin);
    stdout.read_to_string(&mut line).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(Path::new("/usr/bin/sandbox-exec").exists());
}
