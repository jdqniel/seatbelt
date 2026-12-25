use std::fmt::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::policy::{Access, Grant, Location, Net, Policy};
use crate::presets::SYSTEM_READS;

/// Needed by ordinary command-line programs whatever the policy says.
///
/// `system.sb` is Apple's own base (dyld, shared cache, system frameworks,
/// logging) and moves with each macOS release. Everything not listed stays
/// denied, notably `lsopen`, `appleevent-send` and `job-creation`: with those a
/// program could ask an app outside the sandbox to run something for it.
const BASE: &str = r#"(version 1)
(deny default)
(import "system.sb")

(allow process-fork process-exec*)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow ipc-posix-sem ipc-posix-shm*)
(allow iokit-open (iokit-registry-entry-class "RootDomainUserClient"))
(allow mach-lookup
  (global-name "com.apple.FSEvents")
  (global-name "com.apple.PowerManagement.control")
  (global-name "com.apple.SystemConfiguration.configd")
  (global-name "com.apple.system.opendirectoryd.api"))
"#;

/// After the path grants, so that a read-only `/` does not break `/dev/null`.
const DEVICES: &str = r#"
; devices and terminals
(allow file-read* (subpath "/dev"))
(allow file-read* file-write* file-ioctl
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/tty")
  (literal "/dev/ptmx")
  (subpath "/dev/fd"))
(allow pseudo-tty)
(allow file-read* file-write* file-ioctl
  (require-all (regex #"^/dev/ttys[0-9]+$") (extension "com.apple.sandbox.pty")))
"#;

/// TIOCSTI types into the terminal, so the parent shell would run it once the
/// sandbox exits.
const NO_KEYSTROKE_INJECTION: &str = "(deny file-ioctl (ioctl-command TIOCSTI))\n";

const NET_FULL: &str = r#"
; network: everything
(allow network*)
(allow system-socket)
(allow mach-lookup
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
  (global-name "com.apple.dnssd.service")
  (global-name "com.apple.networkd"))
"#;

/// `securityd` decrypts keychain items for its callers.
const KEYCHAIN: &str = r#"
; keychain
(allow mach-lookup
  (global-name "com.apple.SecurityServer")
  (global-name "com.apple.securityd.xpc"))
"#;

const NET_LOCALHOST: &str = r#"
; network: loopback, plus unix sockets inside writable paths
(allow network-bind network-inbound (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
"#;

/// Compile a policy. Seatbelt applies the last rule that matches, so the order
/// of the sections is what makes the denials hold.
pub fn compile(policy: &Policy, scratch: Option<&Path>) -> Result<String> {
    let mut out = String::from(BASE);

    if policy.read_all {
        out.push_str("\n; reads: everything\n(allow file-read* user-preference-read)\n");
    } else {
        out.push_str("\n; reads: system paths and grants\n");
        let system: Vec<Location> = SYSTEM_READS
            .iter()
            .map(|path| Location::new(Path::new(path)))
            .collect();
        rule(
            &mut out,
            "allow file-read*",
            system.iter().flat_map(filters),
        )?;
        // Resolving a path needs metadata of every directory above it.
        let mut parents: Vec<PathBuf> = system
            .iter()
            .chain(policy.grants.iter().map(|g| &g.at))
            .flat_map(Location::paths)
            .chain(scratch)
            .flat_map(|path| path.ancestors().skip(1))
            .map(Path::to_path_buf)
            .collect();
        parents.sort();
        parents.dedup();
        rule(&mut out, "allow file-read-metadata", literals(&parents))?;
    }

    if !policy.grants.is_empty() {
        out.push_str("\n; paths, from least to most specific\n");
        for item in &policy.grants {
            grant(&mut out, item, policy.net)?;
        }
    }

    out.push_str(DEVICES);
    if !policy.ttys.is_empty() {
        rule(
            &mut out,
            "allow file-read* file-write* file-ioctl",
            literals(&policy.ttys),
        )?;
    }
    out.push_str(NO_KEYSTROKE_INJECTION);

    match policy.net {
        Net::Full => out.push_str(NET_FULL),
        Net::Localhost => out.push_str(NET_LOCALHOST),
        Net::None => out.push_str("\n; network: none\n"),
    }

    if policy.keychain {
        out.push_str(KEYCHAIN);
    }

    if let Some(scratch) = scratch {
        out.push_str("\n; private temp dir\n");
        let scratch = Grant {
            at: Location::new(scratch),
            access: Access::Rw,
            explicit: false,
        };
        grant(&mut out, &scratch, policy.net)?;
    }

    // Denials from here on. Nothing below may allow anything except the paths
    // the user reopened by name.
    if !policy.secrets.is_empty() {
        out.push_str("\n; secrets\n");
        rule(&mut out, DENY_ALL, policy.secrets.iter().flat_map(filters))?;
        for item in &policy.reopened {
            grant(&mut out, item, policy.net)?;
        }
        if policy.net == Net::Full && !policy.reopened.is_empty() {
            let reopened = policy.reopened.iter().flat_map(|g| filters(&g.at));
            rule(&mut out, "allow network-outbound", reopened)?;
        }
    }
    if !policy.deny.is_empty() {
        out.push_str("\n; --deny\n");
        rule(&mut out, DENY_ALL, policy.deny.iter().flat_map(filters))?;
    }
    if !policy.protected.is_empty() {
        out.push_str("\n; seatbelt's own config\n");
        let protected = policy.protected.iter().flat_map(filters);
        rule(&mut out, "deny file-write*", protected)?;
    }
    let pinned = policy.pinned();
    if !pinned.is_empty() {
        out.push_str("\n; parents of protected paths cannot be moved away\n");
        rule(&mut out, "deny file-write-unlink", literals(&pinned))?;
    }
    Ok(out)
}

const DENY_ALL: &str = "deny file-read* file-write* process-exec* network-outbound";

fn grant(out: &mut String, grant: &Grant, net: Net) -> Result<()> {
    match grant.access {
        Access::Rw => {
            rule(out, "allow file-read* file-write*", filters(&grant.at))?;
            if net == Net::Localhost {
                rule(
                    out,
                    "allow network-bind network-outbound",
                    filters(&grant.at),
                )?;
            }
        }
        Access::Ro => {
            rule(out, "allow file-read*", filters(&grant.at))?;
            rule(out, "deny file-write*", filters(&grant.at))?;
        }
    }
    Ok(())
}

fn rule(
    out: &mut String,
    action: &str,
    filters: impl IntoIterator<Item = Result<String>>,
) -> Result<()> {
    write!(out, "({action}")?;
    for filter in filters {
        write!(out, "\n  {}", filter?)?;
    }
    out.push_str(")\n");
    Ok(())
}

fn filters(at: &Location) -> impl Iterator<Item = Result<String>> {
    let kind = if at.prefix { "prefix" } else { "subpath" };
    at.paths()
        .map(move |path| Ok(format!("({kind} {})", quote(path)?)))
}

fn literals(paths: &[PathBuf]) -> impl Iterator<Item = Result<String>> {
    paths
        .iter()
        .map(|path| Ok(format!("(literal {})", quote(path)?)))
}

/// A Scheme string literal. Only `"` and `\` are special in SBPL.
fn quote(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))?;
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::policy::Context as Machine;
    use crate::presets::Preset;

    fn profile(settings: Settings) -> String {
        let machine = Machine {
            home: "/h".into(),
            cwd: "/h/app".into(),
            config_files: vec!["/h/app/.seatbelt.toml".into()],
            ..Machine::default()
        };
        compile(&Policy::new(settings, &machine), None).unwrap()
    }

    fn position(text: &str, needle: &str) -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle:?} not in:\n{text}"))
    }

    #[test]
    fn quotes_cannot_break_out_of_the_string() {
        assert_eq!(quote(Path::new(r#"/a "b"\c"#)).unwrap(), r#""/a \"b\"\\c""#);
        let text = profile(Settings {
            rw: vec![r#"/x")) (allow default) (""#.into()],
            ..Settings::default()
        });
        assert!(text.contains(r#"(subpath "/x\")) (allow default) (\"")"#));
    }

    #[test]
    fn rejects_paths_that_are_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/a\xff"));
        assert!(quote(path).is_err());
    }

    #[test]
    fn denials_come_after_every_allow() {
        let text = profile(Settings {
            presets: vec![Preset::Agent],
            rw: vec!["/h".into()],
            deny: vec!["/h/app/.env".into()],
            ..Settings::default()
        });
        let last_allow = text.rfind("(allow").unwrap();
        let secrets = position(&text, r#"(subpath "/h/.ssh")"#);
        let deny = position(&text, r#"(subpath "/h/app/.env")"#);
        assert!(last_allow < secrets && secrets < deny);
        assert!(deny < position(&text, r#"(literal "/h/app")"#));
    }

    #[test]
    fn deny_beats_a_reopened_secret() {
        let text = profile(Settings {
            presets: vec![Preset::Agent],
            ro: vec!["/h/.ssh/config".into()],
            deny: vec!["/h/.ssh/config".into()],
            ..Settings::default()
        });
        let path = r#"(subpath "/h/.ssh/config")"#;
        let last = text.rfind(path).unwrap();
        assert!(text[..last].ends_with(&format!("({DENY_ALL}\n  ")));
    }

    #[test]
    fn network_rules_follow_the_mode() {
        let with = |net| {
            profile(Settings {
                net: Some(net),
                ..Settings::default()
            })
        };
        assert!(with(Net::Full).contains("(allow network*)"));
        assert!(with(Net::Localhost).contains(r#"(remote ip "localhost:*")"#));
        assert!(!with(Net::Localhost).contains("(allow network*)"));
        assert!(!with(Net::None).contains("(allow network"));
    }

    #[test]
    fn strict_does_not_open_all_reads() {
        let text = profile(Settings {
            presets: vec![Preset::Strict],
            ..Settings::default()
        });
        assert!(!text.contains("(allow file-read* user-preference-read)"));
        assert!(text.contains(r#"(literal "/h")"#));
    }
}
