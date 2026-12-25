# seatbelt

[![CI](https://github.com/jdqniel/seatbelt/actions/workflows/ci.yml/badge.svg)](https://github.com/jdqniel/seatbelt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`seatbelt` runs AI coding agents and untrusted scripts inside a native macOS sandbox without Docker, VMs, or hand-written Scheme profiles. It generates a Seatbelt policy from flags or a TOML file and executes your command through `/usr/bin/sandbox-exec`.

## Install

Requires macOS and Rust 1.85 or newer.

```sh
cargo install --git https://github.com/jdqniel/seatbelt
```

## Quickstart

```sh
# Run an agent that can write only to this repo, temp dirs, and its own state,
# while blocking ~/.ssh, ~/.aws, keychains, and other secrets.
seatbelt run --preset agent -- claude

# Run an untrusted script with read-only access to this repo, no network, and a clean env.
seatbelt run --preset strict -- ./install.sh

# Run a build with loopback network access only.
seatbelt run --preset node --net-localhost -- npm test

# Inspect the resolved policy and generated SBPL profile without running anything.
seatbelt run --preset agent --dry-run -- claude
```

If you log into Claude Code with a subscription, it stores its token in the macOS login keychain. The `agent` preset blocks keychains by default, so Claude will appear logged out. You can either pass `ANTHROPIC_API_KEY` or add `--ro ~/Library/Keychains`, keeping in mind that opening the keychain exposes other items stored there as well.

## Presets

Without a preset, `seatbelt` allows reads everywhere, restricts writes to a private temporary directory, and disables all network access.

| Preset | Writes | Reads | Network | Secrets | Environment |
| --- | --- | --- | --- | --- | --- |
| `agent` | Current dir, temp, and Claude Code, Codex, and OpenCode state | All paths | Full | Blocked | Inherited |
| `node` | Current dir, temp, and npm, pnpm, yarn, and bun caches | All paths | Full | Readable | Inherited |
| `rust` | Current dir, temp, and `~/.cargo` (excluding `bin` and config) | All paths | Full | Readable | Inherited |
| `python` | Current dir, temp, and pip, uv, and poetry caches | All paths | Full | Readable | Inherited |
| `readonly` | Removes write access granted by other presets | Unchanged | Unchanged | Unchanged | Unchanged |
| `strict` | Removes write access granted by other presets | Current dir, system, and granted paths | None | Blocked | Clean |

You can repeat `--preset` to combine presets in any order. Allowed paths add up, and the strictest restriction wins. For example, `--preset agent --preset rust` gives an agent access to the Cargo cache while keeping secrets blocked. Explicit CLI flags always override presets.

## Flags and subcommands

| Flag | Effect |
| --- | --- |
| `--rw PATH` | Allow read and write access to a path. |
| `--ro PATH` | Allow read-only access, even inside a parent `--rw` path. |
| `--deny PATH` | Block all access. Overrides every allow rule. |
| `--deny-secrets`, `--allow-secrets` | Block or allow SSH and GPG keys, cloud and Git credentials, keychains, browser profiles, shell history, and Docker, tmux, and SSH agent sockets. |
| `--no-net`, `--net-localhost`, `--net` | Disable networking, allow loopback only, or allow full network access. |
| `--env-clean`, `--env-keep VAR` | Start from a minimal environment and keep only listed variables (`AWS_*` patterns work). |
| `--config PATH`, `--no-config` | Load a specific config file, or ignore config files completely. |

A few rules govern how paths interact:

- Between `--rw` and `--ro`, the more specific path wins.
- To allow a single protected file, name it explicitly, such as `--ro ~/.ssh/known_hosts`. A broad `--rw ~` does not unblock secrets.
- Paths are literal, not globs. Passing `--deny .env` blocks only that file.

Other subcommands include `seatbelt print` (or `compile`) to write the SBPL profile to stdout, `seatbelt presets` to list built-in presets, and `seatbelt init` to create a starter config file. Errors in `seatbelt` itself exit with code 125. Otherwise, `seatbelt` returns the exit code of your command.

## Configuration

`seatbelt run` looks for `./.seatbelt.toml` first, then `~/.config/seatbelt/config.toml`. CLI flags layer on top of the file.

```toml
presets = ["agent", "rust"]
rw = ["../shared-lib"]            # relative to this file
ro = [".git/hooks"]
deny = [".env"]
net = "localhost"                 # "full", "localhost", or "none"
deny_secrets = true
env_clean = true
env_keep = ["ANTHROPIC_API_KEY"]
```

A sandboxed command cannot edit these config files. However, a repository you just cloned can ship its own `.seatbelt.toml` that loosens permissions. `seatbelt` prints the config path it loads on every run, and you can pass `--no-config` when running untrusted repositories.

## Limits

- **`sandbox-exec` is deprecated.** Apple has marked it deprecated for years and does not document the SBPL profile language. It still works on macOS 27, and the integration tests run against the real binary to catch breakages early.
- **No domain filtering.** Seatbelt inspects IP addresses rather than hostnames, so it can only separate loopback from external traffic. With `--net`, a process can send any file it can read to any host. Filtering by domain requires a proxy.
- **No DNS under `--net-localhost`.** DNS lookups can leak data, so `--net-localhost` blocks them. Even the hostname `localhost` will not resolve; use `127.0.0.1` or `::1` instead.
- **Local services run outside the sandbox.** If a sandboxed command can reach a local dev server, database, or daemon socket, that service can still act with your full user permissions.
- **Other processes' environments remain readable.** macOS allows any process to read the environment variables of other processes owned by the same user (`KERN_PROCARGS2`), and no Seatbelt rule prevents this. `--env-clean` only cleans variables inherited by the sandboxed command.
- **Files written inside the repo can execute later.** An agent with write access can edit `.git/hooks`, `package.json`, or a `Makefile`. One with write access to `~/.claude` can add hooks there. Review diffs before running commands outside the sandbox, or lock sensitive paths with `--ro`.
- **The secrets list is finite.** It covers common credential paths, not a custom `.env` file in your project. Outside `strict`, other files remain readable, and environment variables pass through unless you enable `--env-clean`.
- **This is not a VM.** A macOS kernel bug could escape the sandbox. Use a full virtual machine for hostile malware.

## Known issues

- Sandboxes do not nest. Turn off built-in sandboxes in tools like Claude Code, Codex, `swift build`, or Chrome when running them inside `seatbelt`.
- Setuid binaries such as `ps` and `sudo` fail to start inside a sandbox.
- `seatbelt` blocks `open`, AppleScript calls to other apps, and `launchctl` so a sandboxed process cannot launch commands outside the sandbox.
- Blocking secrets breaks SSH `git push` and `gh`. To use `gh`, pass `GH_TOKEN` and point `GH_CONFIG_DIR` to an empty directory.
- Because `/usr/bin/sandbox-exec` is a system binary, macOS strips `DYLD_*` variables at startup.

To watch sandbox denials live in another terminal:

```sh
log stream --style compact --predicate 'sender == "Sandbox"'
```

## Development

```sh
make check   # runs fmt, clippy, unit tests, and integration tests against sandbox-exec
```

License: [MIT](LICENSE).
