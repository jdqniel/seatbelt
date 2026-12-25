# seatbelt

[![CI](https://github.com/jdqniel/seatbelt/actions/workflows/ci.yml/badge.svg)](https://github.com/jdqniel/seatbelt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Run AI coding agents and untrusted scripts in a native macOS sandbox. One command, no Docker, no VM, no Scheme profiles to write. It generates the profile and hands your command to `/usr/bin/sandbox-exec`.

```sh
cargo install --git https://github.com/jdqniel/seatbelt
```

Requires macOS and Rust 1.85+.

## Quickstart

```sh
# Agent: writes only here, in temp dirs and in its own state; can't read ~/.ssh, ~/.aws...
seatbelt run --preset agent -- claude

# Untrusted script: reads only this directory and the system, no network, clean environment
seatbelt run --preset strict -- ./install.sh

# Build with nothing but loopback
seatbelt run --preset node --net-localhost -- npm test

# See the policy and the SBPL profile without running anything
seatbelt run --preset agent --dry-run -- claude
```

**Claude Code logged in with a subscription** keeps its token in the login keychain, which `agent` blocks. Either pass `ANTHROPIC_API_KEY`, or add `--ro ~/Library/Keychains`. The second lets the agent ask the keychain for other items too.

## Presets

Without a preset, a command can read everything, write only to a private temp dir, and has no network.

| Preset | Writes | Reads | Network | Secrets | Environment |
| --- | --- | --- | --- | --- | --- |
| `agent` | current dir, temp, Claude Code / Codex / OpenCode state | all | full | blocked | inherited |
| `node` | current dir, temp, npm / pnpm / yarn / bun caches | all | full | **readable** | inherited |
| `rust` | current dir, temp, `~/.cargo` except `bin` and config | all | full | **readable** | inherited |
| `python` | current dir, temp, pip / uv / poetry caches | all | full | **readable** | inherited |
| `readonly` | cancels writes from other presets | – | – | – | – |
| `strict` | cancels writes from other presets | current dir, system, granted paths | none | blocked | clean |

Repeat `--preset` to combine them: paths add up and the tightest limit wins, in any order. `--preset agent --preset rust` is an agent that can fill the cargo cache. Explicit flags beat presets.

## Flags

| Flag | Effect |
| --- | --- |
| `--rw PATH` | Read and write |
| `--ro PATH` | Read, never write, even inside an `--rw` path |
| `--deny PATH` | No access; beats everything else |
| `--deny-secrets`, `--allow-secrets` | Block or allow SSH and GPG keys, cloud, registry and Git credentials, keychains, browser profiles, shell history, and the Docker, tmux and SSH agent sockets |
| `--no-net`, `--net-localhost`, `--net` | Nothing, loopback only, or everything |
| `--env-clean`, `--env-keep VAR` | Start from a minimal environment and keep only what you name (`AWS_*` works) |
| `--config PATH`, `--no-config` | Use another config file, or none |

- Between `--rw` and `--ro`, the most specific path wins.
- To open one secret, name it: `--ro ~/.ssh/known_hosts`. A wide `--rw ~` does not open them.
- Paths are not globs. `--deny .env` blocks that one file.

`seatbelt print` (or `compile`) writes the profile to stdout, `seatbelt presets` lists presets, and `seatbelt init` creates a config file. Failures of seatbelt itself exit with 125; otherwise you get the exit code of your command.

## Config

`seatbelt run` reads `./.seatbelt.toml`, or `~/.config/seatbelt/config.toml` if there is none. Flags are added on top.

```toml
presets = ["agent", "rust"]
rw = ["../shared-lib"]            # relative to this file
ro = [".git/hooks"]
deny = [".env"]
net = "localhost"                 # "full", "localhost" or "none"
deny_secrets = true
env_clean = true
env_keep = ["ANTHROPIC_API_KEY"]
```

A sandboxed command cannot modify these files. But **a repo you just cloned can bring its own `.seatbelt.toml`** and loosen the policy. seatbelt prints the file it uses; pass `--no-config` for code you don't trust.

## What it does not protect against

- **`sandbox-exec` is deprecated.** Its man page has said so for years, and the profile language is undocumented. It still ships and works in macOS 27, but Apple could remove it. The tests run against the real thing to notice early.
- **No filtering by domain.** Seatbelt sees addresses, not hostnames, and only tells loopback from the rest. With `--net`, anything readable can be sent anywhere. Filtering domains takes a proxy, which this is not.
- **`--net-localhost` has no DNS**, since lookups can leak data. Even the name `localhost` does not resolve: use `127.0.0.1` or `::1`.
- **Local services are not sandboxed.** With network access, a command can talk to dev servers, databases, or a daemon listening on a socket, and such a service may act on its behalf.
- **Environments of your other processes can be read.** macOS lets a process read the variables of others owned by the same user (`KERN_PROCARGS2`), and no Seatbelt rule stops it. `--env-clean` cleans what the command inherits; a token exported in another running program is still reachable.
- **Written files can run later, outside.** An agent that can write to your repo can edit `.git/hooks`, `package.json` or a `Makefile`; one that can write to `~/.claude` can add hooks there. Review changes, or protect paths with `--ro`.
- **The secrets list is a list.** It knows common locations, not your `.env` or a token in some other file. Except under `strict`, all other files stay readable. Environment variables pass through unless you use `--env-clean`.
- **Not a VM.** A kernel bug is a way out. For malware, use a real VM.

## Things that may break

- Sandboxes don't nest. Tools that start their own (Codex's and Claude Code's built-in ones, `swift build`, Chrome) must have it turned off.
- `ps`, `sudo` and other setuid programs don't start.
- `open`, AppleScript to other apps and `launchctl` are blocked: they would run things outside.
- With secrets blocked, `git push` over SSH and `gh` don't work. For `gh`, set `GH_TOKEN` and point `GH_CONFIG_DIR` to an empty directory.
- `sandbox-exec` is a system binary, so macOS removes `DYLD_*` variables.

To see what was blocked:

```sh
log stream --style compact --predicate 'sender == "Sandbox"'
```

## Development

```sh
make check   # fmt, clippy, unit tests, integration tests against sandbox-exec
```

License: [MIT](LICENSE).
