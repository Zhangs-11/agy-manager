# agy-manager

[中文文档](README.md) · [AI Agent Install Guide](AGENT_INSTALL.md) · [Releases](https://github.com/Zhangs-11/agy-manager/releases)

A terminal-first multi-account manager for **Google Antigravity CLI (`agy`)**, with built-in support for **OpenAI Codex CLI (`codex`)** and **Claude Code (`claude`)**. Works on **Linux** and **macOS** without Cockpit Tools or a desktop environment: save multiple personal logins encrypted with Fernet, switch accounts safely in isolated profile directories, check AGY quotas, and sync individual accounts across SSH servers **without touching your default desktop or CLI login**.

## Features

- **Pure terminal, zero desktop dependency**: Designed for headless Linux servers and macOS terminals.
- **Isolated profiles & Fernet encryption**: Each account alias runs in its own `0700` isolated directory while credentials at rest are encrypted (`0600`) under `~/.local/share/agy-manager/`. Your default `agy`, `codex`, and `claude` setups remain untouched.
- **Cross-server SSH sync**: Authorize once, then `deploy` and `sync` individual accounts over SSH stdin (`BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`) with interactive target confirmation.
- **Quota & status checks**: Verify login health (`status`) and check Antigravity quotas (`agy-usage`) independently.
- **Multi-Agent support**: Defaults to `agy` (`agy-login`, `agy-list`, `agy-switch`, `agy-usage`, `agy-run`), and supports `--agent codex` (Linux & macOS) and `--agent claude` (Linux file-backed `.credentials.json`).

## Installation, Upgrade & Uninstall

Requirements: a dedicated OS user account, Python 3.9+, OpenSSH client (for remote sync), and the target CLI (e.g. [Google Antigravity CLI](https://antigravity.google/docs/install/?tab=cli)). If Python's `cryptography` package is not installed, `install.sh` automatically sets up an isolated venv at `~/.local/share/agy-manager/venv`.

### One-line install (recommended)

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
agy-manager --version
```

Install a pinned GitHub Release with automatic `SHA256SUMS` verification:

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --version v1.0.0
```

### Local install from git or release archive

```sh
git clone https://github.com/Zhangs-11/agy-manager.git
cd agy-manager
sh install.sh
```

### Let an AI Agent install it for you

Send `https://github.com/Zhangs-11/agy-manager` to Claude Code, Codex, or Antigravity and ask it to follow [AGENT_INSTALL.md](AGENT_INSTALL.md).

### Upgrade & Uninstall

```sh
# Upgrade (preserves all encrypted accounts and encryption key)
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --upgrade

# Uninstall launchers & runtime (keeps encrypted accounts & key by default)
agy-manager uninstall
# Or locally: sh uninstall.sh

# Full removal including encrypted accounts and key (irreversible)
agy-manager uninstall --purge
```

## Quick Start (`agy`)

```sh
# Save your existing default agy login as "work"
agy-manager save work

# Or sign in to an additional Google account in an isolated directory
agy-login personal

# List, switch, inspect status & quota, and start an isolated session
agy-list
agy-switch work
agy-manager status
agy-usage
agy-run
agy-run -- -c                 # Resume previous session in this profile
agy-run --account personal    # One-off run with another alias
agy-manager remove personal   # Remove an alias
```

## Sync to Another Server over SSH

Replace `server-b` with your own trusted `~/.ssh/config` host alias (key-based auth + verified host key required):

```sh
# Deploy agy-manager to the remote server (or run the one-line installer on the remote server)
agy-manager deploy server-b
# Upgrade remote installation: agy-manager deploy server-b --upgrade

# Sync one account (verifies remote hostname, user, HOME, and prompts for host confirmation)
agy-manager sync server-b work
```

Then on `server-b`:

```sh
export PATH="$HOME/.local/bin:$PATH"
agy-list
agy-switch work
agy-usage
agy-run
```

If your SSH login `$HOME` differs from the actual directory used by `agy`, pass `--home /absolute/path` to both `deploy` and `sync`.

## Optional AGY desktop sync

Run on a Mac with Cockpit Tools and AGY Desktop connected to a signed-in Linux Remote SSH Hub using file storage and Python 3.9+. Confirm the SSH alias, hostname, username and home directory first. This command uses internal AGY interfaces and checks the running accounts once by default.

```sh
agy-manager desktop-sync server-b --hostname linux-b --user alice --home /home/alice
```

Add `--apply` to change the remote desktop login when idle, restarting the Hub if needed. Add `--watch` to check for selection changes every second, retry after four seconds for the first six failures and every 30 seconds thereafter, and recheck every five minutes. Stop with Ctrl+C. Use only one sync tool. With both flags, every future selected login may be sent over SSH stdin. Only use a trusted, dedicated account authorized for all those logins. Remote AGY files and their `.previous` backups contain plaintext renewable credentials readable by that user and root. A shared unified session marker blocks writes.

Use `--watch --notify` for local macOS progress and completion notifications. Three consecutive failures trigger one notification indicating the pending stage. Successful routine checks stay silent. Add `--subscriptions-only` with `--timer-session` when that session tracks direct and group subscriptions without a three-minute schedule.

Add `--verify-window` to check the email in the SSH window's Settings menu. Use the exact SSH alias shown by AGY. The macOS installer checks for `websockets>=15`. This feature requires AGY's existing local debugging interface, connection log and English or Chinese UI. It does not enable a debugging port. If verification fails, the server login may already have changed.

With `--apply`, a stale window can reload once per selection and window. Detected drafts, attachments, dialogs, terminals and editors block the reload. Save important work first. Detection depends on the AGY version.

`--apply --interrupt` may cancel live work. Adding `--resume` requests continuation in the original sessions using agentapi and may consume quota. Only enable this for trusted sessions. Prompts cannot enforce tool restrictions or guarantee task completion. Optional `--watcher-session UUID` and `--timer-session UUID` track a DingTalk Python watcher and dws subscriptions with a three-minute check respectively. Keep session IDs and the remote `~/.gemini/agy-manager-recovery.json` private.

## Multi-Agent Usage (`codex` & `claude`)

```sh
# OpenAI Codex CLI (uses file-backed CODEX_HOME on Linux & macOS)
agy-manager --agent codex login work
agy-manager --agent codex save work
agy-manager --agent codex list
agy-manager --agent codex switch work
agy-manager --agent codex status
agy-manager --agent codex run -- "summarize this repository"
agy-manager --agent codex sync server-b work

# Claude Code CLI (file-backed CLAUDE_CONFIG_DIR/.credentials.json, primarily Linux)
agy-manager --agent claude login work
agy-manager --agent claude save work
agy-manager --agent claude list
agy-manager --agent claude switch work
agy-manager --agent claude status
agy-manager --agent claude run
agy-manager --agent claude sync server-b work
```

> **Note on Claude Code & macOS**: On Linux servers, Claude Code writes OAuth tokens to `.credentials.json`, enabling full save/switch/SSH sync. On macOS, Claude Code stores OAuth tokens in the macOS Keychain by default rather than `.credentials.json`.

## CLI Vault Security Model

- Encrypted credentials live in `~/.local/share/agy-manager/` (`0600`) and the Fernet key lives in `~/.config/agy-manager/key` (`0600`), both inside `0700` user-owned directories.
- Plaintext token files are materialized only for the lifetime of an active session, updated if refreshed, and unlinked on clean exit. On abnormal termination, leftover files are preserved and reported rather than silently overwritten.
- Never use this tool under a shared OS user account, and never share `~/.local/share/agy-manager/`, `~/.config/agy-manager/key`, or OAuth codes.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
