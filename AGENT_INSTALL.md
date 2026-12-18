# AI Agent Installation & Verification Guide (`agy-manager`)

This file is written for AI coding agents (Antigravity, Claude Code, Codex, etc.) when a user shares `https://github.com/Zhangs-11/agy-manager` and asks to install, upgrade, or verify `agy-manager`.

## Safety Constraints (Read First)

1. **Do not modify** the user's existing `~/.gemini/`, `~/.codex/`, `~/.claude/`, desktop app state, or shell startup files unless the user explicitly asks.
2. **Never read, print, or upload** any token files, OAuth codes, `~/.config/agy-manager/key`, or `~/.local/share/agy-manager/*.enc`.
3. **Do not run** `agy-login`, `sync`, or `remove --yes` without explicit user intent; interactive OAuth authorization and SSH host confirmation must be completed by the user.

## Step 1: Check Prerequisites

Run these read-only checks:

```sh
python3 --version
command -v curl ssh
command -v agy || ls -l "$HOME/.local/bin/agy" 2>/dev/null || true
```

- Requires **Linux or macOS** and **Python >= 3.9**.
- For Antigravity accounts, `agy` should be installed (`https://antigravity.google/docs/install/?tab=cli`). For Codex or Claude accounts, `codex` or `claude` should be on `PATH`.

## Step 2: Install (or Upgrade)

Fresh install of the latest tagged release (`v1.0.0`, with SHA-256 verification):

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --version v1.0.0
```

Or install latest `main`:

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh
```

If an older version of `agy-manager` is already installed, pass `--upgrade` (keeps all saved encrypted accounts and key):

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --upgrade
```

> If `python3 -m venv` fails on Debian/Ubuntu, install `python3-venv` (`sudo apt-get install -y python3-venv`) or install `cryptography>=41` for the user (`python3 -m pip install --user 'cryptography>=41'`), then re-run the install command.

## Step 3: Verify Installation (Read-Only)

```sh
export PATH="$HOME/.local/bin:$PATH"
agy-manager --version
agy-manager --help
agy-list
```

Expected:
- `agy-manager --version` prints `agy-manager 1.0.0` (or newer).
- `agy-manager --help` exits `0` and lists `install`, `uninstall`, `list`, `login`, `save`, `switch`, `status`, `usage`, `run`, `remove`, `deploy`, `sync`.
- `agy-list` exits `0` (lists saved accounts or prints the empty-state hint).

## Step 4: Report Next Commands to the User

Give the user these next steps (do not execute OAuth login on their behalf):

- Save existing default `agy` login: `agy-manager save <alias>`
- Add a new `agy` Google login: `agy-login <alias>`
- Switch & check quota: `agy-switch <alias> && agy-usage`
- Start an isolated session: `agy-run`
- Sync to another trusted SSH server: `agy-manager deploy <ssh-host>` then `agy-manager sync <ssh-host> <alias>`
- Manage Codex / Claude accounts: prefix with `--agent codex` or `--agent claude`, e.g. `agy-manager --agent codex login <alias>`
- Persist `PATH` if needed: add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` or `~/.bashrc`

## Uninstall

```sh
# Keep saved accounts & key
agy-manager uninstall

# Or remove everything including encrypted accounts & key (only if user explicitly confirms)
agy-manager uninstall --purge
```
