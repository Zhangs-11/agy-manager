#!/usr/bin/env python3
"""agy-manager: Terminal multi-account manager for Antigravity CLI (agy), Codex, and Claude Code."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

__version__ = "1.0.0"

SUPPORTED_AGENTS = ("agy", "codex", "claude")
AGY_TOKEN = Path(".gemini/antigravity-cli/antigravity-oauth-token")
CODEX_TOKEN = Path("auth.json")
CLAUDE_TOKEN = Path(".credentials.json")
MAX_RECEIVE_BYTES = 65536
LAUNCHER_HEADER = b"#!/bin/sh\n# agy-manager v1\n"
ALIASES = {
    "agy-login": "login",
    "agy-list": "list",
    "agy-switch": "switch",
    "agy-usage": "usage",
    "agy-run": "run",
}


def _home() -> Path:
    return Path.home()


def _base() -> Path:
    return _home() / ".local/share/agy-manager"


def _bin_dir() -> Path:
    return _home() / ".local/bin"


def _key_file() -> Path:
    return _home() / ".config/agy-manager/key"


def _program_file() -> Path:
    return _base() / "manager.py"


def _agent_root(agent: str) -> Path:
    if agent == "agy":
        return _base()
    return _base() / "agents" / agent


def _active_file(agent: str) -> Path:
    return _agent_root(agent) / "selected"


def _profiles_dir(agent: str) -> Path:
    return _agent_root(agent) / "profiles"


def require(condition, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def private(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not (info.st_mode & 0o077),
        f"需要本人独占的目录 (700): {path}",
    )
    return path


def write_atomic(path: Path, content: bytes, mode: int = 0o600) -> None:
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp_name = out.name
            out.write(content)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _has_any_encrypted_accounts() -> bool:
    if any(_base().glob("*.enc")):
        return True
    agents_dir = _base() / "agents"
    if agents_dir.is_dir():
        return any(agents_dir.glob("*/*.enc"))
    return False


def _import_fernet():
    try:
        from cryptography.fernet import Fernet, InvalidToken
        return Fernet, InvalidToken
    except ImportError as exc:
        raise SystemExit(
            "缺少 Python 依赖 cryptography。请运行 sh install.sh 或 pip3 install --user 'cryptography>=41'"
        ) from exc


def cipher():
    Fernet, _ = _import_fernet()
    key_path = _key_file()
    private(key_path.parent)
    if not key_path.exists():
        require(not _has_any_encrypted_accounts(), "密钥缺失，无法打开已有账号")
        with key_path.open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(Fernet.generate_key())
            out.flush()
            os.fsync(out.fileno())
    info = key_path.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and not (info.st_mode & 0o077),
        "密钥文件权限不安全（需要 600 且归属当前用户）",
    )
    try:
        return Fernet(key_path.read_bytes().strip())
    except (ValueError, TypeError) as exc:
        raise SystemExit(f"密钥文件格式无效: {key_path}") from exc


def profile_path(name: str, agent: str = "agy") -> Path:
    require(
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", name),
        "账号别名限 1–48 个英文字母、数字、下划线和短横线",
    )
    return _agent_root(agent) / f"{name}.enc"


def _parse_json_bytes(raw: bytes, error_message: str) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SystemExit(error_message) from exc
    require(isinstance(data, dict), error_message)
    return data


def _jwt_email(token: str) -> str:
    parts = token.split(".")
    if len(parts) < 2:
        return ""
    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    try:
        decoded = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return ""
    if not isinstance(decoded, dict):
        return ""
    for candidate in (
        decoded.get("email"),
        (decoded.get("https://api.openai.com/profile") or {}).get("email")
        if isinstance(decoded.get("https://api.openai.com/profile"), dict)
        else None,
    ):
        if isinstance(candidate, str) and re.fullmatch(r"[^\s@]+@[^\s@]+", candidate):
            return candidate.casefold()
    return ""


def identity(raw: bytes, agent: str = "agy") -> str:
    if agent == "agy":
        data = _parse_json_bytes(raw, "AGY 凭据 JSON 无效")
        email = data.get("id_token_email", "")
        token_obj = data.get("token") if isinstance(data.get("token"), dict) else {}
        require(
            data.get("auth_method") == "consumer"
            and bool(token_obj.get("refresh_token"))
            and isinstance(email, str)
            and bool(re.fullmatch(r"[^\s@]+@[^\s@]+", email)),
            "需要 AGY 个人 Google 登录。当前文件缺少邮箱或续期凭据，请用 agy-login 添加",
        )
        return email.casefold()

    if agent == "codex":
        data = _parse_json_bytes(raw, "Codex 凭据 auth.json 格式无效")
        tokens = data.get("tokens") if isinstance(data.get("tokens"), dict) else {}
        refresh = tokens.get("refresh_token")
        id_token = tokens.get("id_token")
        api_key = data.get("OPENAI_API_KEY")
        if isinstance(refresh, str) and refresh:
            email = _jwt_email(id_token) if isinstance(id_token, str) else ""
            if email:
                return email
            account_id = tokens.get("account_id")
            if isinstance(account_id, str) and account_id:
                return f"codex:{account_id.casefold()}"
            digest = hashlib.sha256(refresh.encode("utf-8")).hexdigest()[:12]
            return f"codex:{digest}"
        if isinstance(api_key, str) and api_key.strip():
            digest = hashlib.sha256(api_key.strip().encode("utf-8")).hexdigest()[:12]
            return f"apikey:{digest}"
        raise SystemExit("Codex auth.json 缺少 OAuth 续期凭据或 OPENAI_API_KEY，请重新登录")

    if agent == "claude":
        data = _parse_json_bytes(raw, "Claude 凭据格式无效")
        if data.get("format") == "claude-credentials-v1":
            creds = data.get("credentials")
            email = data.get("email", "")
        else:
            creds = data
            email = ""
        require(isinstance(creds, dict), "Claude .credentials.json 格式无效")
        oauth = creds.get("claudeAiOauth") if isinstance(creds.get("claudeAiOauth"), dict) else {}
        refresh = oauth.get("refreshToken")
        access = oauth.get("accessToken")
        require(
            bool(refresh) or bool(access),
            "Claude 凭据缺少 claudeAiOauth 令牌（macOS 下 Claude 默认使用钥匙串存储，文件方式目前主要适用于 Linux 或文件凭据模式）",
        )
        if isinstance(email, str) and re.fullmatch(r"[^\s@]+@[^\s@]+", email):
            return email.casefold()
        seed = str(refresh or access)
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        return f"claude:{digest}"

    raise SystemExit(f"不支持的 Agent: {agent}")


def read_account(name: str, agent: str = "agy") -> bytes:
    _, InvalidToken = _import_fernet()
    file = profile_path(name, agent)
    require(file.is_file() and not file.is_symlink(), f"未保存账号 {name} ({agent})")
    try:
        raw = cipher().decrypt(file.read_bytes())
    except InvalidToken as exc:
        raise SystemExit(f"无法解密账号 {name}：密钥不匹配或文件已损坏") from exc
    identity(raw, agent)
    return raw


def save_account(name: str, raw: bytes, agent: str = "agy") -> None:
    root = private(_agent_root(agent))
    ident = identity(raw, agent)
    file = profile_path(name, agent)
    if file.exists():
        require(identity(read_account(name, agent), agent) == ident, "别名已绑定其他账号，请换一个别名")
    for other in root.glob("*.enc"):
        if other != file:
            require(identity(read_account(other.stem, agent), agent) != ident, f"该账号已保存为 {other.stem}")
    write_atomic(file, cipher().encrypt(raw))


def selected_account(agent: str = "agy") -> str:
    active = _active_file(agent)
    if active.is_file() and not active.is_symlink():
        return active.read_text(encoding="utf-8").strip()
    return ""


def choose_account(name: str | None, agent: str = "agy") -> str:
    if name:
        read_account(name, agent)
        return name
    root = _agent_root(agent)
    names = sorted(p.stem for p in root.glob("*.enc")) if root.is_dir() else []
    hint = "agy-login 别名" if agent == "agy" else f"agy-manager --agent {agent} login 别名"
    require(names, f"尚未保存 {agent} 账号。请先运行 {hint}")
    current = selected_account(agent)
    for i, item in enumerate(names, 1):
        print("*" if item == current else " ", i, item, identity(read_account(item, agent), agent))
    try:
        number = input("选择账号序号 > ").strip()
    except (KeyboardInterrupt, EOFError) as exc:
        raise SystemExit("已取消") from exc
    require(number.isdecimal() and 1 <= int(number) <= len(names), "序号无效")
    return names[int(number) - 1]


def cli_binary(agent: str = "agy") -> str:
    if agent == "agy":
        local = _bin_dir() / "agy"
        exe = str(local) if (local.is_file() and os.access(local, os.X_OK)) else shutil.which("agy")
        require(exe, "请先安装 Google Antigravity CLI (agy)")
        return exe
    if agent == "codex":
        exe = shutil.which("codex")
        require(exe, "请先安装 OpenAI Codex CLI (codex)")
        return exe
    if agent == "claude":
        local = _bin_dir() / "claude"
        exe = str(local) if (local.is_file() and os.access(local, os.X_OK)) else shutil.which("claude")
        require(exe, "请先安装 Claude Code CLI (claude)")
        return exe
    raise SystemExit(f"不支持的 Agent: {agent}")


def cli_env(profile_dir: Path, agent: str = "agy") -> dict[str, str]:
    env = os.environ.copy()
    if agent == "agy":
        for key in list(env):
            if key.startswith(("AGY_", "ANTIGRAVITY_")) or key in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
                del env[key]
        env.update(HOME=str(profile_dir), AGY_CLI_FORCE_FILE_TOKEN_STORAGE="1")
        return env
    if agent == "codex":
        for key in list(env):
            if key.startswith("CODEX_") or key in ("OPENAI_API_KEY", "OPENAI_BASE_URL"):
                del env[key]
        env["CODEX_HOME"] = str(profile_dir)
        return env
    if agent == "claude":
        for key in list(env):
            if key.startswith("ANTHROPIC_") or key == "CLAUDE_CONFIG_DIR":
                del env[key]
        env["CLAUDE_CONFIG_DIR"] = str(profile_dir)
        return env
    raise SystemExit(f"不支持的 Agent: {agent}")


def _ensure_codex_file_store(profile_dir: Path) -> None:
    cfg = profile_dir / "config.toml"
    if not cfg.exists():
        write_atomic(cfg, b'cli_auth_credentials_store = "file"\n', 0o600)


def _claude_payload_to_credentials_bytes(raw: bytes) -> bytes:
    data = _parse_json_bytes(raw, "Claude 凭据格式无效")
    if data.get("format") == "claude-credentials-v1":
        creds = data.get("credentials")
        require(isinstance(creds, dict), "Claude 凭据包内容无效")
        return json.dumps(creds).encode("utf-8")
    return raw


def verify_profile(profile_dir: Path, agent: str = "agy", expected_identity: str | None = None) -> str:
    exe = cli_binary(agent)
    env = cli_env(profile_dir, agent)
    try:
        if agent == "agy":
            result = subprocess.run([exe, "login", "--status"], env=env, capture_output=True, timeout=30)
            text = (result.stdout + result.stderr).decode(errors="replace").casefold()
            match = re.search(r"signed in as ([^\s@]+@[^\s@]+) \(google oauth\)", text)
            require(
                result.returncode == 0 and match and (not expected_identity or match[1] == expected_identity),
                "AGY 未确认目标身份，请重新登录",
            )
            return match[1]

        if agent == "codex":
            _ensure_codex_file_store(profile_dir)
            result = subprocess.run(
                [exe, "-c", "cli_auth_credentials_store=file", "login", "status"],
                env=env,
                capture_output=True,
                timeout=30,
            )
            text = (result.stdout + result.stderr).decode(errors="replace")
            require(
                result.returncode == 0 and "logged in" in text.casefold(),
                f"Codex 未确认登录有效，请重新登录 ({text.strip() or 'status failed'})",
            )
            token_file = profile_dir / CODEX_TOKEN
            require(token_file.is_file(), "未找到 Codex auth.json")
            actual = identity(token_file.read_bytes(), "codex")
            require(not expected_identity or actual == expected_identity, "Codex 登录账号不匹配")
            return actual

        if agent == "claude":
            result = subprocess.run([exe, "auth", "status", "--json"], env=env, capture_output=True, timeout=30)
            text = result.stdout.decode(errors="replace").strip()
            try:
                status_data = json.loads(text) if text else {}
            except json.JSONDecodeError:
                status_data = {}
            require(
                result.returncode == 0 and status_data.get("loggedIn") is True,
                "Claude Code 未确认登录有效（注意：macOS 默认使用钥匙串存储，纯文件同步主要适用于 Linux）",
            )
            email = status_data.get("email") or ""
            if isinstance(email, str) and re.fullmatch(r"[^\s@]+@[^\s@]+", email):
                actual = email.casefold()
            else:
                token_file = profile_dir / CLAUDE_TOKEN
                require(token_file.is_file(), "未找到 Claude .credentials.json")
                actual = identity(token_file.read_bytes(), "claude")
            require(
                not expected_identity or expected_identity.startswith("claude:") or actual == expected_identity,
                "Claude 登录账号不匹配",
            )
            return actual
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"校验 {agent} 登录状态超时，请检查网络后重试") from exc
    except OSError as exc:
        raise SystemExit(f"执行 {agent} CLI 失败: {exc}") from exc

    raise SystemExit(f"不支持的 Agent: {agent}")


def _live_token_path(name: str, agent: str) -> Path:
    pdir = _profiles_dir(agent) / name
    if agent == "agy":
        return pdir / AGY_TOKEN
    if agent == "codex":
        return pdir / CODEX_TOKEN
    if agent == "claude":
        return pdir / CLAUDE_TOKEN
    raise SystemExit(f"不支持的 Agent: {agent}")


def register_account(name: str, raw: bytes, agent: str = "agy") -> None:
    profile_path(name, agent)
    root = private(_agent_root(agent))
    require(not _live_token_path(name, agent).exists(), "该账号正在使用或有未归档的凭据，请先结束会话")

    if agent == "agy":
        data = _parse_json_bytes(raw, "AGY 凭据 JSON 无效")
        token_obj = data.get("token") if isinstance(data.get("token"), dict) else {}
        require(data.get("auth_method") == "consumer" and bool(token_obj.get("refresh_token")), "需要个人 Google 登录")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            home = Path(tmp)
            private((home / AGY_TOKEN).parent)
            write_atomic(home / AGY_TOKEN, raw)
            email = verify_profile(home, "agy")
            contents = _parse_json_bytes((home / AGY_TOKEN).read_bytes(), "AGY 刷新后的凭据无效")
            contents.setdefault("id_token_email", email)
            refreshed = json.dumps(contents).encode("utf-8")
            require(identity(refreshed, "agy") == email, "登录账号变化，停止保存")
            save_account(name, refreshed, "agy")
        print("已验证并加密保存", f"[agy] {name}", email)
        return

    if agent == "codex":
        identity(raw, "codex")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            cdir = Path(tmp)
            _ensure_codex_file_store(cdir)
            write_atomic(cdir / CODEX_TOKEN, raw)
            ident = verify_profile(cdir, "codex")
            refreshed = (cdir / CODEX_TOKEN).read_bytes()
            save_account(name, refreshed, "codex")
        print("已验证并加密保存", f"[codex] {name}", ident)
        return

    if agent == "claude":
        creds_bytes = _claude_payload_to_credentials_bytes(raw)
        identity(raw, "claude")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            cdir = Path(tmp)
            write_atomic(cdir / CLAUDE_TOKEN, creds_bytes)
            ident = verify_profile(cdir, "claude")
            refreshed_creds = _parse_json_bytes((cdir / CLAUDE_TOKEN).read_bytes(), "Claude 凭据无效")
            wrapped = json.dumps(
                {
                    "format": "claude-credentials-v1",
                    "email": ident if "@" in ident else "",
                    "credentials": refreshed_creds,
                }
            ).encode("utf-8")
            save_account(name, wrapped, "claude")
        print("已验证并加密保存", f"[claude] {name}", ident)
        return

    raise SystemExit(f"不支持的 Agent: {agent}")


@contextmanager
def materialize(name: str, agent: str = "agy"):
    raw = read_account(name, agent)
    expected_ident = identity(raw, agent)
    pdir = private(private(_profiles_dir(agent)) / name)

    if agent == "agy":
        token_path = pdir / AGY_TOKEN
        private(token_path.parent)
        initial_bytes = raw
    elif agent == "codex":
        _ensure_codex_file_store(pdir)
        token_path = pdir / CODEX_TOKEN
        initial_bytes = raw
    elif agent == "claude":
        token_path = pdir / CLAUDE_TOKEN
        initial_bytes = _claude_payload_to_credentials_bytes(raw)
    else:
        raise SystemExit(f"不支持的 Agent: {agent}")

    require(
        not token_path.exists() and not token_path.is_symlink(),
        f"上次异常退出后仍有登录文件，保留现场，请检查 {token_path}",
    )
    write_atomic(token_path, initial_bytes)
    try:
        verify_profile(pdir, agent, expected_ident)
        yield pdir
    finally:
        if token_path.is_file() and not token_path.is_symlink():
            updated = token_path.read_bytes()
            if updated != initial_bytes:
                if agent == "claude":
                    updated_creds = _parse_json_bytes(updated, f"退出保存失败，保留现场文件 {token_path}")
                    wrapped = json.dumps(
                        {
                            "format": "claude-credentials-v1",
                            "email": expected_ident if "@" in expected_ident else "",
                            "credentials": updated_creds,
                        }
                    ).encode("utf-8")
                    save_account(name, wrapped, "claude")
                else:
                    save_account(name, updated, agent)
            token_path.unlink()


def install_self(upgrade: bool = False) -> None:
    bin_dir = _bin_dir()
    bin_dir.mkdir(parents=True, exist_ok=True)
    program = _program_file()
    scripts: dict[Path, bytes] = {}

    for name, action in {"agy-manager": "", **ALIASES}.items():
        file = bin_dir / name
        require(
            not file.is_symlink()
            and (not file.exists() or file.read_bytes().startswith(LAUNCHER_HEADER)),
            f"命令已被占用: {file}",
        )
        # 启动器固定使用安装时的解释器，避免 SSH 会话的 PATH 差异。
        call = shlex.join([sys.executable, str(program)] + ([action] if action else []))
        scripts[file] = f'#!/bin/sh\n# agy-manager v1\nexec {call} "$@"\n'.encode("utf-8")

    source = Path(__file__).read_bytes()
    if program.exists() and program.read_bytes() != source:
        require(
            upgrade,
            "已有不同版本的 agy-manager。如需升级请运行 agy-manager install --upgrade 或 sh install.sh --upgrade",
        )
    write_atomic(program, source, 0o600)
    for file, data in scripts.items():
        write_atomic(file, data, 0o700)
    verb = "已升级" if upgrade else "已安装"
    print(f"{verb} {bin_dir / 'agy-manager'} (v{__version__})")


def uninstall_self(purge: bool = False) -> None:
    bin_dir = _bin_dir()
    removed = []
    for name in ("agy-manager", *ALIASES.keys()):
        file = bin_dir / name
        if file.is_file() and not file.is_symlink():
            if file.read_bytes().startswith(LAUNCHER_HEADER):
                file.unlink()
                removed.append(str(file))

    program = _program_file()
    if program.is_file() and not program.is_symlink():
        program.unlink()
        removed.append(str(program))

    venv_dir = _base() / "venv"
    if venv_dir.is_dir() and not venv_dir.is_symlink():
        shutil.rmtree(venv_dir)
        removed.append(str(venv_dir))

    if purge:
        key_path = _key_file()
        if key_path.is_file() and not key_path.is_symlink():
            key_path.unlink()
            removed.append(str(key_path))
        if _base().is_dir() and not _base().is_symlink():
            shutil.rmtree(_base())
            removed.append(str(_base()))
        print("已卸载 agy-manager 并清除所有已保存的加密账号与密钥。")
    else:
        print("已卸载 agy-manager 程序与命令入口。")
        print(f"已保留加密账号目录 ({_base()}) 和密钥 ({_key_file()})；如需彻底清除请加 --purge。")
    if removed:
        print(f"共移除 {len(removed)} 项。")


def remove_account(name: str, agent: str = "agy", yes: bool = False) -> None:
    file = profile_path(name, agent)
    require(file.is_file() and not file.is_symlink(), f"未保存账号 {name} ({agent})")
    live = _live_token_path(name, agent)
    require(not live.exists(), f"账号 {name} 存在未归档凭据或正在运行，拒绝删除: {live}")
    ident = identity(read_account(name, agent), agent)
    if not yes:
        require(sys.stdin.isatty(), "非交互模式删除请显式传入 --yes")
        try:
            answer = input(f"确认删除 [{agent}] {name} ({ident})？输入别名确认 > ").strip()
        except (KeyboardInterrupt, EOFError) as exc:
            raise SystemExit("已取消") from exc
        require(answer == name, "已取消")
    file.unlink()
    active = _active_file(agent)
    if selected_account(agent) == name and active.is_file():
        active.unlink()
    print("已删除账号", f"[{agent}] {name}", ident)


def ssh_cmd(host: str, remote_home: str | None, command: str) -> list[str]:
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", host), "请使用有效的 SSH 配置别名")
    prefix = ""
    if remote_home:
        require(
            re.fullmatch(r"/[a-zA-Z0-9_./-]+", remote_home) and ".." not in Path(remote_home).parts,
            "远程 HOME 路径无效（需为不含 .. 的绝对路径）",
        )
        prefix = f"export HOME={shlex.quote(remote_home)}; "
    return [
        "ssh",
        "-T",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oForwardAgent=no",
        "-oConnectTimeout=10",
        "--",
        host,
        prefix + command,
    ]


def _run_ssh(cmd: list[str], *, input_bytes: bytes | None = None, timeout: int = 25, capture: bool = False):
    require(shutil.which("ssh") is not None, "未找到 OpenSSH 客户端 (ssh)")
    try:
        return subprocess.run(
            cmd,
            input=input_bytes,
            capture_output=capture,
            timeout=timeout,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"SSH 连接或执行超时 ({timeout}s)，请检查网络与目标主机状态") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode(errors="replace").strip() if capture else ""
        detail = f": {stderr}" if stderr else f" (exit {exc.returncode})"
        raise SystemExit(
            f"SSH 执行失败{detail}。请确认已完成免密登录、信任主机指纹，且目标机器已安装 Python 3.9+ 与 cryptography"
        ) from exc
    except OSError as exc:
        raise SystemExit(f"无法启动 ssh: {exc}") from exc


def remote_action(args, agent: str = "agy") -> None:
    deploy = args.action == "deploy"
    raw = b""
    name = ""
    if not deploy:
        name = args.name or selected_account(agent)
        require(name, "请指定账号别名或先运行 switch 选中账号")
        raw = read_account(name, agent)
        require(sys.stdin.isatty(), "需要交互确认目标服务器")

    probe = ssh_cmd(
        args.host,
        args.home,
        'test -d "$HOME" && test -O "$HOME" && hostname && id -un && printf "%s\\n" "$HOME"',
    )
    proc = _run_ssh(probe, timeout=25, capture=True)
    info = proc.stdout.decode(errors="replace").splitlines()
    require(len(info) == 3 and info[2].startswith("/"), "无法确认远程用户及 HOME 目录")
    r_host, r_user, r_folder = info
    print(f"目标 {args.host} ({r_user}@{r_host})，目录 {r_folder}/.local/share/agy-manager", flush=True)

    if deploy:
        install_flag = " --upgrade" if getattr(args, "upgrade", False) else ""
        command = (
            'set -eu; umask 077; python3 -c "import cryptography"; '
            "d=$(mktemp -d); trap 'rm -f \"$d/manager.py\"; rmdir \"$d\"' EXIT; "
            f'cat > "$d/manager.py"; python3 "$d/manager.py" install{install_flag}'
        )
        payload = Path(__file__).read_bytes()
    else:
        ident = identity(raw, agent)
        print(f"将通过 SSH 发送 [{agent}] 可续期登录凭据（目标用户及 root 可读取）:", name, ident, flush=True)
        try:
            confirm = input("输入目标 SSH 别名确认 > ").strip()
        except (KeyboardInterrupt, EOFError) as exc:
            raise SystemExit("已取消") from exc
        require(confirm == args.host, "已取消")
        if agent == "agy":
            command = '"$HOME/.local/bin/agy-manager" receive ' + shlex.quote(name)
        else:
            command = f'"$HOME/.local/bin/agy-manager" --agent {shlex.quote(agent)} receive ' + shlex.quote(name)
        payload = raw

    check = (
        f'test "$(hostname)" = {shlex.quote(r_host)} '
        f'&& test "$(id -un)" = {shlex.quote(r_user)} '
        f'&& test "$HOME" = {shlex.quote(r_folder)} && test -O "$HOME" || exit 1; '
    )
    _run_ssh(ssh_cmd(args.host, args.home, check + command), input_bytes=payload, timeout=90, capture=False)


def _default_save_source(agent: str) -> Path:
    if agent == "agy":
        return _home() / AGY_TOKEN
    if agent == "codex":
        codex_home = Path(os.environ.get("CODEX_HOME") or (_home() / ".codex")).expanduser()
        return codex_home / CODEX_TOKEN
    if agent == "claude":
        claude_dir = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (_home() / ".claude")).expanduser()
        return claude_dir / CLAUDE_TOKEN
    raise SystemExit(f"不支持的 Agent: {agent}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agy-manager",
        description="终端多账号管理工具：支持 Antigravity CLI (agy)、Codex CLI 与 Claude Code，隔离保存、快速切换与跨服务器 SSH 同步",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--agent",
        choices=SUPPORTED_AGENTS,
        default="agy",
        help="目标 CLI 类型（默认: agy；可选: codex, claude）",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    inst = sub.add_parser("install", help="安装到当前用户 (~/.local/bin)")
    inst.add_argument("--upgrade", action="store_true", help="覆盖升级已有安装（保留加密账号与密钥）")

    uninst = sub.add_parser("uninstall", help="卸载程序与快捷命令")
    uninst.add_argument("--purge", action="store_true", help="同时删除所有已保存的加密账号与密钥（不可恢复）")

    sub.add_parser("list", help="列出已保存账号")

    for key, help_text in [
        ("login", "在隔离目录中交互登录并加密保存账号"),
        ("save", "导入当前默认 CLI 已登录的账号"),
        ("receive", "从标准输入接收凭据（仅供 SSH sync 内部调用）"),
    ]:
        sub.add_parser(key, help=help_text).add_argument("name", help="账号别名（字母、数字、_、-）")

    rm = sub.add_parser("remove", help="删除已保存的单个账号别名")
    rm.add_argument("name", help="账号别名")
    rm.add_argument("--yes", action="store_true", help="跳过交互确认")

    for key, help_text in [
        ("switch", "切换当前活动账号"),
        ("status", "检查账号登录有效性"),
        ("usage", "查询账号额度（当前支持 agy）"),
    ]:
        sub.add_parser(key, help=help_text).add_argument("name", nargs="?", help="账号别名（省略时交互选择或使用当前已选）")

    run = sub.add_parser("run", help="使用指定或已选账号启动独立 CLI 会话")
    run.add_argument("--account", help="单次使用的账号别名")
    run.add_argument("args", nargs=argparse.REMAINDER, help="透传给目标 CLI 的参数（可用 -- 分隔）")

    dep = sub.add_parser("deploy", help="通过 SSH 将 agy-manager 部署到远程服务器")
    dep.add_argument("host", help="SSH 配置别名")
    dep.add_argument("--home", help="SSH 用户实际使用的绝对 HOME 路径")
    dep.add_argument("--upgrade", action="store_true", help="覆盖升级远程已有安装")

    syn = sub.add_parser("sync", help="通过 SSH 将单个账号同步到远程服务器（不影响远端默认登录）")
    syn.add_argument("host", help="SSH 配置别名")
    syn.add_argument("name", nargs="?", help="账号别名（默认使用当前已选）")
    syn.add_argument("--home", help="SSH 用户实际使用的绝对 HOME 路径")

    return parser


def main(argv: list[str] | None = None) -> None:
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    agent = args.agent
    action = args.action

    if action == "uninstall":
        if _base().is_dir():
            with (_base() / "lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                uninstall_self(purge=args.purge)
        else:
            uninstall_self(purge=args.purge)
        return

    private(_base())
    with (_base() / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "install":
            install_self(upgrade=args.upgrade)
        elif action == "list":
            root = _agent_root(agent)
            enc_files = sorted(root.glob("*.enc")) if root.is_dir() else []
            if not enc_files:
                hint = (
                    "agy-login 别名 或 agy-manager save 别名"
                    if agent == "agy"
                    else f"agy-manager --agent {agent} login 别名 或 save 别名"
                )
                print(f"尚未保存 {agent} 账号。运行 {hint}")
            else:
                current = selected_account(agent)
                for path in enc_files:
                    print("*" if current == path.stem else " ", path.stem, identity(read_account(path.stem, agent), agent))
        elif action == "save":
            src = _default_save_source(agent)
            require(
                src.is_file() and not src.is_symlink(),
                f"未找到默认 {agent} 登录凭据文件 ({src})，请先用 login 命令添加账号",
            )
            register_account(args.name, src.read_bytes(), agent)
        elif action == "login":
            profile_path(args.name, agent)
            root = private(_agent_root(agent))
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                tmp_dir = Path(tmp)
                exe = cli_binary(agent)
                env = cli_env(tmp_dir, agent)
                try:
                    if agent == "agy":
                        subprocess.run([exe, "login", "--no-browser"], env=env, check=True)
                        token_file = tmp_dir / AGY_TOKEN
                    elif agent == "codex":
                        _ensure_codex_file_store(tmp_dir)
                        subprocess.run(
                            [exe, "-c", "cli_auth_credentials_store=file", "login", "--device-auth"],
                            env=env,
                            check=True,
                        )
                        token_file = tmp_dir / CODEX_TOKEN
                    elif agent == "claude":
                        subprocess.run([exe, "auth", "login"], env=env, check=True)
                        token_file = tmp_dir / CLAUDE_TOKEN
                    else:
                        raise SystemExit(f"不支持的 Agent: {agent}")
                except subprocess.CalledProcessError as exc:
                    raise SystemExit(f"{agent} 登录未完成 (exit {exc.returncode})") from exc
                except KeyboardInterrupt as exc:
                    raise SystemExit("已取消登录") from exc
                require(
                    token_file.is_file(),
                    f"未在隔离目录生成凭据文件 ({token_file.name})。若在 macOS 使用 Claude Code，其默认使用系统钥匙串，建议在 Linux 服务器或使用文件凭据模式操作",
                )
                register_account(args.name, token_file.read_bytes(), agent)
        elif action == "remove":
            remove_account(args.name, agent, yes=args.yes)
        elif action in ("deploy", "sync"):
            remote_action(args, agent)
        elif action == "receive":
            require(not sys.stdin.isatty(), "只能从管道接收凭据")
            payload = sys.stdin.buffer.read(MAX_RECEIVE_BYTES + 1)
            require(bool(payload), "未接收到凭据数据")
            require(len(payload) <= MAX_RECEIVE_BYTES, "接收到的凭据超出大小限制 (64 KiB)")
            register_account(args.name, payload, agent)
        else:
            if action == "usage" and agent != "agy":
                raise SystemExit(
                    f"{agent} CLI 不提供内置 usage 额度命令（查看 Codex 本机 Token 用量可使用 codex-usage-inspector）"
                )
            chosen_arg = args.name if action == "switch" else (args.account if action == "run" else args.name)
            name = choose_account(chosen_arg if action == "switch" else (chosen_arg or selected_account(agent)), agent)
            with materialize(name, agent) as pdir:
                if action == "switch":
                    write_atomic(_active_file(agent), name.encode("utf-8"))
                    run_hint = "agy-run" if agent == "agy" else f"agy-manager --agent {agent} run"
                    print(f"已选中 [{agent}] {name}。运行 {run_hint} 开始会话")
                elif action == "status":
                    print(f"{agent} 登录有效", name, identity(read_account(name, agent), agent))
                else:
                    exe = cli_binary(agent)
                    if action == "usage":
                        command = ["usage"]
                    else:
                        extra = args.args[1:] if args.args[:1] == ["--"] else args.args
                        if agent == "agy":
                            require(
                                not any(
                                    x.split("=")[0] in {"login", "logout", "server", "--server", "--hub", "--no-server"}
                                    for x in extra
                                ),
                                "请使用独立会话，不要切换或启动共享登录服务",
                            )
                            command = ["--no-server", *extra]
                        elif agent == "codex":
                            require(
                                not any(x in {"login", "logout"} for x in extra[:1]),
                                "请使用 agy-manager --agent codex login/remove 管理登录状态",
                            )
                            command = ["-c", "cli_auth_credentials_store=file", *extra]
                        else:
                            require(
                                not any(x in {"auth", "login", "logout"} for x in extra[:1]),
                                "请使用 agy-manager --agent claude login/remove 管理登录状态",
                            )
                            command = list(extra)
                        # 每个账号有独立目录，运行期间允许其他终端操作其他账号。
                        fcntl.flock(lock, fcntl.LOCK_UN)
                    raise SystemExit(subprocess.call([exe, *command], env=cli_env(pdir, agent)))


if __name__ == "__main__":
    main()
