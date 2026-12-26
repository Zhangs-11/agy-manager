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


def desktop_rpc(info, name, params=None):
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", info["httpPort"], timeout=15)
    try:
        connection.request(
            "POST",
            "/exa.language_server_pb.LanguageServerService/" + name,
            json.dumps(params or {}),
            {"Content-Type": "application/json", "X-Codeium-Csrf-Token": info["csrfToken"]},
        )
        response = connection.getresponse()
        require(response.status == 200, name + " 请求失败")
        return json.load(response)
    finally:
        connection.close()


def desktop_account(info):
    require(desktop_rpc(info, "GetAuthStatus")["authResult"]["hasValidAuth"], "AGY 登录无效")
    return desktop_rpc(info, "GetUserStatus")["userStatus"]["email"].casefold()


def desktop_remote():
    import pwd
    import signal
    import socket
    import sqlite3
    import time

    os.umask(0o077)
    config = json.loads(input())
    home = Path.home().resolve(strict=True)
    require(
        sys.platform == "linux"
        and socket.gethostname() == config["hostname"]
        and pwd.getpwuid(os.getuid()).pw_name == config["user"]
        and str(home) == config["home"]
        and home.stat().st_uid == os.getuid(),
        "SSH 主机、用户或主目录不匹配",
    )
    gemini = home / ".gemini"
    root = gemini / "antigravity"
    hub = home / ".antigravity-hub-server"
    watcher = config["watcher_session"]
    timer = config["timer_session"]
    pending_path = gemini / "agy-manager-recovery.json"
    rpc = desktop_rpc
    store = write_atomic

    def read(path):
        return json.loads(path.read_bytes())

    def trusted(path, directory=False):
        info = path.lstat()
        valid = stat.S_ISDIR if directory else stat.S_ISREG
        require(
            valid(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & (0o022 if directory else 0o077),
            "请检查 AGY 目录或文件的属主和权限",
        )

    for path in (home, gemini, root, root / "daemon", hub):
        trusted(path, directory=True)

    def discover():
        live = []
        for path in (root / "daemon").glob("ls_*.json"):
            trusted(path)
            item = read(path)
            proc = Path("/proc") / str(int(item["pid"]))
            if proc.exists():
                live.append((path, item, proc))
        require(len(live) == 1, "需要唯一运行中的 AGY SSH Hub")
        daemon, info, proc = live[0]
        exe = (proc / "exe").resolve(strict=True)
        args = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
        require(
            proc.stat().st_uid == os.getuid()
            and exe.parent.parent == hub / "bin"
            and exe.name == "language_server"
            and args[0] == str(exe)
            and args[-2:] == ["--workspace_id", "agy-hub-ssh"],
            "远程进程不是预期的 SSH Hub",
        )
        return daemon, info, proc, args

    def monitors(info):
        import hashlib

        # 只识别属于当前 Hub 的监听，不将 MCP、浏览器或构建进程当作切号条件。
        if not watcher and not timer:
            return {}
        rows = subprocess.run(
            ["ps", "--ppid", str(info["pid"]), "-ww", "-o", "args="],
            capture_output=True,
            text=True,
            check=False,
        )
        require(rows.returncode == 0 or (rows.returncode == 1 and not rows.stderr), "无法核对监听进程")
        result = {watcher: set(), timer: set()}
        for line in rows.stdout.splitlines():
            if watcher and line.startswith(f"python3 {root}/brain/{watcher}/scratch/dingtalk_watcher.py"):
                result[watcher].add("watcher")
            if (
                timer
                and "dws event consume user_im_message_receive_o2o " in line
                and " --open-dingtalk-id " in line
            ):
                owner = line.split(" --open-dingtalk-id ", 1)[1].split()[0]
                result[timer].add(hashlib.sha256(owner.encode()).hexdigest()[:20])
            if (timer and config["subscriptions_only"] and "dws event consume user_im_message_receive_group " in line
                    and " --group " in line):
                group = line.split(" --group ", 1)[1].split()[0]
                result[timer].add("group-" + hashlib.sha256(group.encode()).hexdigest()[:20])
        return result

    def scheduled(info, item):
        if not item.get("backgroundTaskCount"):
            return False
        # 该版本对 stepLimit 的处理不固定，每次只看本次返回的最新一段。
        for end in range(item["stepCount"], 0, -500):
            steps = rpc(
                info,
                "GetCascadeTrajectorySteps",
                {"cascadeId": timer, "stepOffset": max(0, end - 500), "stepLimit": 500},
            ).get("steps", [])
            for s in reversed(steps[:500]):
                if s.get("generic", {}).get("args", {}).get("CronExpression") == "*/3 * * * *":
                    return s.get("status") == "CORTEX_STEP_STATUS_RUNNING"
        return False

    def snapshot(info):
        items = rpc(info, "GetAllCascadeTrajectories")["trajectorySummaries"]
        observed = monitors(info)
        with sqlite3.connect(f"file:{root}/conversation_summaries.db?mode=ro", uri=True) as db:
            children = dict(
                db.execute(
                    "SELECT conversation_id,parent_conversation_id FROM conversation_summaries WHERE status='CASCADE_RUN_STATUS_RUNNING' AND parent_conversation_id!=''"
                )
            )
            parents = set(children.values())
        jobs = {}
        for key, x in items.items():
            if children.get(key) in items:
                continue
            listeners = sorted(observed.get(key, ()))
            count = x.get("backgroundTaskCount", 0)
            cron = (not config["subscriptions_only"] and key == timer
                    and count > len(listeners) and scheduled(info, x))
            active = (
                x.get("status") == "CASCADE_RUN_STATUS_RUNNING"
                or key in parents
                or count > len(listeners) + int(cron)
            )
            if listeners or cron or active:
                jobs[key] = {
                    "listeners": listeners,
                    "cron": cron,
                    "active": active,
                    "children": {
                        c: items.get(c, {}).get("stepCount", 0) for c, p in children.items() if p == key
                    },
                    "steps": x.get("stepCount", 0),
                    "sent": False,
                }
        return jobs

    def progressed(item, before):
        return item.get("stepCount", 0) > before and (
            item.get("status") == "CASCADE_RUN_STATUS_RUNNING"
            or item.get("latestExecutorTerminationReason") == "EXECUTOR_TERMINATION_REASON_NO_TOOL_CALL"
        )

    def recover(info):
        observed = monitors(info)
        if watcher or timer:
            print(f"当前监听进程 {len(observed.get(watcher, ())) if watcher else 0}，"
                  f"不同订阅对象 {len(observed.get(timer, ())) if timer else 0}", file=sys.stderr)
        if not pending_path.exists():
            return
        trusted(pending_path)
        pending = read(pending_path)
        if not pending:
            return
        items = rpc(info, "GetAllCascadeTrajectories").get("trajectorySummaries", {})
        for key, job in list(pending.items()):
            item = items.get(key)
            if not item:
                continue
            missing = set(job["listeners"]) - observed.get(key, set())
            cron = job["cron"] and not config["subscriptions_only"] and not scheduled(info, item)
            running = item.get("status") == "CASCADE_RUN_STATUS_RUNNING"
            children = [c for c, n in job["children"].items() if not progressed(items.get(c, {}), n)]
            advanced = progressed(item, job["steps"]) and not children
            if not missing and not cron and (not job["active"] or advanced):
                pending.pop(key)
                store(pending_path, json.dumps(pending).encode())
                print("原会话已核验", file=sys.stderr)
                continue
            if job["sent"]:
                continue
            requests = []
            if missing and key == watcher:
                requests.append("恢复原 dingtalk_watcher.py 后台监听，沿用原状态。")
            if missing and key == timer:
                groups = sum(name.startswith("group-") for name in job["listeners"])
                requests.append(
                    f"切换前有 {len(job['listeners']) - groups} 个单聊和 {groups} 个群聊的 dws event consume 常驻订阅。"
                    "检查本会话最近运行的命令，按原对象逐个恢复缺少的常驻订阅，不要改成定时巡检。"
                )
            if cron:
                requests.append(
                    "恢复原有的每三分钟只读巡检（*/3 * * * *），在定时任务中明确禁止外发和业务写入。"
                )
            if job["active"] and not running and not advanced:
                requests.append(
                    "检查本次切号前正在执行的任务和子任务，从已有进度继续确实被中断的工作。如果原任务已经结束则不重复运行。"
                )
                if children:
                    requests.append("由你统一核对并在原子会话继续被中断的子任务：" + ",".join(children))
            if not requests:
                continue
            prompt = (
                "用户授权的 AGY 切号恢复。"
                + "".join(requests)
                + "先核对现状，不重复启动，不扩大原授权。禁止发送任何外部消息、代回复、业务系统写入、发布或破坏性操作。"
            )
            env = dict(
                os.environ,
                ANTIGRAVITY_LS_ADDRESS=f"localhost:{info['httpPort']}",
                ANTIGRAVITY_CSRF_TOKEN=info["csrfToken"],
            )
            job["sent"] = True
            store(pending_path, json.dumps(pending).encode())
            res = subprocess.run(
                [root / "bin/agentapi", "send-message", key, prompt],
                env=env,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if res.returncode:
                job["sent"] = False
                store(pending_path, json.dumps(pending).encode())
                raise SystemExit("原会话恢复请求失败")
            print("已请求原会话恢复", file=sys.stderr)
        if pending:
            print("pending", flush=True)
            raise SystemExit(f"账号已切换，等待 {len(pending)} 个原会话恢复")

    # 同一台服务器上的多个客户端也必须串行切换。
    lock = os.open(hub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if config["resume"] and os.path.lexists(pending_path):
        trusted(pending_path)
    daemon, info, proc, args = discover()
    print("connected", flush=True)
    target = input()
    current = desktop_account(info)
    if not config["apply"]:
        require(current == target, "远程账号与本机不同，未修改")
        print("authenticated", flush=True)
        print("verified", flush=True)
        return
    token = gemini / "jetski-standalone-oauth-token"
    unified = gemini / "jetski-standalone-oauth-token-unified"
    selector = gemini / "jetski-standalone-oauth-token-unified-session"
    require(
        not (gemini / "antigravity-unified-session").exists(), "暂不支持远端共享统一登录，请在远端手动切换"
    )

    def active_file():
        if os.path.lexists(selector):
            trusted(selector)
            return unified
        return token

    active = active_file()
    trusted(active)
    old = active.read_bytes()
    require(json.loads(old)["id_token_email"].casefold() in (current, target), "远程文件和运行中账号不一致")
    env = dict(x.split(b"=", 1) for x in (proc / "environ").read_bytes().split(b"\0") if x)
    require(env.get(b"HOME") == os.fsencode(home) and not any(
        env.get(key) for key in (b"DISPLAY", b"WAYLAND_DISPLAY", b"KDE_FULL_SESSION")
    ), "仅支持无图形会话的文件登录")
    # 无图形会话的 systemd 用户也可能有 D-Bus，核对已运行和可激活的密钥环服务。
    runtime = Path(os.fsdecode(env.get(b"XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}".encode())))
    if env.get(b"DBUS_SESSION_BUS_ADDRESS") or (runtime / "bus").exists():
        bus = subprocess.run(
            ["busctl", "--user", "--no-pager", "--no-legend", "list"],
            env=env, capture_output=True, timeout=5, check=True,
        )
        names = {row.split()[0] for row in bus.stdout.splitlines() if row.strip()}
        require(b"org.freedesktop.DBus" in names and not any(
            name.startswith((b"org.freedesktop.secrets", b"org.kde.kwallet")) for name in names
        ), "无法确认远端为文件登录，请核对密钥环服务")
    log = (proc / "fd/2").resolve(strict=True)
    require(log.parent == hub / "data" and log.is_file(), "日志路径不符")
    for option, key in [("--http_server_port", "httpPort"), ("--https_server_port", "httpsPort")]:
        args[args.index(option) + 1] = str(info[key])
    if current == target:
        print("authenticated", flush=True)
        if config["resume"]:
            recover(info)
        print("verified", flush=True)
        return
    print("ready", flush=True)
    new = json.loads(input())
    require(new["id_token_email"].casefold() == target, "账号不匹配")
    destination = unified if new.get("unified") else token
    if not config["interrupt"]:
        terminals = rpc(info, "ListTerminals")
        items = rpc(info, "GetAllCascadeTrajectories")["trajectorySummaries"]
        require(
            isinstance(terminals, dict)
            and set(terminals) <= {"terminals"}
            and terminals.get("terminals", []) == []
            and all(
                item.get("status") == "CASCADE_RUN_STATUS_IDLE"
                and not any(item.get(key) for key in ("backgroundTaskCount", "notFullyIdle", "hasActivity"))
                for item in items.values()
            ),
            "远端有任务或终端，等待空闲后重试",
        )
    waiting = snapshot(info) if config["resume"] else {}
    require(
        read(daemon) == info
        and desktop_account(info) == current
        and active_file() == active
        and active.read_bytes() == old,
        "远程登录已变化",
    )
    if waiting:
        pending = read(pending_path) if pending_path.exists() else {}
        pending.update(waiting)
        store(pending_path, json.dumps(pending).encode())
    if os.path.lexists(destination):
        trusted(destination)
        store(destination.with_suffix(".previous"), destination.read_bytes())
    store(destination, json.dumps(new).encode())
    if destination == unified:
        store(selector, b"")
    elif selector.exists():
        os.replace(selector, selector.with_suffix(".previous"))
    for _ in range(5):
        time.sleep(1)
        if desktop_account(info) == target:
            break
    else:
        require(
            desktop_account(info) == current
            and discover()[1] == info
            and active_file() == destination
            and read(destination)["id_token_email"].casefold() == target,
            "重启前远端状态已变化",
        )
        os.kill(info["pid"], signal.SIGTERM)
        for _ in range(100):
            if not proc.exists():
                break
            time.sleep(0.1)
        require(not proc.exists(), "等待旧服务退出")
        if not daemon.exists() or read(daemon)["pid"] == info["pid"]:
            with log.open("ab") as out:
                subprocess.Popen(
                    args,
                    env=env,
                    cwd=home,
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=out,
                    start_new_session=True,
                )
        for _ in range(100):
            if daemon.exists() and read(daemon)["pid"] != info["pid"]:
                break
            time.sleep(0.2)
        time.sleep(2)
    info = discover()[1]
    require(desktop_account(info) == target, "远程账号核验失败")
    print("authenticated", flush=True)
    if config["resume"]:
        recover(info)
    print("verified", flush=True)


def desktop_window_address(host: str) -> str:
    import http.client

    library = _home() / "Library"
    log = library / "Logs/Antigravity/main.log"
    port_file = library / "Application Support/Antigravity/DevToolsActivePort"
    require(log.is_file() and port_file.is_file(), "等待 AGY 桌面的本地窗口接口和 SSH 连接日志")
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 524288))
        ports = re.findall(
            rb"\[SSH\] Connected to " + re.escape(host.encode()) + rb" at http://127\.0\.0\.1:(\d+)/",
            stream.read(),
        )
    require(ports, "未找到此 SSH 别名对应的 AGY 窗口")
    port = int(ports[-1])
    debug = int(port_file.read_text().splitlines()[0])
    require(0 < debug < 65536, "AGY 本地窗口端口无效")
    owners = subprocess.check_output(
        ["/usr/sbin/lsof", "-nP", f"-iTCP:{debug}", "-sTCP:LISTEN", "-t"], text=True
    ).split()
    require(len(owners) == 1, "无法确定窗口接口所属进程")
    command = subprocess.check_output(["/bin/ps", "-p", owners[0], "-o", "comm="], text=True).strip()
    require(command == "/Applications/Antigravity.app/Contents/MacOS/Antigravity", "窗口接口所属进程不符")
    conn = http.client.HTTPConnection("127.0.0.1", debug, timeout=3)
    try:
        conn.request("GET", "/json/list")
        pages = [
            p for p in json.load(conn.getresponse())
            if p["type"] == "page" and p["url"].startswith(f"http://127.0.0.1:{port}/")
        ]
    finally:
        conn.close()
    require(len(pages) == 1, "等待唯一的远程窗口")
    page = pages[0]["id"]
    require(re.fullmatch("[0-9a-fA-F]+", page), "窗口编号异常")
    return f"ws://127.0.0.1:{debug}/devtools/page/{page}"


def window_evaluate(ws, script: str, host: str):
    # 只传入 JSON 编码的主机别名，账号比对在本地完成。
    expression = "(" + script + ")(" + json.dumps(host) + ")"
    ws.send(json.dumps({"id": 1, "method": "Runtime.evaluate", "params": {
        "expression": expression, "returnByValue": True, "awaitPromise": True,
    }}))
    while True:
        reply = json.loads(ws.recv(timeout=6))
        if reply.get("id") == 1:
            require("result" in reply and not reply["result"].get("exceptionDetails"), "AGY 界面检查失败")
            return reply["result"]["result"].get("value")


WINDOW_ACCOUNT = r"""async host => {
    const visible = e => e && e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden';
    const buttons = () => Array.from(document.querySelectorAll('button')).filter(visible);
    const ssh = buttons().find(b => /^SSH[:：]/.test(b.title) && b.title.replace(/^SSH[:：]\s*/, '') === host);
    const settings = buttons().filter(b => ['设置','Settings'].includes(b.innerText.trim())
        && b.classList.contains('agy-button') && !b.closest('[role=dialog]'));
    if (!ssh || settings.length !== 1) return {status:'loading'};
    const button = settings[0];
    const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    const account = () => buttons().filter(b => b.closest('[role=dialog]') && b.innerText.length < 120 &&
         b.innerText.split('\n').some(line => email.test(line.trim())));
    const previous = document.activeElement;
    const opened = !account().length;
    if (opened) {
        if (previous?.matches('textarea,input,[contenteditable=true]') && document.hasFocus()
            && (previous.value ?? previous.innerText).trim()) return {status:'editing'};
        if (Array.from(document.querySelectorAll('[role="dialog"],[role="menu"],[aria-modal="true"]')).some(visible)) return {status:'busy'};
        button.click();
        for (let n=0; !account().length && n<8; ++n) await new Promise(resolve => setTimeout(resolve, 45));
    }
    const found = account();
    const names = found.flatMap(b=>b.innerText.split('\n').map(s=>s.trim()).filter(s=>email.test(s)));
    if (opened && found.length) {
        found[0].closest('[role=dialog]').dispatchEvent(new KeyboardEvent('keydown',
            {key:'Escape',code:'Escape',bubbles:true,cancelable:true}));
        for (let n=0; account().length && n<10; ++n) await new Promise(resolve=>setTimeout(resolve,40));
        if (previous?.isConnected && previous !== document.body && !account().length &&
            (document.activeElement===button || document.activeElement===document.body)) {
            previous.focus({preventScroll:true});
        }
    }
    return {status:names.length===1?'read':'unknown', email:names.length===1?names[0]:'',
            opened, closed:!account().length};
}"""

WINDOW_GUARD = r"""host => {
    const shown = e => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden';
    if (!Array.from(document.querySelectorAll('button')).some(b=>shown(b) && /^SSH[:：]/.test(b.title) && b.title.replace(/^SSH[:：]\s*/, '') === host))
        return '等待远程窗口';
    if (Array.from(document.querySelectorAll('[role=dialog],[role=menu],[aria-modal=true],.xterm,.monaco-editor')).some(shown))
        return '有弹窗、终端或编辑器，稍后再试';
    const editors = Array.from(document.querySelectorAll(
        'textarea,input:not([type=hidden]),[contenteditable=true]')).filter(shown);
    if (!editors.some(e=>e.matches('textarea,[contenteditable=true]')) ||
        editors.some(e => (e.value ?? e.innerText).trim() || e.querySelector('img,video,[contenteditable=false]'))
        || Array.from(document.querySelectorAll('input[type=file]')).some(e => e.files?.length) ||
        Array.from(document.querySelectorAll('button')).some(b=>shown(b) &&
            /移除附件|删除附件|移除图片|删除图片|Remove attachment|Remove image|停止录制|Stop recording/i.test(b.ariaLabel || b.title)))
        return '无法确认输入区为空，暂缓刷新';
    return 'safe';
}"""

WINDOW_REFRESH = """host => {
    const status = (""" + WINDOW_GUARD + """)(host);
    if (status !== 'safe') return status;
    window.location.reload();
    return 'refreshing';
}"""


def verify_desktop_window(host, target, selection, apply, check_local):
    import time

    from websockets.sync.client import connect

    address = desktop_window_address(host)
    marker = _base() / ("refresh-" + hashlib.sha256(host.encode()).hexdigest())
    key = hashlib.sha256(selection + address.encode()).hexdigest()
    with connect(address, proxy=None, open_timeout=3) as ws:
        state = window_evaluate(ws, WINDOW_ACCOUNT, host)
        require(state["status"] == "read", "等待窗口账号可读 " + state["status"])
        require(not state["opened"] or state["closed"], "等待设置菜单收起")
        if state["email"].casefold() == target:
            return
        require(apply, "远程窗口仍显示其他账号，未刷新")
        private(_base())
        require(not marker.exists() or marker.read_text() != key, "本次切换已请求刷新，等待窗口更新")
        check_local()
        require(desktop_window_address(host) == address, "窗口连接发生变化")
        # 同一次选择在同一个窗口最多刷新一次，检查和刷新在同一界面事件中执行。
        result = window_evaluate(ws, WINDOW_REFRESH, host)
        require(result == "refreshing", result)
        write_atomic(marker, key.encode())
        print("已请求刷新远程窗口，等待界面核验", flush=True)
    time.sleep(2)
    check_local()
    require(desktop_window_address(host) == address, "刷新期间窗口连接发生变化")
    with connect(address, proxy=None, open_timeout=3) as ws:
        state = window_evaluate(ws, WINDOW_ACCOUNT, host)
        require(state["status"] == "read" and state["email"].casefold() == target
                and (not state["opened"] or state["closed"]), "刷新后尚未核实窗口账号，请稍后再试")


def desktop_notice(host, message):
    # 通知只包含主机别名和固定文案，不转发账号、SSH 输出或会话内容。
    script = (
        'on run argv\n'
        'display notification (item 2 of argv) with title ("AGY · " & (item 1 of argv))\n'
        'end run'
    )
    result = subprocess.run(["/usr/bin/osascript", "-e", script, host, message], check=False, timeout=8)
    if result.returncode:
        print("macOS 未接受通知，请检查通知设置", file=sys.stderr, flush=True)


def desktop_watch(args):
    import datetime
    import time

    ssh_cmd(args.host, None, "")
    selection = _home() / ".cockpit_tools/current_account.json"
    command = [sys.executable, "-u", __file__, "desktop-sync", args.host, "--hostname", args.hostname,
               "--user", args.user, "--home", args.home]
    for name in ("apply", "verify_window", "interrupt", "resume", "watcher_session",
                 "timer_session", "subscriptions_only"):
        value = getattr(args, name)
        if value:
            command.append("--" + name.replace("_", "-"))
            if isinstance(value, str):
                command.append(value)

    def stamp():
        return selection.stat().st_mtime_ns if selection.is_file() else None

    def report(message, notify=False):
        print(datetime.datetime.now().isoformat(timespec="seconds"), message, flush=True)
        if notify and args.notify:
            desktop_notice(args.host, message)

    version = None
    next_check = 0
    pending = False
    failures = 0
    announced = False
    while True:
        current = stamp()
        if current == version and time.monotonic() < next_check:
            time.sleep(1)
            continue
        if current != version:
            version = current
            pending, failures, announced = True, 0, False
            if current is not None:
                report("正在同步账号" if args.apply else "正在核验账号", True)

        reason = "本机 AGY 或 Cockpit 账号尚未就绪"
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
            for line in child.stdout:
                event = line.strip()
                if event == "正在核验远程服务":
                    reason = "SSH 连接、目标身份或远程登录核验失败"
                elif event == "正在写入远程账号":
                    reason = "远程凭据更新或服务重启未完成"
                    pending = True
                elif event == "远程账号已切换":
                    pending = True
                    if not announced and stamp() == version:
                        report("远程账号已切换，正在恢复任务" if args.resume else "远程账号已切换，正在核验", True)
                        announced = True
                elif event == "正在核验窗口":
                    reason = "窗口忙碌或显示的账号尚未核实"
                elif event == "正在核验任务":
                    reason = "原会话任务尚未恢复"
                if event != "远程账号已切换":
                    report(event)
            success = child.wait() == 0
        if stamp() != version:
            continue
        if success:
            status = "服务和窗口账号一致" if args.verify_window else "服务账号一致"
            if args.resume:
                status += "，待恢复任务已核验"
            report(status, pending or failures >= 3)
            pending, failures, announced = False, 0, False
            delay = 300
        else:
            failures += 1
            delay = 4 if failures <= 6 else 30
            report(f"{reason}，{delay} 秒后重试", failures == 3)
        next_check = time.monotonic() + delay


def desktop_sync(args):
    import inspect

    require(args.agent == "agy", "desktop-sync 仅支持 AGY")
    require(not args.notify or args.watch, "--notify 需要 --watch")
    require(not args.subscriptions_only or args.timer_session, "--subscriptions-only 需要 --timer-session")
    require(not args.interrupt or args.apply, "--interrupt 需要 --apply")
    require(not args.resume or args.interrupt, "--resume 需要 --interrupt")
    for session in (args.watcher_session, args.timer_session):
        if session is not None:
            require(
                args.resume and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", session),
                "监听会话需要 --resume 和有效的会话 UUID",
            )
    require(
        not args.watcher_session or args.watcher_session != args.timer_session, "监听和巡检需指定不同会话"
    )
    require(sys.platform == "darwin", "请在运行 Cockpit Tools 的 Mac 上执行")
    if args.watch:
        return desktop_watch(args)
    # 安装和 SSH 部署共用单文件，只向远端发送所需的函数定义。
    source = "import fcntl,json,os,stat,subprocess,sys,tempfile\nfrom pathlib import Path\n"
    source += "\n".join(
        inspect.getsource(fn) for fn in (require, write_atomic, desktop_rpc, desktop_account, desktop_remote)
    )
    command = ssh_cmd(args.host, None, "python3 -I -c " + shlex.quote(source + "\ndesktop_remote()"))
    command[2:2] = ["-oServerAliveInterval=10", "-oServerAliveCountMax=2"]
    gemini = _home() / ".gemini"
    cockpit = _home() / ".cockpit_tools/current_account.json"
    require(cockpit.is_file(), "未找到 Cockpit Tools 当前账号")
    selection = cockpit.read_bytes()
    target = json.loads(selection)["email"].casefold()
    require(re.fullmatch(r"[^\s@]+@[^\s@]+", target), "Cockpit 账号无效")
    processes = subprocess.check_output(["/bin/ps", "-axo", "pid=,comm="], text=True)
    live = {
        int(row.split(None, 1)[0])
        for row in processes.splitlines()
        if row.endswith("/Antigravity.app/Contents/Resources/bin/language_server")
    }
    candidates = [
        p
        for p in (gemini / "antigravity/daemon").glob("hub_*.json")
        if json.loads(p.read_bytes())["pid"] in live
    ]
    require(candidates, "等待本机 AGY 桌面启动")
    active = max(candidates, key=lambda p: p.stat().st_mtime_ns)
    info = json.loads(active.read_bytes())

    def check_local():
        require(
            cockpit.read_bytes() == selection
            and json.loads(active.read_bytes()) == info
            and desktop_account(info) == target,
            "本机账号正在切换，请重试",
        )

    check_local()
    print("正在核验远程服务", flush=True)
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        try:
            print(json.dumps(vars(args)), file=child.stdin, flush=True)
            require(child.stdout.readline().strip() == "connected", "无法核实远程 SSH Hub")
            print(target, file=child.stdin, flush=True)
            answer = child.stdout.readline().strip()
            switching = answer == "ready" and args.apply
            if switching:
                unified = (gemini / "antigravity-unified-session").is_file()
                path = gemini / (
                    "antigravity-cli/antigravity-oauth-token-unified"
                    if unified
                    else "jetski-standalone-oauth-token"
                )
                data = json.loads(path.read_bytes())
                require(bool(data.get("unified")) == unified, "登录方式不符")
                if not data.get("id_token_email"):
                    data["id_token_email"] = _jwt_email(data.get("id_token", ""))
                payload = json.dumps(data)
                require(
                    identity(payload.encode()) == target and data["token"].get("access_token"),
                    "本机凭据和当前账号不匹配",
                )
                check_local()
                print("正在写入远程账号", flush=True)
                print(payload, file=child.stdin, flush=True)
                answer = child.stdout.readline().strip()
        finally:
            child.stdin.close()
        require(answer == "authenticated", "等待远程账号核验")
        check_local()
        if switching:
            print("远程账号已切换", flush=True)
        if args.verify_window:
            print("正在核验窗口", flush=True)
            verify_desktop_window(args.host, target, selection, args.apply, check_local)
        if args.resume:
            print("正在核验任务", flush=True)
        completed = child.stdout.readline().strip()
        require(child.wait() == 0 and completed == "verified", "同步尚未完成")
    check_local()
    if args.verify_window:
        print("本机、远程 AGY 服务和 SSH 窗口显示的账号一致")
    else:
        print("本机和远程 AGY 服务账号一致，未检查窗口")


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

    desktop = sub.add_parser("desktop-sync", help="核对或同步 Mac 与 Linux SSH Hub 的 AGY 桌面登录")
    desktop.add_argument("host", help="已信任的 SSH 别名")
    desktop.add_argument("--hostname", required=True, help="预期的远程 hostname")
    desktop.add_argument("--user", required=True, help="预期的远程系统用户")
    desktop.add_argument("--home", required=True, help="预期的远程用户主目录")
    desktop.add_argument("--apply", action="store_true", help="向远端发送当前账号的可续期凭据，必要时重启 Hub")
    desktop.add_argument("--watch", action="store_true", help="每秒检查选择变化，失败重试，每 5 分钟核验账号")
    desktop.add_argument("--notify", action="store_true", help="监测时发送 macOS 本地通知")
    desktop.add_argument("--subscriptions-only", action="store_true", help="指定会话只检查单聊和群聊订阅，跳过定时巡检")
    desktop.add_argument("--verify-window", action="store_true", help="检查 SSH 窗口显示的邮箱，配合 --apply 可安全刷新")
    desktop.add_argument("--interrupt", action="store_true", help="允许中断运行中的任务和终端")
    desktop.add_argument("--resume", action="store_true", help="请求原会话继续任务，可能消耗模型额度")
    desktop.add_argument("--watcher-session", help="钉钉 Python 监听会话 UUID")
    desktop.add_argument("--timer-session", help="钉钉订阅和三分钟巡检会话 UUID")

    return parser


def main(argv: list[str] | None = None) -> None:
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    agent = args.agent
    action = args.action

    if action == "desktop-sync":
        try:
            desktop_sync(args)
        except KeyboardInterrupt:
            raise SystemExit(130) from None
        return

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
