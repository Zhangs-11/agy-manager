import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGER = ROOT / "manager.py"
INSTALL_SH = ROOT / "install.sh"
UNINSTALL_SH = ROOT / "uninstall.sh"


def _run_manager(home: Path, *args: str, stdin_bytes: bytes | None = None, extra_env: dict[str, str] | None = None):
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PATH"] = f"{home / '.local/bin'}:{env.get('PATH', '')}"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(MANAGER), *args],
        input=stdin_bytes,
        env=env,
        capture_output=True,
        check=False,
    )


def _sample_jwt(email: str) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode("ascii")
    payload = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode("ascii")
    return f"{header}.{payload}.sig"


class AgyManagerIsolatedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-manager-test-")
        self.home = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_help_and_version(self) -> None:
        ver = _run_manager(self.home, "--version")
        self.assertEqual(ver.returncode, 0, ver.stderr.decode(errors="replace"))
        self.assertIn("1.0.0", ver.stdout.decode())

        hlp = _run_manager(self.home, "--help")
        self.assertEqual(hlp.returncode, 0)
        text = hlp.stdout.decode()
        for sub in ("install", "uninstall", "list", "login", "save", "switch", "status", "usage", "run", "remove", "deploy", "sync"):
            self.assertIn(sub, text)

    def test_desktop_sync_requires_explicit_permissions(self) -> None:
        base = ("desktop-sync", "localhost", "--hostname", os.uname().nodename,
                "--user", str(os.getuid()), "--home", str(self.home))
        for flags, message in (
            (("--interrupt",), "--interrupt 需要 --apply"),
            (("--apply", "--resume"), "--resume 需要 --interrupt"),
            (("--timer-session", "invalid"), "UUID"),
            (("--notify",), "--notify 需要 --watch"),
            (("--subscriptions-only",), "--subscriptions-only 需要 --timer-session"),
        ):
            with self.subTest(flags=flags):
                result = _run_manager(self.home, *base, *flags)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr.decode())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_desktop_sync_is_read_only_by_default(self) -> None:
        from manager import build_parser

        args = build_parser().parse_args([
            "desktop-sync", "localhost", "--hostname", os.uname().nodename,
            "--user", str(os.getuid()), "--home", str(self.home),
        ])
        self.assertFalse(any((args.apply, args.interrupt, args.resume, args.watch, args.verify_window)))

    def test_window_verification_does_not_grant_write_access(self) -> None:
        from manager import build_parser

        args = build_parser().parse_args([
            "desktop-sync", "localhost", "--hostname", os.uname().nodename,
            "--user", str(os.getuid()), "--home", str(self.home), "--verify-window", "--watch", "--notify",
        ])
        self.assertTrue(args.verify_window and args.watch and args.notify)
        self.assertFalse(args.apply or args.interrupt or args.resume)

    def test_window_check_requires_local_desktop_before_ssh(self) -> None:
        result = _run_manager(self.home, "desktop-sync", "localhost", "--hostname", os.uname().nodename,
                              "--user", str(os.getuid()), "--home", str(self.home), "--verify-window")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cockpit Tools", result.stderr.decode())
        self.assertFalse((self.home / ".local").exists())

    def test_install_upgrade_uninstall_and_purge_lifecycle(self) -> None:
        env = os.environ.copy()
        env["HOME"] = str(self.home)

        # 1. Local sh install.sh
        proc = subprocess.run(["sh", str(INSTALL_SH)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        bin_dir = self.home / ".local/bin"
        for cmd in ("agy-manager", "agy-login", "agy-list", "agy-switch", "agy-usage", "agy-run"):
            launcher = bin_dir / cmd
            self.assertTrue(launcher.is_file(), f"missing launcher {cmd}")
            self.assertEqual(stat.S_IMODE(launcher.lstat().st_mode), 0o700)

        # 2. Installed launcher works directly
        run_env = {**env, "PATH": f"{bin_dir}:{env.get('PATH', '')}"}
        ver = subprocess.run([str(bin_dir / "agy-manager"), "--version"], env=run_env, capture_output=True, text=True)
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertIn("1.0.0", ver.stdout)

        lst = subprocess.run([str(bin_dir / "agy-list")], env=run_env, capture_output=True, text=True)
        self.assertEqual(lst.returncode, 0, lst.stderr)
        self.assertIn("尚未保存 agy 账号", lst.stdout)

        # 3. Different version blocks plain install, succeeds with --upgrade
        installed_prog = self.home / ".local/share/agy-manager/manager.py"
        original_bytes = installed_prog.read_bytes()
        installed_prog.write_bytes(original_bytes + b"\n# older marker\n")

        blocked = subprocess.run(["sh", str(INSTALL_SH)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("--upgrade", blocked.stderr)

        upgraded = subprocess.run(["sh", str(INSTALL_SH), "--upgrade"], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
        self.assertEqual(installed_prog.read_bytes(), original_bytes)

        # 4. Create a real encrypted dummy marker to verify default uninstall preserves data
        base = self.home / ".local/share/agy-manager"
        sentinel = base / "keep.enc"
        sentinel.write_bytes(b"placeholder")

        uninst = subprocess.run(["sh", str(UNINSTALL_SH)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(uninst.returncode, 0, uninst.stderr)
        self.assertFalse((bin_dir / "agy-manager").exists())
        self.assertFalse(installed_prog.exists())
        self.assertTrue(sentinel.exists(), "default uninstall must preserve encrypted accounts")

        # 5. Reinstall then uninstall --purge removes everything cleanly
        reinst = subprocess.run(["sh", str(INSTALL_SH)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(reinst.returncode, 0, reinst.stderr)
        purged = subprocess.run([str(bin_dir / "agy-manager"), "uninstall", "--purge"], env=run_env, capture_output=True, text=True)
        self.assertEqual(purged.returncode, 0, purged.stderr)
        self.assertFalse(base.exists())

    def test_real_fernet_encryption_permissions_and_multi_agent_storage(self) -> None:
        # Exercise real Fernet encryption, permissions, duplicate-email guards, and remove across agents
        sys.path.insert(0, str(ROOT))
        import manager  # noqa: E402

        old_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        try:
            # AGY roundtrip
            agy_payload = json.dumps(
                {
                    "auth_method": "consumer",
                    "id_token_email": "alice@example.invalid",
                    "token": {"refresh_token": "rt_synthetic_agy_001"},
                }
            ).encode("utf-8")
            manager.save_account("work", agy_payload, "agy")
            key_path = self.home / ".config/agy-manager/key"
            enc_path = self.home / ".local/share/agy-manager/work.enc"
            self.assertEqual(stat.S_IMODE(key_path.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(enc_path.lstat().st_mode), 0o600)
            self.assertNotIn(b"rt_synthetic_agy_001", enc_path.read_bytes())
            self.assertEqual(manager.read_account("work", "agy"), agy_payload)

            # Duplicate email under another alias is rejected
            with self.assertRaises(SystemExit) as ctx:
                manager.save_account("work2", agy_payload, "agy")
            self.assertIn("已保存为 work", str(ctx.exception))

            # Codex roundtrip (isolated under agents/codex)
            codex_payload = json.dumps(
                {
                    "tokens": {
                        "refresh_token": "rt_synthetic_codex_001",
                        "id_token": _sample_jwt("dev@example.invalid"),
                    }
                }
            ).encode("utf-8")
            manager.save_account("main", codex_payload, "codex")
            self.assertEqual(manager.identity(manager.read_account("main", "codex"), "codex"), "dev@example.invalid")
            self.assertTrue((self.home / ".local/share/agy-manager/agents/codex/main.enc").is_file())

            # Claude roundtrip (isolated under agents/claude)
            claude_payload = json.dumps(
                {
                    "format": "claude-credentials-v1",
                    "email": "claude@example.invalid",
                    "credentials": {"claudeAiOauth": {"refreshToken": "rt_synthetic_claude_001"}},
                }
            ).encode("utf-8")
            manager.save_account("team", claude_payload, "claude")
            self.assertEqual(manager.identity(manager.read_account("team", "claude"), "claude"), "claude@example.invalid")

            # CLI list works for all 3 agents cleanly
            for agent, expected in (("agy", "alice@example.invalid"), ("codex", "dev@example.invalid"), ("claude", "claude@example.invalid")):
                res = _run_manager(self.home, "--agent", agent, "list")
                self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))
                self.assertIn(expected, res.stdout.decode())

            # Remove account works and refuses if live plaintext token exists
            live_token = self.home / ".local/share/agy-manager/profiles/work/.gemini/antigravity-cli/antigravity-oauth-token"
            live_token.parent.mkdir(parents=True, exist_ok=True)
            live_token.write_bytes(b"{}")
            blocked_rm = _run_manager(self.home, "remove", "work", "--yes")
            self.assertNotEqual(blocked_rm.returncode, 0)
            live_token.unlink()

            ok_rm = _run_manager(self.home, "remove", "work", "--yes")
            self.assertEqual(ok_rm.returncode, 0, ok_rm.stderr.decode(errors="replace"))
            self.assertFalse(enc_path.exists())

            # Corrupt ciphertext triggers friendly error, not traceback
            bad_enc = self.home / ".local/share/agy-manager/corrupt.enc"
            bad_enc.write_bytes(b"not-valid-fernet-token")
            os.chmod(bad_enc, 0o600)
            res = _run_manager(self.home, "list")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("无法解密账号 corrupt", res.stderr.decode(errors="replace"))
            self.assertNotIn("Traceback", res.stderr.decode(errors="replace"))
        finally:
            if old_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = old_home

    def test_validation_guards_and_real_cli_isolation(self) -> None:
        # Invalid alias rejected
        bad_alias = _run_manager(self.home, "save", "../evil")
        self.assertNotEqual(bad_alias.returncode, 0)

        # Invalid SSH host and remote home rejected before calling ssh
        bad_host = _run_manager(self.home, "deploy", "--", "-oProxyCommand=evil")
        self.assertNotEqual(bad_host.returncode, 0)
        self.assertIn("SSH 配置别名", bad_host.stderr.decode(errors="replace"))

        bad_host2 = _run_manager(self.home, "deploy", "bad host;id")
        self.assertNotEqual(bad_host2.returncode, 0)
        self.assertIn("SSH 配置别名", bad_host2.stderr.decode(errors="replace"))

        bad_home = _run_manager(self.home, "deploy", "server-b", "--home", "/tmp/../etc")
        self.assertNotEqual(bad_home.returncode, 0)
        self.assertIn("远程 HOME 路径无效", bad_home.stderr.decode(errors="replace"))

        # Oversized receive payload rejected cleanly
        oversized = _run_manager(self.home, "receive", "work", stdin_bytes=b"x" * 70000)
        self.assertNotEqual(oversized.returncode, 0)
        self.assertIn("超出大小限制", oversized.stderr.decode(errors="replace"))

        # Usage on non-agy prints friendly message
        codex_usage = _run_manager(self.home, "--agent", "codex", "usage")
        self.assertNotEqual(codex_usage.returncode, 0)
        self.assertIn("codex-usage-inspector", codex_usage.stderr.decode(errors="replace"))

        # Real installed CLI binaries (if present on host) are never given real HOME credentials
        if shutil.which("agy") or (Path.home() / ".local/bin/agy").is_file():
            res = _run_manager(self.home, "save", "work")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("未找到默认 agy 登录凭据文件", res.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
