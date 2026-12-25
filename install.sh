#!/bin/sh
# One-line installer / upgrader / uninstaller for agy-manager (Linux & macOS).
# Local:  sh install.sh [--upgrade]
# Remote: curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh
#         curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --upgrade
#         curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --version v1.0.0
set -eu
umask 077

REPO="${AGY_MANAGER_REPO:-Zhangs-11/agy-manager}"
VERSION=""
UPGRADE=0
UNINSTALL=0
PURGE=0

usage() {
    cat <<'EOF'
Usage: sh install.sh [OPTIONS]

Options:
  --upgrade         Upgrade an existing agy-manager installation (keeps saved accounts & key)
  --version TAG     Install a specific GitHub release tag (e.g. v1.0.0) with SHA-256 verification
  --uninstall       Uninstall agy-manager launchers and runtime (keeps saved accounts & key)
  --purge           With --uninstall, also remove encrypted accounts and encryption key
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --upgrade)
            UPGRADE=1
            ;;
        --version)
            shift
            [ "$#" -gt 0 ] || { echo "Error: --version requires a tag (e.g. v1.0.0)" >&2; exit 2; }
            VERSION="$1"
            ;;
        --uninstall)
            UNINSTALL=1
            ;;
        --purge)
            PURGE=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

if [ "$UNINSTALL" -eq 1 ]; then
    BIN_DIR="$HOME/.local/bin"
    BASE_DIR="$HOME/.local/share/agy-manager"
    KEY_FILE="$HOME/.config/agy-manager/key"
    if [ -x "$BIN_DIR/agy-manager" ]; then
        if [ "$PURGE" -eq 1 ]; then
            "$BIN_DIR/agy-manager" uninstall --purge
        else
            "$BIN_DIR/agy-manager" uninstall
        fi
        exit 0
    fi
    for cmd in agy-manager agy-login agy-list agy-switch agy-usage agy-run; do
        target="$BIN_DIR/$cmd"
        if [ -f "$target" ] && [ ! -L "$target" ] && head -n 2 "$target" | grep -q '^# agy-manager v1$'; then
            rm -f "$target"
        fi
    done
    rm -f "$BASE_DIR/manager.py"
    rm -rf "$BASE_DIR/venv"
    if [ "$PURGE" -eq 1 ]; then
        rm -f "$KEY_FILE"
        rm -rf "$BASE_DIR"
        echo "已卸载 agy-manager 并清除所有已保存的加密账号与密钥。"
    else
        echo "已卸载 agy-manager。加密账号与密钥已保留（如需彻底清除请加 --purge）。"
    fi
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: 需要 Python 3.9 或更高版本，请先安装 python3。" >&2
    exit 1
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else "需要 Python 3.9 或更高版本")'

if ! command -v agy >/dev/null 2>&1 && [ ! -x "$HOME/.local/bin/agy" ]; then
    echo "提示: 当前未检测到 Google Antigravity CLI (agy)。使用 agy 账号功能前请先安装 agy：" >&2
    echo "      https://antigravity.google/docs/install/?tab=cli" >&2
fi

SCRIPT_DIR=""
if [ -f "$0" ]; then
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fi

TMP_DIR=""
cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

MANAGER_SRC=""
if [ -z "$VERSION" ] && [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/manager.py" ]; then
    MANAGER_SRC="$SCRIPT_DIR/manager.py"
elif [ -z "$VERSION" ] && [ -f "./manager.py" ]; then
    MANAGER_SRC="./manager.py"
else
    if ! command -v curl >/dev/null 2>&1; then
        echo "Error: 远程安装需要 curl，请先安装 curl 或下载源码包后本地运行 sh install.sh。" >&2
        exit 1
    fi
    TMP_DIR=$(mktemp -d)
    if [ -n "$VERSION" ]; then
        VER_NUM="${VERSION#v}"
        ARCHIVE="agy-manager-${VER_NUM}.tar.gz"
        BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
        echo "正在下载 ${ARCHIVE} (${VERSION}) ..."
        curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
        curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
        echo "正在校验 SHA-256 ..."
        expected=$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")
        if [ -z "$expected" ]; then
            echo "Error: SHA256SUMS 中未找到 ${ARCHIVE}" >&2
            exit 1
        fi
        actual=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${TMP_DIR}/${ARCHIVE}")
        if [ "$actual" != "$expected" ]; then
            echo "Error: SHA-256 校验失败 (expected=${expected}, actual=${actual})" >&2
            exit 1
        fi
        tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
        MANAGER_SRC=$(find "${TMP_DIR}" -maxdepth 2 -name manager.py -type f | head -n 1)
    else
        RAW_URL="https://raw.githubusercontent.com/${REPO}/main/manager.py"
        echo "正在从 GitHub 下载最新版 agy-manager ..."
        curl -fsSL "${RAW_URL}" -o "${TMP_DIR}/manager.py"
        MANAGER_SRC="${TMP_DIR}/manager.py"
    fi
    if [ -z "$MANAGER_SRC" ] || [ ! -f "$MANAGER_SRC" ]; then
        echo "Error: 未找到 manager.py" >&2
        exit 1
    fi
fi

PYTHON_BIN="python3"
check_runtime() {
    "$1" -c 'import cryptography' || return 1
    if [ "$(uname -s)" = Darwin ]; then
        "$1" -c 'from importlib.metadata import version; raise SystemExit(int(version("websockets").split(".")[0]) < 15)'
    fi
}
if ! check_runtime python3 >/dev/null 2>&1; then
    VENV_DIR="$HOME/.local/share/agy-manager/venv"
    mkdir -p "$HOME/.local/share/agy-manager"
    chmod 700 "$HOME/.local/share/agy-manager"
    if [ ! -x "$VENV_DIR/bin/python" ]; then
        echo "正在为缺少的 Python 依赖创建独立虚拟环境..."
        if ! python3 -m venv "$VENV_DIR"; then
            echo "Error: 创建 venv 失败。Debian/Ubuntu 请先运行 sudo apt install python3-venv，或手动安装 pip3 install --user 'cryptography>=41'。" >&2
            exit 1
        fi
    fi
    PYTHON_BIN="$VENV_DIR/bin/python"
    if ! check_runtime "$PYTHON_BIN" >/dev/null 2>&1; then
        "$PYTHON_BIN" -m pip install --quiet 'cryptography>=41' 'websockets>=15; sys_platform == "darwin"'
    fi
fi

if [ "$UPGRADE" -eq 1 ]; then
    "$PYTHON_BIN" "$MANAGER_SRC" install --upgrade
else
    "$PYTHON_BIN" "$MANAGER_SRC" install
fi

case ":${PATH:-}:" in
    *":$HOME/.local/bin:"*) ;;
    *)
        echo '若当前终端找不到命令，请执行: export PATH="$HOME/.local/bin:$PATH"'
        ;;
esac
