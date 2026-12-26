# agy-manager

[English](README.en.md) · [交给 AI Agent 自动安装](AGENT_INSTALL.md) · [Releases](https://github.com/Zhangs-11/agy-manager/releases)

面向 **Google Antigravity CLI（`agy`）** 的纯终端多账号管理工具，同时兼容 **OpenAI Codex CLI（`codex`）** 与 **Claude Code（`claude`）**。支持 **Linux** 和 **macOS**，不依赖 Cockpit Tools 或桌面环境，让你在同一台或多台服务器之间隔离保存、快速切换并经 SSH 安全同步已授权账号，**不影响原有 AGY 桌面端及默认登录**。

## 核心能力

- **纯终端、零桌面依赖**：适用于无图形界面的 Linux 远程服务器和 macOS 终端。
- **多账号隔离与一键切换**：每个账号别名拥有独立的隔离运行目录与历史配置，本地凭据采用 `Fernet`（AES-128-CBC + HMAC-SHA256）加密保存，不覆写系统默认登录。
- **跨服务器 SSH 同步**：在一台机器完成首次浏览器/设备码授权后，可通过 `deploy` 与 `sync` 将单个账号的加密凭据经 SSH 标准输入传给其他已信任服务器，免去在每台服务器反复退出、重新验证登录的麻烦。
- **实时额度与状态核验**：支持 `agy-usage` 查询额度与 `status` 独立核验登录有效性。
- **多 Agent 兼容**：默认管理 `agy`（提供 `agy-login` / `agy-list` / `agy-switch` / `agy-usage` / `agy-run` 快捷命令），通过 `--agent codex` / `--agent claude` 也可管理 Codex CLI 和文件凭据模式的 Claude Code。

## 一键安装 / 升级 / 卸载

前置条件：本人独占的系统用户、Python 3.9+、OpenSSH 客户端（跨机同步时需要），以及对应的 CLI（如 [Google Antigravity CLI](https://antigravity.google/docs/install/?tab=cli)）。缺少 `cryptography` 库时，安装脚本会自动在 `~/.local/share/agy-manager/venv` 中创建独立虚拟环境安装，不污染系统 Python。

### 方式一：一条命令安装（推荐）

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
agy-manager --version
```

安装指定 Release 版本并自动校验 `SHA256SUMS`：

```sh
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --version v1.0.0
```

> 安装脚本不会修改你的 `.bashrc` / `.zshrc`。如果新终端找不到命令，请把 `export PATH="$HOME/.local/bin:$PATH"` 写入你的 shell 启动文件。

### 方式二：从源码或 Release 压缩包本地安装

```sh
git clone https://github.com/Zhangs-11/agy-manager.git
cd agy-manager
sh install.sh
```

### 方式三：交给 AI Agent 帮你安装

直接把本仓库链接 `https://github.com/Zhangs-11/agy-manager` 发给 Claude Code / Codex / Antigravity，让它阅读 [AGENT_INSTALL.md](AGENT_INSTALL.md) 即可自动完成安装、验证和 PATH 检查（不会触碰你现有的登录态）。

### 升级与卸载

```sh
# 升级（保留所有已保存的加密账号与密钥）
curl -fsSL https://raw.githubusercontent.com/Zhangs-11/agy-manager/main/install.sh | sh -s -- --upgrade

# 卸载程序与命令入口（默认保留加密账号和密钥）
agy-manager uninstall
# 或在源码目录执行：sh uninstall.sh

# 彻底卸载并删除所有已保存的加密账号与密钥（不可恢复）
agy-manager uninstall --purge
```

---

## 快速上手（Antigravity CLI）

### 1. 保存现有账号或登录新账号

如果当前机器已经登录过默认 `agy`：

```sh
agy-manager save work
agy-switch work
agy-manager status
agy-usage
agy-run
```

添加第二个 Google 账号（隔离目录中完成 OAuth 授权，不影响默认登录）：

```sh
agy-login personal
```

> 按 AGY 官方提示在浏览器打开授权链接，将授权码粘回发起登录的终端。请勿把授权码发给他人。

### 2. 查看、切换与独立启动会话

```sh
agy-list                      # 列出已保存账号（* 表示当前已选）
agy-switch                    # 交互选择账号
agy-switch personal           # 直接切换到 personal
agy-usage                     # 查询当前选中账号额度
agy-run                       # 使用当前选中账号启动独立会话
agy-run -- -c                 # 继续该账号在本工具中的上一条会话
agy-run --account work        # 单次指定账号运行，不改当前默认选中
agy-manager remove personal   # 删除不再使用的账号别名
```

- 直接运行原生 `agy` 仍沿用原有系统配置和桌面端登录，互不干扰。
- 每个账号别名拥有独立的运行 `HOME`，当前工作目录不变；在子命令中使用 `~` 或 `$HOME` 时指向该账号的隔离目录。

---

## 跨服务器 SSH 同步

适用于把本机已授权的账号安全同步到你自己有权限使用的 Linux/macOS 服务器（示例中的 `server-b` 替换为你的 `~/.ssh/config` 主机别名）：

1. 先手动 `ssh server-b` 确认主机指纹已信任且已配置免密登录，且目标服务器已安装 `agy`（或 `codex` / `claude`）。
2. 在来源机器部署工具并同步单个账号：

```sh
# 1）远程部署 agy-manager（目标机器已有 python3 + cryptography 时可直接用；否则登录目标机跑一键安装命令）
agy-manager deploy server-b
# 升级远程版本：agy-manager deploy server-b --upgrade

# 2）同步单个账号到目标服务器（会核对主机名、用户名与目录，输入别名二次确认）
agy-manager sync server-b work
```

3. 在目标服务器同一系统用户下直接使用：

```sh
export PATH="$HOME/.local/bin:$PATH"
agy-list
agy-switch work
agy-usage
agy-run
```

> 如果 SSH 登录后的 `$HOME` 与实际业务目录不同，可在 `deploy` 和 `sync` 后同时追加 `--home /绝对路径`（目录必须属于该 SSH 用户）。

---

## 可选的 AGY 桌面账号同步

`desktop-sync` 单独处理 Mac 上 Cockpit Tools 选中的 AGY 桌面账号。它不读取 `agy-list` 的账号库。上面的 CLI 命令仍然保持隔离。桌面同步依赖 AGY 内部接口，仅适用于已登录、正在运行的 Mac 桌面端和 Linux Remote SSH Hub。远端需要 Python 3.9+、文件登录和本人独占的系统用户。首次登录和授权请在 AGY 内完成。

先通过已信任的 SSH 连接确认远端的主机名、系统用户和主目录。将示例中的四个值换成自己的实际值。先核验两端正在使用的账号。

```sh
ssh server-b 'hostname; id -un; echo "$HOME"'
agy-manager desktop-sync server-b --hostname linux-b --user alice --home /home/alice
```

默认只核验一次。按需在第二条命令后追加参数。

| 参数 | 行为 |
| --- | --- |
| `--apply` | 账号不同时向远端传输当前登录，并在必要时重启 SSH Hub。检测到活动会话、后台任务或终端时暂停切换。 |
| `--watch` | 每秒检查 Cockpit 选择，前 6 次失败后间隔 4 秒重试，随后间隔 30 秒。成功后每 5 分钟重新核验，选择变化时立即重新检查。按 Ctrl+C 停止。与 `--apply` 一起使用时，今后选中的账号也会同步。 |
| `--watch --notify` | 通过 macOS 本地通知报告开始、远程切号、核验完成和连续三次未完成的阶段。正常的周期检查保持静默，通知不包含邮箱或会话内容。 |
| `--subscriptions-only` | 配合 `--timer-session` 使用。检查指定会话的单聊和群聊订阅，跳过三分钟巡检历史，适用于已经停用巡检的会话。 |
| `--verify-window` | 同时核对远程窗口设置里显示的邮箱。配合 `--apply` 时，服务账号一致但窗口仍显示旧账号才会尝试刷新。 |
| `--apply --interrupt` | 允许中断运行中的任务和终端。未保存的工作可能丢失。 |
| `--apply --interrupt --resume` | 切换前记录任务，切换后通过远端 agentapi 请求原会话继续，可能消耗额度。只在信任所有活动会话时启用。 |

使用 `--resume` 时，可用 `--watcher-session UUID` 指定运行 dingtalk_watcher.py 的会话，用 `--timer-session UUID` 指定运行 dws 订阅和每三分钟巡检的会话。只检查切换前存在的任务。恢复请求要求禁止外发、发布和业务写入，提示词本身无法强制限制工具权限。进度检查不能保证任务完成或恢复原终端。待恢复记录保存在远端 `~/.gemini/agy-manager-recovery.json`，可用相同命令再次核验。

**启用前请确认所有可能选中的账号都允许在该服务器使用。** 请只保留一个自动切号工具。凭据通过 SSH 标准输入传输。远端 AGY 会在 `~/.gemini` 中使用明文凭据文件，工具会保留被覆盖文件的 `.previous` 备份。远端同一系统用户和 root 能读取可续期凭据。请勿分享这些文件、个人命令或会话 ID。工具支持远端独立文件登录的传统和统一模式，遇到远端共享统一登录标记会停止写入。

### 核验 SSH 窗口

在 Mac 上安装或升级后，使用 AGY 窗口中显示的 SSH 别名。以下命令只核验一次，会短暂打开并收起设置菜单。

```sh
agy-manager desktop-sync server-b --hostname linux-b --user alice --home /home/alice --verify-window
```

需要持续同步时，在同一命令后追加 `--apply --watch`。Mac 安装脚本会检查 `websockets>=15`。窗口核验依赖 AGY 已开启的本机调试接口、连接日志和中英文设置菜单。工具不会主动开启调试端口。找不到唯一窗口、窗口正在加载或账号无法读取时，命令会报告未完成。此时远程服务可能已切换。

刷新前会再次核对当前账号和窗口。检测到草稿、附件、弹窗、终端或编辑器时暂缓刷新。每次选择在同一窗口最多自动刷新一次。界面识别依赖 AGY 版本，重要内容请先保存。

## 多 Agent 兼容（Codex CLI & Claude Code）

通过 `--agent` 参数即可使用同一套加密库与 SSH 同步流程管理 **Codex CLI** 和 **Claude Code**（数据隔离保存在 `~/.local/share/agy-manager/agents/<agent>/`，与 `agy` 互不冲突）：

### OpenAI Codex CLI（Linux & macOS 均支持）

工具在隔离的 `CODEX_HOME` 中启用 `cli_auth_credentials_store = "file"`，不触碰默认 `~/.codex` 或系统钥匙串：

```sh
# 终端设备码登录（适合无浏览器服务器）
agy-manager --agent codex login work
# 或导入本机文件凭据 ~/.codex/auth.json
agy-manager --agent codex save work

agy-manager --agent codex list
agy-manager --agent codex switch work
agy-manager --agent codex status
agy-manager --agent codex run -- "explain this repo"

# 同步到另一台服务器
agy-manager --agent codex sync server-b work
```

### Claude Code CLI（Linux 文件凭据模式）

工具通过 `CLAUDE_CONFIG_DIR` 隔离管理 `.credentials.json`：

```sh
agy-manager --agent claude login work
agy-manager --agent claude save work
agy-manager --agent claude list
agy-manager --agent claude switch work
agy-manager --agent claude status
agy-manager --agent claude run
agy-manager --agent claude sync server-b work
```

> **平台说明**：在 Linux 服务器上 Claude Code 将 OAuth 凭据写入 `.credentials.json`，可完整支持保存、切换与跨机同步；在 macOS 上 Claude Code 默认把 OAuth 令牌存放在系统钥匙串中，不生成 `.credentials.json`，因此 Claude 多账号文件同步主要面向 Linux 服务器环境。

---

## CLI 账号库的安全模型与故障处理

- **加密存储与权限**：加密账号位于 `~/.local/share/agy-manager/`（`*.enc` 及 `agents/*/*.enc`），密钥位于 `~/.config/agy-manager/key`，目录权限强制 `0700`、文件权限强制 `0600`。不要在多人共享同一 Linux 用户的账号下保存私人凭据；同一系统用户及 `root` 可访问本地密钥。
- **最小化明文窗口**：运行时按需将单个账号释放到隔离目录，退出时自动回写续期后的新凭据并删除明文文件。若进程被强杀或断电残留了明文登录文件，工具会主动中止并打印路径，请先确认无残留进程后再核对处理。
- **SSH 安全约束**：强制 `BatchMode=yes`、`StrictHostKeyChecking=yes`、`ForwardAgent=no`，仅传输选中的单个账号凭据，不上传项目文件或整套账号库，也不修改目标服务器默认登录。
- **隐私提醒**：严禁分享或提交 `~/.local/share/agy-manager/`、`~/.config/agy-manager/key`、OAuth 授权码或明文登录文件。

## 开发与测试

```sh
python3 -m unittest discover -s tests -v
```

测试全部在隔离临时 `HOME` 中使用真实 `cryptography` 加密与真实安装脚本运行，不修改本机现有登录态。

## 搜索关键词 / Search Keywords

Antigravity CLI multi-account manager, agy-manager, agy account switcher Linux macOS, Antigravity SSH sync OAuth token, Codex CLI multi-account switcher, Claude Code Linux multi-account manager, terminal AI coding agent account manager, AGY 多账号管理, Antigravity 终端切换账号, 跨服务器同步 AGY 账号, Codex 多账号切换

## License

[MIT](LICENSE)
