# SafeBox v0.2

让 AI 在一份**副本**里改代码、跑测试。改完先独立验收，再由你看 diff 批准，才会写回真项目。

> **接入前必看**：把 SafeBox 接到 OpenCode / Claude Code 等 AI 客户端时，**请务必先关掉客户端自带的文件读写和终端（Shell）工具**。SafeBox 不会自动禁用客户端原生工具；如果不关，AI 可以绕过沙箱直接改动你的真实项目。

![SafeBox demo: an agent deletes and rewrites files in the copy, the diff is reviewed, rollback leaves the project untouched, and a verified change is approved](demo.gif)

上面这段是一次真实运行的录屏：代理脚本删掉 `notes.md`、清空 `todo.py`，改动只留在副本里；看完 diff 后 `rollback`，原项目不动。后半段是一次通过验收、由人输入校验码后写回的修改。演示用的是 `local` 适配器，它只是复制文件夹，不是安全隔离。

- 只用 Python 3.10+ 标准库，没有运行时依赖
- AI 通过 MCP 使用原来的 6 个工具，外加 `safebox_run`、`safebox_diff`、`safebox_rollback`、`safebox_commit`；没有 shell，也没有“提交”权限
- 任务状态和全部操作记录只存在一个 SQLite 文件里，可以离线回放

## 流程

```text
你的项目 ──过滤密钥──▶ 原始副本 ──▶ 沙箱 ◀── AI（MCP，6 个工具）
                                      │
        safebox_commit（AI 发起）或 safebox verify（你发起）：导出改动，在全新沙箱里跑测试
                         FAIL：报告退回给 AI，它接着改
                                      │ PASS
                         safebox approve：你看 diff，输入校验码
                                      │ 再查一遍原文件有没有被你改过
你的项目 ◀──────────── 写回 ──────────┘
```

| 文件 | 负责什么 |
| --- | --- |
| `safebox/ledger.py` | SQLite 账本、状态机、回放 |
| `safebox/policy.py` | 路径检查、密钥黑名单、`.gitignore` |
| `safebox/profiles.py` | `run_command` 能跑哪些命令、能带哪些参数 |
| `safebox/proc.py` | 启动进程：超时、杀进程树、限制输出 |
| `safebox/workspace.py` | 扫描文件、算哈希、生成 diff |
| `safebox/sandbox.py` | Docker / 本地副本 / microsandbox（占位） |
| `safebox/verifier.py` | 独立验收 |
| `safebox/gateway.py` | 唯一能改状态、能写回项目的地方 |
| `safebox/mcp_server.py`、`cli.py` | 给 AI 的入口、给你的入口 |
| `safebox/mcp_bridge.py`、`bridge_translator.py` | 本地 MCP 桥（bash→PowerShell 翻译、三档权限、本机审批与审计） |
| `safebox/bridge_gui.py`、`bridge_native_ui.py` | 单窗口原生桌面控制端（白瓷 / 暖纸 / 碧蓝三套浅色主题） |


## 本地 MCP 桥与桌面端（v0.2 新增）

除了代码沙箱，v0.2 新增了**本地 MCP 桥**，让云端或跨平台 AI 按标准 MCP 协议安全调用本机 Windows 环境（详细说明见 [`docs/LOCAL_MCP_BRIDGE.md`](docs/LOCAL_MCP_BRIDGE.md)）：

- **4 个 MCP 工具**：`translate_command`（bash → PowerShell 5.1 干跑翻译）、`submit_command`、`get_command_status`、`list_jobs`；**不暴露任何远端批准接口**。
- **三档权限模式**（`safebox bridge serve`）：
  - `strict`（默认）：每条命令均需本机人工审批；
  - `readonly-auto`（`--auto-approve-readonly`）：严格只读且低风险命令自动放行，写操作仍需人工批准；
  - `yolo`（`--yolo`）：策略允许的命令自动执行，但策略黑名单中的高危/毁灭级命令（如格式化磁盘、删除根目录、读取 `.env`）仍硬拦截，且全程记录 `audit.jsonl`。
- **仅监听回环与鉴权**：HTTP 模式只绑定 `127.0.0.1`，强制 Bearer 令牌（支持 `--rotate-token` 一键轮换）并校验 `Host` 与 `Origin`。
- **本机交互审批台与原生桌面软件**：
  - 命令行交互审批：`safebox bridge watch`（低风险按 `y` 一键放行，中高风险仍需输入 6 位校验码）；
  - 原生桌面端：双击根目录 `install_local_bridge.bat` 安装 `.[gui]` 并在桌面生成 `SafeBox桥` 快捷方式（或运行 `safebox bridge gui`），单窗口集成模式切换、一键启停、临时隧道地址与掩码令牌复制、内嵌审批队列和可折叠日志，内置 **白瓷 / 暖纸 / 碧蓝** 三套浅色主题，不依赖浏览器。

## Windows 快速开始

在解压后的 `safebox` 目录打开 PowerShell：

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

如果 PowerShell 不让运行 `Activate.ps1`，就用 CMD 执行 `.venv\Scripts\activate.bat`。

### 方式一：Docker（推荐）

先装 [Docker Desktop](https://www.docker.com/products/docker-desktop/) 并启动，然后：

```powershell
docker build -t safebox-runner:0.1 docker
safebox init D:\my-project --check "python-test tests -q" --protect tests
```

容器永远没有网络，所以项目要用的第三方包得提前写进 `docker/Dockerfile` 的 `pip install` 那行，再重新 build。

### 方式二：本地副本（不用装 Docker）

```powershell
safebox init D:\my-project --adapter local --check "python-test tests -q"
```

这种方式只防手滑，不防恶意代码，见下面的对比。

### 之后的步骤

```powershell
safebox status        # 看任务
safebox diff          # 看 AI 改了什么
safebox verify        # 跑验收（AI 调 safebox_commit 时已经自动跑过，这步可省；你在终端跑不扣步数）
safebox approve       # 看 diff，输入 8 位校验码后写回
safebox rollback      # 不要了，丢掉沙箱
safebox resume        # 验收后还想让 AI 接着改，或者任务中断过
safebox replay <任务ID>   # 离线回放
```

只有一个进行中的任务时，不用写任务 ID。

## 10 秒接到 MCP

不用先 `init`。`python -m safebox.mcp_server --workspace <项目目录>`（安装后也可以用 `safebox-mcp`）会在这个目录上开一个会话，然后通过 stdio 提供 MCP。默认适配器是 Docker；没装 Docker 时加上 `--adapter local`。Windows 没装 Docker 时只能用这种本地副本，它防手滑，不防恶意代码。

除了原来的 6 个工具，还有 4 个会话工具：

| 工具 | 作用 |
| --- | --- |
| `safebox_run` | 在沙箱副本里跑预设命令，返回 stdout/stderr 和目前的文件改动摘要 |
| `safebox_diff` | 查看还没写回的文件改动 |
| `safebox_rollback` | 丢掉这个会话。原项目保持原样 |
| `safebox_commit` | **不会写回。** 在全新沙箱里跑一遍验收：失败就把报告退回给 AI 接着改；通过就提示由人在终端运行 `safebox approve`。每次实际跑验收扣 1 步 |

AI 可以发起验收，但仍然没有批准和写回权限。`safebox_commit` 被调用时，宿主项目一个字节都不会变；写回只能由人运行 `safebox approve`、看完 diff 并输入校验码。

Cursor（[MCP 文档](https://cursor.com/docs/context/mcp)），项目里的 `.cursor/mcp.json`：

```json
{
  "mcpServers": {
    "safebox": {
      "command": "python",
      "args": ["-m", "safebox.mcp_server", "--workspace", "/path/to/project", "--adapter", "local"]
    }
  }
}
```

Claude Desktop（[接入本地 MCP 的说明](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers)），写进 `claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "safebox": {
      "command": "python",
      "args": ["-m", "safebox.mcp_server", "--workspace", "/path/to/project", "--adapter", "local"]
    }
  }
}
```

OpenCode（[官方 MCP 文档](https://opencode.ai/docs/mcp-servers/)）：

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "safebox": {
        "type": "local",
        "command": ["python", "-m", "safebox.mcp_server", "--workspace", "/path/to/project", "--adapter", "local"]
      }
    }
  }
}
```

把 `python` 换成安装了 SafeBox 的那个解释器的完整路径。已经 `safebox init` 过的任务，仍然可以用 `python -m safebox mcp-serve --task <任务ID>`。

## 接到 AI 客户端

`init` 结束时会打印 MCP 启动命令。命令里的 Python 要用 `.venv` 里那个的完整路径。

**重要：接上 SafeBox 不会自动关掉客户端自带的读写文件和终端工具。** 不关掉的话，AI 可以绕过 SafeBox 直接改你的项目。下面的配置把它们都禁用了。请在一个空目录里启动客户端，不要在真项目里启动。

OpenCode V2（`opencode.jsonc`，[官方 MCP 文档](https://opencode.ai/docs/mcp-servers/)、[官方权限文档](https://opencode.ai/docs/permissions/)）：

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "safebox": {
        "type": "local",
        "command": ["D:\\safebox\\.venv\\Scripts\\python.exe", "-m", "safebox", "mcp-serve"]
      }
    }
  },
  "permissions": [
    { "action": "shell", "resource": "*", "effect": "deny" },
    { "action": "edit", "resource": "*", "effect": "deny" },
    { "action": "read", "resource": "*", "effect": "deny" },
    { "action": "glob", "resource": "*", "effect": "deny" },
    { "action": "grep", "resource": "*", "effect": "deny" }
  ]
}
```

OpenCode V1 的字段名不一样：服务器直接写在 `mcp` 下面，权限写成 `"permission": {"bash": "deny", "edit": "deny", "read": "deny"}`。

Claude Code（[官方 MCP 文档](https://code.claude.com/docs/en/mcp)）：

```powershell
claude mcp add safebox -- D:\safebox\.venv\Scripts\python.exe -m safebox mcp-serve
```

同样要在它的权限设置里禁用自带的 Bash、Edit、Write、Read。

### 6 个工具

`list_files`、`read_file`、`patch_file`、`run_command`、`get_diff`、`reset_workspace`。返回格式都一样：

```json
{"ok": true, "error_code": null, "data": {}, "diagnostics": "", "remaining_steps": 97}
```

`run_command` 只接受预设命令：

```json
{"profile": "python-test", "args": ["tests", "-q"], "timeout_seconds": 60}
```

预设有 `python-test`、`python-script`、`ruff-check`、`git-status`。每次调用算一步，默认 100 步，用完就停。

## 两种沙箱差在哪

| | Docker | local |
| --- | --- | --- |
| AI 手滑改坏原项目 | 防得住 | 防得住 |
| 脚本联网 | 断网 | **拦不住** |
| 脚本读写项目外的文件 | 看不到你的硬盘 | **拦不住，权限和你的账号一样** |
| 脚本直接改原项目或 SafeBox 账本 | 碰不到 | **拦不住** |
| 内存、CPU、进程数 | 有上限 | 只有超时 |
| 磁盘 | 没有上限 | 没有上限 |

Docker 不可用时会直接报错，不会偷偷换成 local。

Docker 容器和它的虚拟机共用一个 Linux 内核。它能挡住普通的越权，但不能保证挡住专门利用内核漏洞的攻击。`MicrosandboxAdapter` 现在只是占位，调用就报错。

## 安全规则

- **密钥**：`.env`、`*.key`、`*.pem`、名字带 `secret` 或 `credential` 的文件、`.ssh`、`.aws`、整个 `.git` 等一律不复制，`.gitignore` 也不能放行。文件内容里有明显的私钥或令牌也会跳过。`init` 会先列出清单给你确认。
- **路径**：拒绝 `..`、绝对路径、符号链接、Junction，以及 Windows 的特殊文件名。
- **验收**：在全新沙箱里跑，用的正是准备写回的那批文件。验收后内容有任何变化，批准就失效。
- **写回**：先重查每个要改的原文件。你中途改过，就报 `HOST_CONFLICT`，一个字都不写，AI 的改动另存成补丁。目标路径里有符号链接或 Junction，就报 `UNSAFE_HOST_PATH`，同样不写。
- **中途断电**：重启后任务标成 `RECOVERY_REQUIRED`，不会自动重跑。写了一半的，用 `rollback` 恢复。

写回期间有个短暂的内部状态 `COMMITTING`，用来判断是不是写到一半断的。

## 还做不到的

- **验收 PASS 不等于代码没问题。** 测试会执行 AI 写的代码，存心作弊是可能骗过测试的。用 `--protect tests` 锁住测试，再认真看 diff。
- 密钥过滤靠文件名和常见格式，奇怪名字里的密码认不出来。反过来，`secret_utils.py` 这种正常代码也会被排除。
- 最后一次检查和真正写入之间还有极短的空隙。写回时别同时保存同一个文件。
- 一次写回多个文件不是一步完成的。中途出错会撤销，中途断电要手动 `rollback`。
- 只支持 UTF-8 文本的编辑和 diff，GBK 文件按二进制处理。空文件夹不会同步。
- 单个文件超过 20 MB 不复制。
- 账本会保存 AI 读过和写过的内容。数据在 `%USERPROFILE%\.safebox`，任务结束后原文件副本也留在那里，不需要时自己删。
- v0.1.0 在真 Windows 11 上测过，发现的两个问题在 v0.1.1 里改了。v0.1.1 随后在真 Windows 11 上复测，这两个问题都已通过；当时还剩 1 条测试因为 Windows 换行差异失败，之后已改成按字节写入。
- v0.2.0 的本地 MCP 桥（含 `--auto-approve-readonly`、`--yolo`、`--rotate-token`、`uname -a` 翻译与原生桌面端）已在真 Windows 11 上通过公网临时隧道实测打通。
- v0.2.1 修了桥界面的审批问题：
  - 原生桌面端“等待批准”列表里，命令很长、窗口又没最大化时，批准/驳回按钮会被挤没。现在按钮先占位置，命令只显示一行缩略并自动折行，最小窗口下按钮也一直可见。
  - “确认批准”弹窗遇到很长的多行命令时会高出屏幕，确认按钮点不到。现在弹窗高度不超过屏幕的 80%，命令放在可滚动的只读文本框里，取消/批准按钮固定在底部，按 Esc 取消。旧的 Tk 窗口（`--tk`）和网页界面（`--web`）也做了同样的处理。
  - 启动 `quick_service_shim` 后，最多等 10 秒让它开始监听，再启动 cloudflared；超时会在日志里写“shim 未启动”。
  - cloudflared 退出时如果一直没拿到隧道地址，日志会写“隧道失败，仅本机可用”，地址栏改显示本机地址 `http://127.0.0.1:<端口>/mcp`，不再一直是“—”。
  - 另外修了没装 customtkinter 时的 ttk 回退界面：启动/停止按钮被按“文字行数”算高度，撑得过高，把审批列表挤出了窗口。
