# SafeBox 本地 MCP 桥（本地桥）使用说明

本地桥让任何支持 MCP 的 AI（OpenCode、Claude Code、Cursor 等）把命令**提交**给本机 SafeBox。
提交不等于执行：命令先经过翻译和 SafeBox 策略检查，通过的命令只会进入 `pending_approval`（等待批准），
**必须由你本人在这台电脑上批准**才会执行。MCP 里没有任何“批准”工具，所以 AI 不能自己批准自己。

> 分支：`feat/local-mcp-bridge`，基于 `main`（5e19013）。尚未推送到 GitHub。

## 1. 它复用了 SafeBox 的哪些东西

| 复用 | 来自 | 用途 |
| --- | --- | --- |
| 路径规则 `normalize_rel`、链接检查 `is_redirect` | `safebox/policy.py` | `cwd` 不能是绝对路径、不能含 `..`、不能经过符号链接/Junction |
| 密钥文件名单 `SECRET_PATTERNS` | `safebox/policy.py` | 命令里出现 `.env`、`id_rsa`、`*.pem`、`*credential*` 等一律拒绝 |
| 进程执行 `run_process` | `safebox/proc.py` | 超时、杀进程树、输出上限 64KB、不继承 stdin |
| 数据目录 `default_home()` | `safebox/gateway.py` | 任务状态放在 `~/.safebox/bridge/`（可用 `SAFEBOX_HOME` 或 `--home` 改） |
| “批准只能由人在终端完成” | `safebox/cli.py` 的 `approve` | `safebox bridge approve` 同样要求交互式终端、要求输入校验码、没有 `--yes` |

原有的沙箱 MCP 服务（`safebox-mcp`）没有改动。

**要说实话的一点**：本地桥批准后的命令是在**你的 Windows 本机**上跑的，不在 Docker 沙箱里。
它的安全边界是“策略拦截 + 人工批准”，不是容器隔离。批准前请看清楚“将执行”那一行。

## 2. 安装（Windows 11）

解压 `SafeBox_Local_MCP_Bridge_Win11.zip`，在解压出来的 `safebox` 目录打开 PowerShell：

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
safebox bridge --help
```

如果 PowerShell 不让运行 `Activate.ps1`，改用 CMD 执行 `.venv\Scripts\activate.bat`。
本地桥只用 Python 标准库，不需要额外依赖。

## 3. 接到 OpenCode / MCP 客户端（stdio，推荐）

OpenCode 配置文件 `opencode.json`（项目目录下，或 `~/.config/opencode/opencode.json`）：

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "safebox-bridge": {
      "type": "local",
      "command": ["D:\\safebox\\.venv\\Scripts\\python.exe", "-m", "safebox.mcp_bridge", "serve"],
      "environment": { "SAFEBOX_HOME": "D:\\safebox-home" }
    }
  }
}
```

Claude Code / Cursor 等使用 `mcpServers` 格式的客户端：

```json
{
  "mcpServers": {
    "safebox-bridge": {
      "command": "D:\\safebox\\.venv\\Scripts\\python.exe",
      "args": ["-m", "safebox.mcp_bridge", "serve"]
    }
  }
}
```

路径换成你自己的解压位置。stdio 模式不开任何网络端口，客户端直接启动这个进程，最简单也最安全。
命令的工作目录默认是客户端启动桥时的当前目录，可以用 `serve --workspace D:\my-project` 指定。

### 四个工具

| 工具 | 作用 | 会执行吗 |
| --- | --- | --- |
| `translate_command` | 试运行翻译 + 策略预检，返回原始命令、翻译结果、警告、风险等级、改动说明、预览和策略结论 | 不会 |
| `submit_command` | 翻译（可用 `translate: false` 关闭）、策略检查；被拦截的直接拒绝；通过的排队为 `pending_approval`，返回 `job_id` 和 `approval_summary` | 不会（除非你在配置里显式打开只读自动批准） |
| `get_command_status` | 查 `job_id` 的状态、stdout、stderr、退出码、各时间点 | 不会 |
| `list_jobs` | 列出最近的任务和状态 | 不会 |

状态依次可能是：`pending_approval` → `approved` → `running` → `completed` / `failed`，或者 `denied`。

## 4. 在本机批准或拒绝

另开一个 PowerShell：

```powershell
safebox bridge pending                 # 看有哪些在等批准
safebox bridge status <job_id>         # 看详情
safebox bridge approve <job_id>        # 显示命令详情后确认：低风险输入 y 或 job_id 前 6 位；中/高风险必须输入前 6 位
safebox bridge deny <job_id>           # 拒绝，什么都不执行
safebox bridge list                    # 最近任务
safebox bridge translate "ls -la /tmp" # 只翻译，不排队
```

`approve` 在非交互环境（比如被脚本或 AI 调用）里会直接报 `NEEDS_INTERACTIVE` 并拒绝，退出码不为 0，也不会写入批准记录。
输入为空或直接结束输入（EOF）同样视为不批准。

### 交互式批准控制台：`safebox bridge watch`

不想每次复制 12 位 `job_id` 的话，另开一个 PowerShell 运行：

```powershell
safebox bridge watch
```

它会列出所有等待批准的任务，按提交顺序编号：

```
SafeBox 本地桥 · 等待批准的任务: 2

  [1] low    3f9a1c2b7d4e  uname -a
       -> (Get-CimInstance Win32_OperatingSystem) | ForEach-Object { ... }
  [2] medium 81d0e4aa52c1  echo hi > out.txt
```

- 画面只在等待列表发生变化、或者你按回车/输入 `r` 时才重画；你正在输入时不会刷新，不会打断或弄乱你打的字。
- **低风险**任务：只有一个任务时输入 `y` 直接批准；多个任务时输入 `y 1`。不用复制 `job_id`，也不用输入校验码。
- **中风险 / 高风险**任务：输入 `y 2` 后，还要再输入该任务 `job_id` 的前 6 位校验码才会执行。
- 拒绝：只有一个任务时输入 `n`，否则输入 `n 2` 或 `d 2`。
- 直接输入编号（如 `2`）等同于 `y 2`：低风险直接批准，中/高风险仍要输入校验码。`r` 或回车刷新，`q` 退出。

可选弹窗：`safebox bridge serve --popup` 在 Windows 桌面且有 Tkinter 时，会为每个新的待批准任务弹出“是否批准”对话框。
没有图形界面时自动退回命令行批准，任务保持等待。

### 权限模式：`--permission-mode {strict,readonly-auto,yolo}`

`safebox bridge serve` 有三档权限模式，**默认是 `strict`**：

| 模式 | 行为 | 等价写法 |
| --- | --- | --- |
| `strict` | 所有通过策略的命令都进入 `pending_approval`，等你本机批准 | 默认 |
| `readonly-auto` | 只自动批准并执行**严格只读且风险为 low** 的命令，其余仍需人工批准 | `--auto-approve-readonly` |
| `yolo` | 只要没被策略拦截，**包括中风险、高风险命令**，都立即自动执行，不需要人工批准 | `--yolo` |

```powershell
safebox bridge serve                                  # strict（默认）
safebox bridge serve --auto-approve-readonly          # = --permission-mode readonly-auto
safebox bridge serve --permission-mode readonly-auto
safebox bridge serve --yolo                           # = --permission-mode yolo
```

同时传了互相冲突的模式（例如 `--yolo --auto-approve-readonly`）会报 `CONFLICTING_FLAGS` 并退出，不会启动。

`readonly-auto` 的严格只读判断（`is_strictly_readonly`）只放行明确安全的命令，例如 `ls`、`pwd`、`cat`、`uname`、`whoami`、`hostname`、`git status`、`git log`、`git diff`、`Get-ChildItem`、`Get-Content`、`Get-Location`、`Get-Date`、`Test-Path`、`Select-Object`、`Format-Table`、`Write-Output` 和 `--version` 检查。以下一律不自动批准：重定向（`>`、`>>`）、子命令替换（`$(...)`、反引号）、后台执行 `&`、串联或管道里出现不在名单上的命令、会修改东西的 PowerShell cmdlet（`Set-`、`Remove-`、`Copy-`、`Move-`、`New-`、`Expand-Archive`、`Invoke-WebRequest` 等）。

自动批准的任务会记录 `decided_by = "auto-readonly"` 或 `decided_by = "auto-yolo"`，并在 `audit.jsonl` 写入完整记录（命令、翻译结果、风险、模式）。

**`yolo` 模式的风险**：启动时会打印醒目警告：

```
WARNING: yolo permission mode enabled — allowed commands execute automatically without local approval; use at your own risk
```

`yolo` 仍然先跑 SafeBox 策略检查，被判定为 `blocked` 的灾难性命令（如 `rm -rf /`、格式化磁盘、关机、涉及密钥文件）**依然会被硬拦截，绝不执行**。但中高风险命令（删除目录、覆盖文件、联网下载等）会不经你确认直接在本机执行，只建议在你完全信任当前 AI 和任务时短时间使用。

权限模式只能由本机启动 `serve` 的人通过命令行参数决定。远程 MCP 客户端没有任何批准工具，也不能通过工具参数切换模式或打开 `yolo`；多传的参数会被拒绝。

旧的配置方式仍然有效：在 `~/.safebox/bridge/config.json` 写入 `{ "auto_approve_readonly": true }` 等同于 `readonly-auto`（命令行没有指定模式时）。

## 5. 翻译规则（Linux bash → Windows PowerShell）

| bash | PowerShell |
| --- | --- |
| `export VAR=val` | `$env:VAR = val` |
| `ls -la` | `Get-ChildItem -Force` |
| `cat f` | `Get-Content f` |
| `mkdir -p d` | `New-Item -ItemType Directory -Force -Path d` |
| `cp -r a b` / `mv a b` | `Copy-Item ... -Recurse` / `Move-Item ...` |
| `uname` / `uname -a` | 查询 `Win32_OperatingSystem`，输出 Windows 版本、架构和计算机名 |
| `rm -rf d` | `Remove-Item -LiteralPath d -Recurse -Force`，标为高风险 |
| `/tmp/...` | `$env:TEMP\...` |
| `a && b` | `a ; if ($?) { b }`（兼容 Windows PowerShell 5.1） |
| `apt` / `brew` | 不自动替换，给出改用 winget 的提示 |
| 涉及 `.ps1` / `.bat` 或中文 | 提示 UTF-8 BOM、CRLF、控制台代码页可能导致乱码 |

翻译是保守的：不认识的命令原样保留并给出提示，由你在批准时判断。

会被直接拒绝（`blocked`）的例子：`rm -rf /`、删除主目录、格式化磁盘、关机重启、`Invoke-Expression`、
`-EncodedCommand`、下载后直接 pipe 给 shell、关闭 Defender、删除系统注册表项、涉及密钥/凭据文件的命令。
执行前会再检查一次策略。

## 6. 可选：HTTP 模式（只监听本机）

```powershell
safebox bridge serve --http --port 8765
safebox bridge token        # 查看本地令牌，保存在 ~/.safebox/bridge/http_token
safebox bridge serve --http --rotate-token   # 重新生成令牌，旧令牌立即失效
```

- 只允许 `--host 127.0.0.1`（或 `localhost` / `::1`）；写 `0.0.0.0` 或其他地址会直接拒绝启动。
- 每个请求都必须带 `Authorization: Bearer <令牌>`，否则返回 401。
- `Host` 不是本机地址、或带浏览器 `Origin` 的请求会被拒绝（防 DNS 重绑定和网页跨站调用）。
- `POST /mcp` 收发 JSON-RPC；`GET /sse` 提供旧版 SSE 传输的 endpoint 事件，消息发到 `POST /messages`。
- HTTP 模式同样**没有批准接口**，批准只能在本机命令行、`watch` 控制台或弹窗完成。
- 怀疑令牌泄露时用 `--rotate-token` 换新令牌；正在运行的旧服务仍认旧令牌，需要重启。

## 7. 远程云端 AI 想调用它？

本地桥本身只对本机开放。云端 AI（包括运行在别的机器上的助手）**默认连不到它**，这是有意的。
如果确实要让远程 AI 提交命令，需要你自己搭一条**带认证的隧道**，例如：

- [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) 配合 [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/) 做身份验证；
- [Tailscale](https://tailscale.com/download) 只在你自己的设备之间组网。

注意：

1. 隧道只是把请求送到本机的 127.0.0.1，桥仍然要求 Bearer 令牌；隧道那一层的认证也要打开，不要把端口裸露到公网。
2. 在默认的 `strict` 模式下，即使远程 AI 能提交，它也只能排队，**执行仍然要你在这台 Windows 上批准**。如果本机用 `yolo` 模式启动，远程提交的允许命令会直接执行，通过隧道使用时尤其不要开 `yolo`。
3. 电脑关机或隧道断开，远程调用就不可用。

## 8. 文件位置

```
~/.safebox/bridge/
  jobs/<job_id>.json   每个任务的状态和输出
  audit.jsonl          提交、拒绝、批准、执行结果的审计记录
  config.json          可选配置
  http_token           HTTP 模式令牌
```

## 9. 桌面应用（只在桌面放一个图标）

如果不想同时开好几个命令行窗口，可以用单窗口桌面应用。

### 安装：一步

解压 `SafeBox_Local_MCP_Bridge_Win11_v3_GUI.zip`，进入解压出来的 `safebox` 文件夹，双击 `install_local_bridge.bat`。
它会创建 `.venv`、安装 SafeBox，然后运行 `create_desktop_app_shortcut.ps1`：

- 在桌面创建**一个**快捷方式 `SafeBox桥.lnk`（目标是 `.venv\Scripts\pythonw.exe`，参数是 `SafeBox_Bridge_App.pyw`，没有黑色命令行窗口）；
- 如果桌面上有旧的 `启动SafeBox桥.bat` 和 `关闭SafeBox桥.bat`，会把它们删掉。

也可以单独运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\create_desktop_app_shortcut.ps1
safebox bridge gui      # 或者直接从命令行打开桌面应用
```

### 界面说明

- **权限模式**：只读自动（`readonly-auto`，默认）、全自动 YOLO（`yolo`）、严格审批（`strict`）。含义和命令行的 `--permission-mode` 一样；`yolo` 下中高风险命令也会自动执行，但被策略拦截的命令仍然不会执行。
- **启动时轮换令牌 (--rotate-token)**：默认勾选，每次启动都换一个新令牌。
- **工作目录**：如果 `E:\会话\safebox_bridge_ws` 存在就用它，否则用 `~/.safebox/bridge/workspace`；可以点“浏览...”修改。**端口**默认 `8765`。
- **一键启动 / 一键停止**：状态显示 `已停止` / `启动中...` / `运行中`。启动时会在后台隐藏运行桥服务和 cloudflared，不会弹出黑色窗口。
- **连接信息**：隧道地址（cloudflared 输出 `https://...trycloudflare.com` 后自动填入）和 `复制地址`；Bearer 令牌默认显示为 `••••••••••••••••`，可以 `复制令牌` 或 `显示/隐藏`。令牌明文不会写进日志。
- **等待批准**：每 1.5 秒刷新一次。选中任务后点 `批准`：低风险直接执行；中/高风险会弹出对话框，要求输入 `job_id` 前 6 位校验码。`驳回` 直接拒绝。两者都记录为 `decided_by = "local-human"`。
- **展开日志 / 收起日志**：查看 `[serve]`、`[cloudflared]`、`[shim]` 输出。

### 后台启动了什么

1. `python -m safebox.mcp_bridge serve --http --port <端口> --workspace <目录> --permission-mode <模式>`（勾选轮换时加 `--rotate-token`）。
2. 如果找到 `quick_service_shim.py`（`E:\会话\safebox_bridge\quick_service_shim.py`，或程序目录/上一级目录里的同名文件），并且 `127.0.0.1:8790` 没有程序在监听，就用 `pythonw` 隐藏启动它，并给 cloudflared 加上 `--quick-service http://127.0.0.1:8790`。
3. cloudflared 依次在 `PATH`、`C:\Program Files (x86)\cloudflared\cloudflared.exe`、`C:\Program Files\cloudflared\cloudflared.exe` 中查找。找不到时只在本机 `127.0.0.1` 提供服务。

点 `一键停止` 或关闭窗口时，会结束由本应用启动的 cloudflared、桥服务和 shim。如果 shim 在打开应用之前就已经在运行，应用不会去动它。

## 10. 新版桌面界面（网页应用，三套浅色主题）

这一节描述的是上一版的本机网页界面，它会用 Edge 或 Chrome 打开。**现在它不再是默认界面**：`safebox bridge gui` 和桌面快捷方式 `SafeBox桥` 默认打开第 11 节的原生桌面应用，不会打开任何浏览器。只有显式加上 `--web` 时才会打开这个网页界面：`safebox bridge gui --web`。

- **主题**：右上角可一键切换 `白瓷`（方案 A · 白瓷极简）、`暖纸`（方案 B · 奶油暖纸）、`碧蓝`（方案 C · 碧蓝清爽，默认）。选择会记住，下次打开沿用。
- **启动**：选择权限模式（只读自动 / 全自动 YOLO / 严格审批），可勾选“启动时轮换令牌”，在“工作目录与端口”里修改目录和端口，然后点 `一键启动`。状态显示 `已停止` / `启动中` / `运行中 · 端口`。
- **连接信息**：隧道地址出来后点 `复制地址`；令牌默认隐藏，可 `显示/隐藏` 或 `复制令牌`。令牌明文不会写进日志。
- **等待批准**：每 1.2 秒刷新。低风险点 `批准` 直接执行；中/高风险会要求输入 `job_id` 前 6 位校验码。`驳回` 直接拒绝。
- **日志**：点 `展开日志` 查看 `[serve]`、`[cloudflared]`、`[gui]` 输出。
- **退出**：`一键停止` 只停掉桥、cloudflared 和由本应用启动的 shim；`退出并停止` 会停掉它们并关闭后台界面服务。直接关闭应用窗口也会自动停止这些进程。

界面服务每次启动都会生成一个随机口令，只有带这个口令的页面能调用接口；来自其他网页或其他主机名的请求会被拒绝。

## 11. 原生桌面应用（customtkinter，三套浅色主题，不使用浏览器）

`safebox bridge gui` 和桌面快捷方式 `SafeBox桥` 默认打开**原生桌面窗口**，由 Python 自己绘制，不会启动 Edge、Chrome 或任何浏览器。

### 安装

解压 `SafeBox_Local_MCP_Bridge_Win11_v5_NativeGUI.zip`，进入解压出来的 `safebox` 文件夹，双击 `install_local_bridge.bat`。
它会创建 `.venv`，执行 `python -m pip install -e ".[gui]"`（同时安装 `customtkinter>=5.2.2`），然后创建桌面快捷方式 `SafeBox桥.lnk`。

如果之前已经装过旧版本，再双击一次 `install_local_bridge.bat` 即可；`create_desktop_app_shortcut.ps1` 发现没有安装 `customtkinter` 时会补装。

如果没有安装 `customtkinter`，应用会自动退回到系统自带的 Tkinter（ttk）界面，布局和三套主题相同，不会崩溃。

### 界面

- 始终使用浅色外观，圆角卡片，Windows 上使用 `Microsoft YaHei UI` 字体。
- **主题**：右上角切换 `白瓷`（白瓷极简）、`暖纸`（奶油暖纸）、`碧蓝`（碧蓝清爽，默认）。切换后所有控件立即变色，选择保存在 `~/.safebox/bridge/ui_prefs.json`，下次打开沿用。
- **状态**：标题旁显示 `已停止` / `启动中...` / `运行中 · <端口>`。
- **权限模式**：`只读自动` / `全自动 YOLO` / `严格审批`，运行中不能切换。旁边是 `启动时轮换令牌` 开关，以及工作目录、`浏览` 按钮和端口。
- **一键启动 / 一键停止**：后台隐藏启动桥服务、cloudflared 和 shim（见第 9 节“后台启动了什么”）。
- **连接信息**：隧道地址和 `复制地址`（复制后短暂显示 `已复制`）；令牌默认隐藏，可 `复制令牌` 或 `显示/隐藏`。
- **等待批准**：可滚动列表。低风险点 `批准` 直接执行；中/高风险弹出对话框，要求输入 `job_id` 前 6 位校验码。`驳回` 直接拒绝。两者都记录为 `decided_by = "local-human"`。
- **日志**：点 `展开日志` 查看输出，令牌显示为 `[token hidden]`。
- **退出**：点 `一键停止` 或关闭窗口，都会结束由本应用启动的子进程。

### 其他入口

- `safebox bridge gui --web`：打开上一版的本机网页界面（会用浏览器）。
- `safebox bridge gui --tk`：打开最早的朴素 Tkinter 窗口。
