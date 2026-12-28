"""Linux bash -> Windows PowerShell translation for the local MCP bridge. Pure: nothing runs here.

The translator is deliberately conservative. It rewrites the common, well-understood shapes
(export, ls, cat, rm, mkdir, cp, mv, /tmp, &&) and leaves anything it does not understand as it
was, with a warning, so the person approving sees exactly what will run.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from .errors import SafeBoxError
from .policy import SECRET_PATTERNS, _match_any

MAX_COMMAND_CHARS = 4000
RISK_ORDER = ("low", "medium", "high", "blocked")

# Operators recognised between simple commands. Longest first.
_OPERATORS = ("&&", "||", ">>", "2>", "|", ";", ">", "<", "&")
_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)


@dataclass
class Token:
    text: str  # raw text as written, quotes included
    op: bool = False

    @property
    def value(self) -> str:
        """The word without its shell quotes (best effort)."""
        if self.op:
            return self.text
        try:
            parts = shlex.split(self.text, posix=True)
        except ValueError:
            return self.text.strip("'\"")
        return parts[0] if len(parts) == 1 else self.text


def tokenize(command: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if c.isspace():
            i += 1
            continue
        op = next((o for o in _OPERATORS if command.startswith(o, i)), None)
        if op:
            tokens.append(Token(op, True))
            i += len(op)
            continue
        start = i
        quote = None
        while i < n:
            c = command[i]
            if quote:
                if c == "\\" and quote == '"' and i + 1 < n:
                    i += 2
                    continue
                if c == quote:
                    quote = None
                i += 1
                continue
            if c in "'\"":
                quote = c
                i += 1
                continue
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c.isspace() or any(command.startswith(o, i) for o in _OPERATORS):
                break
            i += 1
        if quote:
            raise SafeBoxError("COMMAND_INVALID", "命令里有没有闭合的引号")
        tokens.append(Token(command[start:i]))
    return tokens


def _ps_quote(value: str) -> str:
    """Single-quoted PowerShell literal: only ' is doubled; $ and backticks stay literal."""
    return "'" + value.replace("'", "''") + "'"


def _ps_word(token: Token) -> str:
    """Render one bash word for PowerShell."""
    raw = token.text
    if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
        return _ps_quote(raw[1:-1])
    value = token.value
    # $VAR expands in bash and in double-quoted PowerShell; keep it expandable.
    if "$" in value and not raw.startswith("'"):
        inner = value.replace("`", "``").replace('"', '`"')
        return '"' + inner + '"'
    if re.fullmatch(r"[A-Za-z0-9_./:=+@,-]+", value):
        return value
    return _ps_quote(value)


_TMP = re.compile(r"(?<![\w/])/tmp(?=/|\\|$|['\"\s]|$)")


def _rewrite_tmp(text: str, changes: list[str]) -> str:
    new, count = _TMP.subn("$env:TEMP", text)
    if count:
        if "/tmp -> $env:TEMP" not in changes:
            changes.append("/tmp -> $env:TEMP")
        new = new.replace("$env:TEMP/", "$env:TEMP\\")
    return new


# -- risk rules --------------------------------------------------------------

# (regex on the original command, level, message). blocked = never queued.
_RISK_RULES: tuple[tuple[re.Pattern, str, str], ...] = tuple(
    (re.compile(p, re.I), level, msg)
    for p, level, msg in (
        (r"\brm\s+(-\S+\s+)*(/|/\*|~|\$HOME|\.\.)(\s|$|/\*)", "blocked", "删除根目录、主目录或上级目录"),
        (r"\b(mkfs\S*|diskpart)\b|\bformat(\.com)?\s+[a-z]:", "blocked", "格式化磁盘"),
        (r":\(\)\s*\{\s*:\|:", "blocked", "fork 炸弹"),
        (r"\bdd\b.*\bof=/dev/", "blocked", "直接写磁盘设备"),
        (r"\b(shutdown|reboot|halt|poweroff|Stop-Computer|Restart-Computer)\b", "blocked", "关机或重启"),
        (r"\b(Invoke-Expression|iex)\b", "blocked", "动态执行字符串（Invoke-Expression）"),
        (r"\s-enc(odedcommand)?\b", "blocked", "Base64 编码命令，无法审查内容"),
        (
            r"\b(curl|wget|iwr|Invoke-WebRequest|irm)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
            "blocked",
            "下载后直接交给 shell 执行",
        ),
        (r"\b(Set-MpPreference|Add-MpPreference)\b.*-Disable", "blocked", "关闭 Defender"),
        (r"\b(reg(\.exe)?\s+delete|Remove-ItemProperty)\b.*HK(LM|EY_LOCAL_MACHINE)", "blocked", "删除系统注册表项"),
        (r"\bvssadmin\b.*\bdelete\b|\bbcdedit\b", "blocked", "删除卷影副本或修改启动配置"),
        (r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\brm\s+-r\b.*\s-f\b", "high", "rm -rf 递归强制删除"),
        (r"(^|[\s;&|(])(rm|Remove-Item|del|rmdir|rd)\b", "high", "删除文件或目录"),
        (r"\bsudo\b|\brunas\b|-Verb\s+RunAs", "high", "提权执行"),
        (r"\b(chmod|chown|icacls|takeown)\b", "high", "修改权限"),
        (
            r"\bgit\s+push\b.*(--force|-f\b)|\bgit\s+reset\s+--hard|\bgit\s+clean\b",
            "high",
            "可能丢失 Git 历史或未提交改动",
        ),
        (r"\b(kill|pkill|killall|Stop-Process|taskkill)\b", "high", "结束进程"),
        (r"\b(schtasks|crontab)\b|Register-ScheduledTask", "high", "创建计划任务（持久化）"),
        (r"\b(curl|wget|Invoke-WebRequest|iwr|irm|Invoke-RestMethod)\b", "medium", "访问网络"),
        (r"\b(pip|npm|pnpm|yarn)\s+(install|i|add)\b|\bwinget\s+install\b", "medium", "安装依赖"),
        (r">", "medium", "重定向会写文件"),
        (r"(^|[\s;&|(])(mv|Move-Item|cp|Copy-Item)\b", "medium", "移动或复制文件，可能覆盖"),
    )
)

_READ_ONLY = frozenset(
    {
        "ls", "cat", "pwd", "echo", "head", "tail", "wc", "whoami", "date", "which", "uname", "hostname",
        "stat", "du", "df", "printenv", "tree", "file", "Get-ChildItem", "Get-Content", "Get-Location",
        "Write-Output", "Get-Date", "Get-Command",
    }
)  # fmt: skip
_READ_ONLY_GIT = frozenset({"status", "log", "diff", "show", "branch"})


def assess_risk(command: str) -> tuple[str, list[str]]:
    """Return (risk_level, reasons). Secret-looking paths reuse SafeBox's own secret name list."""
    level, reasons = "low", []
    for pattern, rule_level, message in _RISK_RULES:
        if pattern.search(command):
            reasons.append(f"{rule_level}: {message}")
            if RISK_ORDER.index(rule_level) > RISK_ORDER.index(level):
                level = rule_level
    for word in re.split(r"[\s'\"=;|&<>()]+", command):
        for part in re.split(r"[\\/]", word):
            if part and (hit := _match_any(part, SECRET_PATTERNS)):
                reasons.append(f"blocked: 命令涉及密钥/凭据文件（SafeBox 规则 {hit}）: {part}")
                level = "blocked"
                break
    return level, reasons


def is_read_only(command: str) -> bool:
    """True only for plain read-only commands without redirection, substitution or writes."""
    if re.search(r"[>`]|\$\(|<", command):
        return False
    try:
        tokens = tokenize(command)
    except SafeBoxError:
        return False
    at_start = True
    expect_git_sub = False
    for tok in tokens:
        if tok.op:
            if tok.text not in ("|", "&&", ";", "||"):
                return False
            at_start = True
            continue
        if at_start:
            name = tok.value
            if name == "git":
                expect_git_sub = True
            elif name not in _READ_ONLY:
                return False
            at_start = False
            continue
        if expect_git_sub:
            if tok.value not in _READ_ONLY_GIT:
                return False
            expect_git_sub = False
    return bool(tokens) and not expect_git_sub


# Commands that may be auto-approved. Deliberately short: anything not listed needs a person.
_STRICT_READ_ONLY = frozenset(
    {
        "ls", "dir", "pwd", "cat", "head", "tail", "wc", "uname", "whoami", "hostname", "date",
        "Get-ChildItem", "Get-Content", "Get-Location", "Get-Date", "Test-Path", "Select-Object",
        "Format-Table", "Write-Output",
    }
)  # fmt: skip
_STRICT_GIT = frozenset({"status", "log", "diff"})
_MUTATING_PREFIX = re.compile(
    r"^(set|remove|copy|move|new|clear|rename|add|start|stop|restart|invoke|out|export|import|install|"
    r"uninstall|enable|disable|register|unregister|push|pop|tee|expand|compress)-",
    re.I,
)
_VERSION_ARG = re.compile(r"^--version$")
_PROGRAM = re.compile(r"^[A-Za-z0-9_.+-]+$")


def is_strictly_readonly(command: str) -> bool:
    """Conservative check used ONLY for opt-in auto-approval.

    Rejects redirection, subshells/substitution, background jobs, environment expansion tricks,
    mutating cmdlets, and any chained or piped segment whose command is not on the short allow-list.
    """
    if not isinstance(command, str) or not command.strip():
        return False
    if re.search(r"[<>`]|\$\(|\$\{|@\(|\$\[|\n|\r", command):
        return False
    try:
        tokens = tokenize(command)
    except SafeBoxError:
        return False
    if not tokens:
        return False
    segments: list[list[Token]] = [[]]
    for tok in tokens:
        if tok.op:
            if tok.text not in ("|", "&&", "||", ";"):
                return False  # >, >>, <, 2>, &
            segments.append([])
        else:
            segments[-1].append(tok)
    for segment in segments:
        if not segment or not _strict_segment(segment):
            return False
    return True


def _strict_segment(words: list[Token]) -> bool:
    name = words[0].value
    args = [w.value for w in words[1:]]
    if any(w.text[:1] in (chr(39), chr(34)) and "$" in w.value for w in words):
        return False
    if _MUTATING_PREFIX.match(name) or name.lower() in {"expand-archive", "invoke-webrequest", "invoke-expression"}:
        return False
    if args == ["--version"] and _PROGRAM.match(name) and "/" not in name and "\\" not in name:
        return True
    if name == "git":
        if not args or args[0] not in _STRICT_GIT:
            return False
        # git diff/log can write files or run external helpers through these options.
        return not any(
            a.startswith(("--output", "--ext-diff", "--textconv", "-O", "--exec")) or a in ("--no-index",)
            for a in args[1:]
        )
    if name in ("hostname",) and args and not all(a.startswith("-") for a in args):
        return False  # 'hostname newname' renames the machine
    if name == "date" and any(not a.startswith(("+", "-")) for a in args):
        return False  # 'date 010100002026' sets the clock
    if name not in _STRICT_READ_ONLY and name.lower() not in {c.lower() for c in _STRICT_READ_ONLY}:
        return False
    # PowerShell parameters that write or run code.
    return not any(a.lower().startswith(("-outfile", "-append")) for a in args)


# -- per-command translation -------------------------------------------------

_PKG = {"apt", "apt-get", "brew", "yum", "dnf", "pacman"}


def _flags_and_args(words: list[Token]) -> tuple[str, list[Token]]:
    plain = []
    for index, w in enumerate(words):
        if w.op:
            break
        if index and words[index - 1].op:
            continue
        plain.append(w)
    flags = "".join(w.value.lstrip("-") for w in plain if w.value.startswith("-") and not w.value.startswith("--"))
    args = [w for w in plain if not w.value.startswith("-")]
    return flags, args


def _translate_simple(words: list[Token], warnings: list[str], changes: list[str]) -> str:
    if not words:
        return ""
    head = words[0].value
    rest = words[1:]

    if m := _ASSIGN.match(words[0].text):
        if len(words) == 1:
            changes.append(f"{m.group(1)}=... -> $env:{m.group(1)} = ...")
            return f"$env:{m.group(1)} = {_ps_word(Token(m.group(2) or chr(39) * 2))}"

    if head == "export":
        out = []
        for w in rest:
            m = _ASSIGN.match(w.text)
            if not m:
                warnings.append(f"export {w.value}：没有赋值，PowerShell 里无法直接对应，请人工确认")
                out.append(f"# export {w.value}")
                continue
            out.append(f"$env:{m.group(1)} = {_ps_word(Token(m.group(2) or chr(39) * 2))}")
        changes.append("export VAR=value -> $env:VAR = value")
        return "; ".join(out) if out else ""

    if head in ("unset",):
        names = [w.value for w in rest]
        changes.append("unset -> Remove-Item Env:\\...")
        return "; ".join(f"Remove-Item Env:\\{n}" for n in names)

    if head == "ls":
        flags, args = _flags_and_args(rest)
        parts = ["Get-ChildItem"]
        if "a" in flags or "A" in flags:
            parts.append("-Force")
        parts += [_ps_word(a) for a in args]
        parts += _redir_tail(rest)
        if "l" in flags:
            warnings.append("ls -l 的详细列在 PowerShell 里显示格式不同（Get-ChildItem 默认表格）")
        changes.append("ls -> Get-ChildItem")
        return " ".join(parts)

    if head == "cat":
        _, args = _flags_and_args(rest)
        changes.append("cat -> Get-Content")
        return " ".join(["Get-Content", *[_ps_word(a) for a in args], *_redir_tail(rest)])

    if head in ("head", "tail"):
        n = "10"
        args = []
        i = 0
        while i < len(rest):
            v = rest[i].value
            if v == "-n" and i + 1 < len(rest):
                n = rest[i + 1].value
                i += 2
                continue
            if re.fullmatch(r"-\d+", v):
                n = v[1:]
            elif not v.startswith("-"):
                args.append(rest[i])
            i += 1
        flag = "-TotalCount" if head == "head" else "-Tail"
        changes.append(f"{head} -> Get-Content {flag}")
        count = n if n.isdigit() else "10"
        return " ".join(["Get-Content", *[_ps_word(a) for a in args], flag, count])

    if head == "rm":
        flags, args = _flags_and_args(rest)
        parts = ["Remove-Item"]
        parts += ["-LiteralPath", ",".join(_ps_word(a) for a in args)] if args else []
        if "r" in flags.lower():
            parts.append("-Recurse")
        if "f" in flags:
            parts.append("-Force")
        changes.append("rm -> Remove-Item")
        warnings.append("高风险：删除操作，批准前请核对路径")
        return " ".join([*parts, *_redir_tail(rest)])

    if head == "mkdir":
        flags, args = _flags_and_args(rest)
        changes.append("mkdir -> New-Item -ItemType Directory" + (" -Force" if "p" in flags else ""))
        force = " -Force" if "p" in flags else ""
        made = "; ".join(f"New-Item -ItemType Directory{force} -Path {_ps_word(a)}" for a in args)
        return " ".join([made, *_redir_tail(rest)])

    if head in ("cp", "mv"):
        flags, args = _flags_and_args(rest)
        verb = "Copy-Item" if head == "cp" else "Move-Item"
        parts = [verb]
        if len(args) >= 2:
            parts += ["-LiteralPath", _ps_word(args[0]), "-Destination", _ps_word(args[-1])]
            if len(args) > 2:
                warnings.append(f"{head} 有多个源文件，PowerShell 版本只保留了第一个和目标，请人工确认")
        else:
            parts += [_ps_word(a) for a in args]
        if head == "cp" and ("r" in flags.lower()):
            parts.append("-Recurse")
        if "f" in flags:
            parts.append("-Force")
        changes.append(f"{head} -> {verb}")
        return " ".join(parts)

    if head == "touch":
        _, args = _flags_and_args(rest)
        changes.append("touch -> New-Item -ItemType File -Force")
        return "; ".join(f"New-Item -ItemType File -Force -Path {_ps_word(a)}" for a in args)

    simple = {
        "pwd": "Get-Location",
        "echo": "Write-Output",
        "which": "Get-Command",
        "whoami": "whoami",
        "clear": "Clear-Host",
        "grep": "Select-String",
        "ps": "Get-Process",
    }
    if head == "uname":
        changes.append("uname -> Get-CimInstance Win32_OperatingSystem")
        flags = "".join(w.value.lstrip("-") for w in rest if w.value.startswith("-") and w.value != "--")
        info = "(Get-CimInstance Win32_OperatingSystem)"
        if not flags or "a" in flags:
            return (
                f"{info} | ForEach-Object {{ 'Windows ' + $_.Caption.Trim() + ' ' + $_.Version"
                " + ' ' + $_.OSArchitecture + ' ' + $env:COMPUTERNAME }"
            )
        pieces = []
        if "s" in flags:
            pieces.append("'Windows'")
        if "r" in flags or "v" in flags:
            pieces.append(f"{info}.Version")
        if "m" in flags or "p" in flags or "i" in flags:
            pieces.append("$env:PROCESSOR_ARCHITECTURE")
        if "n" in flags:
            pieces.append("$env:COMPUTERNAME")
        if "o" in flags:
            pieces.append(f"{info}.Caption")
        return " ".join(pieces) if pieces else f"{info}.Caption"

    if head in simple:
        if simple[head] != head:
            changes.append(f"{head} -> {simple[head]}")
        args = rest
        if any(w.op for w in words):
            return " ".join([simple[head], *[_render_rest(w) for w in rest]])
        if head == "grep":
            args = [w for w in rest if not w.value.startswith("-")]
            if len(args) >= 2:
                return " ".join(
                    ["Select-String", "-Pattern", _ps_word(args[0]), "-Path", *[_ps_word(a) for a in args[1:]]]
                )
            if args:
                return " ".join(["Select-String", "-Pattern", _ps_word(args[0])])
        return " ".join([simple[head], *[_ps_word(a) for a in args]])

    if head in _PKG:
        sub = rest[0].value if rest else ""
        pkgs = [w.value for w in rest[1:] if not w.value.startswith("-")]
        warnings.append(
            f"{head} 在 Windows 上不存在；可考虑 winget"
            + (f"（例如 winget install {pkgs[0]}，包名可能不同）" if pkgs else "")
            + "，请人工确认"
        )
        return " ".join(_ps_word(w) for w in words) + f"  # TODO: {head} {sub} 在 Windows 上请改用 winget".rstrip()

    if head in ("source", "."):
        warnings.append("source 在 PowerShell 里对应 '. .\\script.ps1'，脚本内容本身也要是 PowerShell 语法")
        return " ".join(_ps_word(w) for w in words)

    if head in ("chmod", "chown", "ln", "sed", "awk", "xargs", "find"):
        warnings.append(f"{head} 没有可靠的自动翻译，已原样保留，请人工改写或确认")
        return " ".join(_ps_word(w) for w in words)

    if any(w.op for w in words):
        return " ".join(_render_rest(w) for w in words)
    return " ".join(_ps_word(w) for w in words)


def _redir_tail(words: list[Token]) -> list[str]:
    """Everything from the first redirection operator on, rendered as operators."""
    for i, w in enumerate(words):
        if w.op:
            return [_render_rest(x) for x in words[i:]]
    return []


def _render_rest(w: Token) -> str:
    """Redirection operators are kept as operators; PowerShell understands > >> 2>."""
    return w.text if w.op else _ps_word(w)


def _split_segments(tokens: list[Token]) -> list[tuple[str | None, list[Token]]]:
    segments: list[tuple[str | None, list[Token]]] = []
    op: str | None = None
    current: list[Token] = []
    for tok in tokens:
        if tok.op and tok.text in ("&&", "||", ";", "|", "&"):
            segments.append((op, current))
            op, current = tok.text, []
        else:
            current.append(tok)
    segments.append((op, current))
    return segments


def translate_command(command, source_os: str = "auto", target_os: str = "windows") -> dict:
    """Translate one command. Never executes anything."""
    if not isinstance(command, str) or not command.strip():
        raise SafeBoxError("COMMAND_INVALID", "command 必须是非空字符串")
    if len(command) > MAX_COMMAND_CHARS or any(ord(c) < 32 and c not in "\t" for c in command):
        raise SafeBoxError("COMMAND_INVALID", f"command 最长 {MAX_COMMAND_CHARS} 字符，且不能含控制字符或换行")
    if source_os not in ("linux", "auto", "windows"):
        raise SafeBoxError("INVALID_ARGS", "source_os 只能是 linux、auto 或 windows")
    if target_os not in ("windows", "linux"):
        raise SafeBoxError("INVALID_ARGS", "target_os 只能是 windows 或 linux")

    warnings: list[str] = []
    changes: list[str] = []
    risk, reasons = assess_risk(command)
    warnings += reasons

    if target_os == "linux" or source_os == "windows":
        translated = command
        if source_os == "windows" and target_os == "windows":
            changes.append("source_os=windows：按 PowerShell 原样保留")
    else:
        tokens = tokenize(command)
        pieces: list[str] = []
        for op, words in _split_segments(tokens):
            body = _translate_simple(words, warnings, changes)
            if op is None:
                pieces.append(body)
            elif op == "&&":
                pieces.append(f"; if ($?) {{ {body} }}")
                if "&& -> ; if ($?) { ... }（兼容 Windows PowerShell 5.1）" not in changes:
                    changes.append("&& -> ; if ($?) { ... }（兼容 Windows PowerShell 5.1）")
            elif op == "||":
                pieces.append(f"; if (-not $?) {{ {body} }}")
                changes.append("|| -> ; if (-not $?) { ... }")
            elif op == "|":
                pieces.append(f"| {body}")
            elif op == ";":
                pieces.append(f"; {body}")
            elif op == "&":
                warnings.append("bash 的后台执行 & 在 PowerShell 里含义不同，已改成顺序执行，请人工确认")
                pieces.append(f"; {body}")
        translated = " ".join(p for p in pieces if p)
        translated = _rewrite_tmp(translated, changes)
        if "$(" in command or "`" in command:
            warnings.append("命令里有命令替换 $(...) 或反引号，翻译结果可能不等价，请人工确认")
        if re.search(r"\.(ps1|bat|cmd)\b", command, re.I):
            warnings.append(
                "涉及 .ps1/.bat/.cmd：Windows PowerShell 5.1 读取无 BOM 的 UTF-8 脚本会乱码，"
                "建议保存为 UTF-8 with BOM；.bat 里的中文受代码页影响，换行用 CRLF"
            )
        if re.search(r"[\u4e00-\u9fff]", command):
            warnings.append("命令含中文：Windows 控制台默认代码页可能不是 UTF-8，输出或文件内容可能乱码")
        if re.search(r"(^|\s)(python3|pip3)\b", command):
            warnings.append("Windows 上通常叫 python / pip（或 py），python3 / pip3 可能不存在")

    preview = f"[dry-run] 不会执行。目标 {target_os}：\n  原始: {command}\n  将执行: {translated}\n  风险: {risk}" + (
        "\n  提示: " + " | ".join(warnings) if warnings else ""
    )
    return {
        "original_command": command,
        "translated_command": translated,
        "source_os": source_os,
        "target_os": target_os,
        "warnings": warnings,
        "risk_level": risk,
        "changes_made": changes,
        "read_only": is_read_only(command),
        "strictly_readonly": is_strictly_readonly(command),
        "dry_run_preview": preview,
    }
