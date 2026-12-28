"""Command line for the human side. Messages are in Chinese; error codes stay in English."""

from __future__ import annotations

import argparse
import getpass
import json
import shlex
import sys
import time
import unicodedata
from pathlib import Path

from . import __version__
from . import ledger as L
from .errors import SafeBoxError
from .gateway import Gateway, default_home
from .ledger import Ledger, replay

HINTS = {
    "HOST_CONFLICT": "任务开始后你自己改过这些文件，SafeBox 没有覆盖它们。AI 的改动已存成补丁，可以手动合并。",
    "UNSAFE_HOST_PATH": "要写的位置在你的项目里是链接（符号链接或 Junction），可能通向项目外面，SafeBox 没有往里写。AI 的改动已存成补丁。",
    "VERIFICATION_REQUIRED": "先运行 safebox verify，验收 PASS 之后才能批准。",
    "DOCKER_UNAVAILABLE": "Docker 没装或没启动。SafeBox 不会自动降级；确认风险后可以用 init --adapter local。",
    "IMAGE_MISSING": "先在项目目录运行：docker build -t safebox-runner:0.1 docker",
    "PARTIAL_COMMIT": "提交中途断过。运行 safebox rollback 恢复原文件。",
    "BUSY": "这个任务还有操作没结束，稍等再试。",
}


def clean(text: str) -> str:
    """Show control and bidirectional characters literally, so a file cannot repaint the review screen."""
    return "".join(
        c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else f"\\u{ord(c):04x}"
        for c in text.replace("\r\n", "␍\n")
    )


def out(text: str = "") -> None:
    print(clean(str(text)))


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _parse_check(text: str) -> dict:
    """'python-test tests -q' -> profile and args. shlex only splits; nothing is executed."""
    words = shlex.split(text.replace("\\", "/"))
    if not words:
        raise SafeBoxError("INVALID_ARGS", "empty check")
    return {"profile": words[0], "args": words[1:]}


def _pick(ledger: Ledger, task_id: str | None, states=None) -> str:
    """Use the given task, or the only one that fits."""
    if task_id:
        return ledger.get_task(task_id)["id"]
    fits = [t["id"] for t in ledger.list_tasks() if t["state"] in (states or set(L.STATES) - L.TERMINAL)]
    if len(fits) != 1:
        raise SafeBoxError(
            "TASK_AMBIGUOUS", f"{len(fits)} 个任务符合条件，请写明任务 ID：{', '.join(fits) or '（没有）'}"
        )
    return fits[0]


def _interactive() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def _show_changes(view: dict, patch: bool = True) -> None:
    diff = view["diff"]
    for key, label in (("added", "新增"), ("modified", "修改"), ("deleted", "删除")):
        for path in diff[key]:
            out(f"  {label}  {path}" + ("  [二进制]" if path in diff["binary"] else ""))
    for item in view["suppressed"]:
        out(f"  不写回  {item['path']}  ({item['reason']})")
    for item in view["unsafe"]:
        out(f"  危险条目  {item['path']}  ({item['reason']})")
    for warning in view["warnings"]:
        out(f"  注意  {warning}")
    if patch:
        out("\n" + diff["text"])


def cmd_init(gw: Gateway, args) -> int:
    scan = gw.preview(args.workspace, args.exclude)
    out(f"会复制 {len(scan['files'])} 个文件：")
    names = list(scan["files"])
    for path in names if args.show_all else names[:30]:
        out(f"  + {path}")
    if len(names) > 30 and not args.show_all:
        out(f"  …还有 {len(names) - 30} 个，加 --show-all 看全部")
    out(f"不会复制 {len(scan['excluded_files'])} 项：")
    for item in scan["excluded_files"]:
        out(f"  - {item['path']}  ({item['reason']})")
    if args.adapter == "local":
        out("\n警告：local 只是复制了一份文件夹，不是安全隔离。脚本能联网，也能读写你账号能碰的所有文件。")
    if not args.yes:
        if not _interactive():
            raise SafeBoxError("NEEDS_INTERACTIVE", "请在终端里确认清单，或加 --yes")
        if input("\n清单没问题就输入 y：").strip().lower() != "y":
            out("已取消，什么都没创建。")
            return 1
    task_id = gw.init_task(
        args.workspace,
        checks=[_parse_check(c) for c in args.check or ["python-test"]],
        adapter=args.adapter,
        step_budget=args.steps,
        ttl_seconds=int(args.hours * 3600),
        protected=args.protect,
        excludes=args.exclude,
        image=args.image,
    )
    out(f"\n任务 {task_id} 已就绪。MCP 启动命令：")
    out(f'  "{sys.executable}" -m safebox mcp-serve --task {task_id}')
    return 0


def cmd_status(gw: Gateway, args) -> int:
    tasks = [gw.ledger.get_task(args.task)] if args.task else gw.ledger.list_tasks()
    if not tasks:
        out("还没有任务。")
    for task in tasks:
        last = gw.ledger.latest_verification(task["id"])
        out(
            f"{task['id']}  {task['state']:<18} 步数 {task['steps_used']}/{task['step_budget']}  "
            f"验收 {last['verdict'] if last else '-'}  {task['adapter']}  {task['workspace']}"
        )
    return 0


def cmd_diff(gw: Gateway, args) -> int:
    task_id = _pick(gw.ledger, args.task)
    view = gw.peek_diff(task_id)
    _show_changes(view)
    if not view["diff"]["changes"]:
        out("没有改动。")
    return 0


def cmd_verify(gw: Gateway, args) -> int:
    task_id = _pick(gw.ledger, args.task, {L.RUNNING})
    result = gw.verify(task_id)
    for check in result["report"]["checks"]:
        out(
            f"{'通过' if check['passed'] else '没过'}  {check['check']}  exit={check['exit_code']}  {check['duration_ms']} ms"
        )
        if not check["passed"]:
            out(check["stdout"][-4000:] + check["stderr"][-2000:])
    if error := result["report"].get("error"):
        out(f"原因：{error} {result['report'].get('unsafe') or result['report'].get('paths') or ''}")
    out(f"结论：{result['verdict']}")
    if result["verdict"] == "PASS":
        out(f"下一步：safebox approve {task_id}")
        return 0
    return 1


def cmd_approve(gw: Gateway, args) -> int:
    # No --yes on purpose: an agent that can run commands must not be able to approve itself in passing.
    if not _interactive():
        raise SafeBoxError("NEEDS_INTERACTIVE", "批准只能由人在终端里完成")
    task_id = _pick(gw.ledger, args.task, {L.AWAITING_APPROVAL})
    view = gw.review(task_id)
    out(f"任务 {task_id} → {gw.ledger.get_task(task_id)['workspace']}\n")
    _show_changes(view)
    if view["unrelated_host_changes"]:
        out(f"注意：验收之后这些没被 AI 改的文件也变了，验收结果未必还准：{view['unrelated_host_changes']}")
    if view["unsafe_host_paths"]:
        out(f"路径里有链接：{view['unsafe_host_paths']}（继续也会被拒绝，不会写到链接指向的地方）")
    if view["conflicts"]:
        out(f"冲突：{view['conflicts']}（继续也会被拒绝，不会覆盖）")
    short = view["tree_hash"][:8]
    if input(f"看完 diff 后，输入 {short} 才会写回：").strip() != short:
        out("没有批准，什么都没写。")
        return 1
    result = gw.approve_and_commit(task_id, approved_hash=view["tree_hash"], approver=getpass.getuser())
    out(f"已写回：新增 {len(result['added'])}，修改 {len(result['modified'])}，删除 {len(result['deleted'])}")
    out(f"原文件备份：{result['backup']}")
    return 0


def cmd_resume(gw: Gateway, args) -> int:
    task_id = _pick(gw.ledger, args.task, {L.AWAITING_APPROVAL, L.RECOVERY_REQUIRED})
    out(f"任务 {task_id} 现在是 {gw.resume(task_id)}")
    return 0


def cmd_rollback(gw: Gateway, args) -> int:
    task_id = _pick(gw.ledger, args.task)
    restored = gw.rollback(task_id, cancel=args.cancel)
    out(
        f"任务 {task_id} 已{'取消' if args.cancel else '回滚'}，沙箱已丢弃。"
        + (f" 恢复了 {restored}" if restored else "")
    )
    return 0


def cmd_replay(args) -> int:
    """Opens the ledger read-only and touches nothing else."""
    ledger = Ledger(Path(args.home) / "ledger.sqlite3", read_only=True)
    try:
        record = replay(ledger, args.task)
    finally:
        ledger.close()
    if args.json:
        out(json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True))
        return 0 if record["consistent"] else 1
    out(f"任务 {record['task_id']}  {record['workspace']}")
    for event in record["events"]:
        head = f"{event['seq']:>4}  {_when(event['ts'])}  {event['kind']:<13} "
        if event["kind"] == "state":
            step = event["args"]
            out(head + f"{step['from'] or '-'} → {step['to']}  {step['reason']}")
        elif event["kind"] == "tool_call":
            outcome = "ok" if event["ok"] else event["error_code"]
            shown = json.dumps(event["args"], ensure_ascii=False)
            out(head + f"{event['tool_name']} {shown[:120]}  → {outcome}  {event['duration_ms']} ms")
        elif event["kind"] == "verification":
            out(head + event["result"]["verdict"])
        else:
            out(head + (event["tool_name"] or event["error_code"] or ""))
    out(f"最终状态 {record['final_state']}，记录{'一致' if record['consistent'] else '有问题'}")
    for problem in record["problems"]:
        out(f"  {problem}")
    return 0 if record["consistent"] else 1


def cmd_mcp(gw: Gateway, args) -> int:
    from .mcp_server import McpServer

    task_id = _pick(gw.ledger, args.task, {L.RUNNING})
    print(f"safebox: serving task {task_id} on stdio", file=sys.stderr)
    McpServer(gw, task_id).serve()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="safebox", description="给 AI 用的安全执行小环境")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--home", default=str(default_home()), help="数据目录，默认 ~/.safebox")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="复制项目，建立任务")
    init.add_argument("workspace")
    init.add_argument("--adapter", choices=("docker", "local"), default="docker")
    init.add_argument("--check", action="append", help='验收命令，可重复，例如 --check "python-test tests"')
    init.add_argument("--protect", action="append", default=[], help="禁止 AI 修改的路径，例如 tests")
    init.add_argument("--exclude", action="append", default=[], help="额外不复制的文件")
    init.add_argument("--steps", type=int, default=100, help="AI 最多调用多少次工具")
    init.add_argument("--hours", type=float, default=24, help="任务有效时间")
    init.add_argument("--image", help="自定义 Docker 镜像")
    init.add_argument("--show-all", action="store_true")
    init.add_argument("--yes", action="store_true", help="不再确认复制清单")
    for name, text in (
        ("status", "看任务状态"),
        ("diff", "看 AI 改了什么"),
        ("verify", "在干净副本里跑验收"),
        ("approve", "看 diff 并批准写回"),
        ("resume", "重新打开等待批准或中断的任务"),
    ):
        sub.add_parser(name, help=text).add_argument("task", nargs="?")
    back = sub.add_parser("rollback", help="丢弃沙箱，必要时恢复原文件")
    back.add_argument("task", nargs="?")
    back.add_argument("--cancel", action="store_true", help="记为 CANCELLED")
    rep = sub.add_parser("replay", help="离线回放记录，不调用模型")
    rep.add_argument("task")
    rep.add_argument("--json", action="store_true")
    sub.add_parser("mcp-serve", help="启动 MCP（stdio）").add_argument("--task")
    from .mcp_bridge import add_bridge_parser

    add_bridge_parser(sub)
    return parser


COMMANDS = {
    "init": cmd_init,
    "status": cmd_status,
    "diff": cmd_diff,
    "verify": cmd_verify,
    "approve": cmd_approve,
    "resume": cmd_resume,
    "rollback": cmd_rollback,
    "mcp-serve": cmd_mcp,
}


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # a GBK pipe on Windows must not crash the output
    args = build_parser().parse_args(argv)
    try:
        if args.command == "replay":
            return cmd_replay(args)
        if args.command == "bridge":
            from .mcp_bridge import run_bridge_cli

            return run_bridge_cli(args)
        gw = Gateway(Path(args.home))
        try:
            for task in gw.recover():
                print(f"任务 {task['id']} 上次中断，现在是 {task['state']}", file=sys.stderr)
            return COMMANDS[args.command](gw, args)
        finally:
            gw.close()
    except SafeBoxError as exc:
        print(clean(str(exc)), file=sys.stderr)
        if exc.code in HINTS:
            print(HINTS[exc.code], file=sys.stderr)
        if exc.data:
            print(clean(json.dumps(exc.data, ensure_ascii=False)), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
