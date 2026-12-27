#!/usr/bin/env python3
"""A stand-in for the docker CLI, for machines without a daemon.

It logs every argv and imitates create/start/kill/rm/cp/exec on a plain folder, so the adapter's
real code path runs. It provides no isolation and proves nothing about Docker's own security.
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

STATE = Path(__file__).resolve().parent / "state"
args = sys.argv[1:]
STATE.mkdir(exist_ok=True)
with open(STATE / "log.jsonl", "a") as log:
    log.write(json.dumps(args) + "\n")


def fail(message, code=1):
    sys.stderr.write(message + "\n")
    sys.exit(code)


def workspace(ref):
    path = STATE / ref / "workspace"
    if not path.is_dir():
        fail(f"Error response from daemon: No such container: {ref}")
    return path


command = args[0]
if command == "create":
    (STATE / args[args.index("--name") + 1] / "workspace").mkdir(parents=True)
elif command in ("start", "kill"):
    workspace(args[1])
elif command == "rm":
    workspace(args[-1])
    shutil.rmtree(STATE / args[-1])
elif command == "cp" and args[1] == "-":
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
        tar.extractall(workspace(args[2].split(":")[0]), filter="fully_trusted" if os.getuid() == 0 else "data")
elif command == "cp":
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        tar.add(workspace(args[1].split(":")[0]), arcname="workspace")
elif command == "exec":
    env, i = {"PATH": "/usr/bin:/bin"}, 1
    while args[i].startswith("-"):
        if args[i] == "-e":
            key, _, value = args[i + 1].partition("=")
            env[key] = value
            i += 1
        i += 1
    root = workspace(args[i])
    argv = [str(root) if a == "/workspace" else a for a in args[i + 1 :]]
    if argv[0] == "python":
        argv[0] = sys.executable
    sys.exit(subprocess.run(argv, cwd=root, env=env).returncode)
else:
    fail(f"unknown command {command}")
