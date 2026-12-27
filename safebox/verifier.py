"""Independent verifier: fixed checks, chosen by a human at init, run on a clean copy.

The checks run in a NEW sandbox built from the exact files that would be committed. Leftovers in
the agent's sandbox (caches, ignored files, background processes) therefore cannot influence them.
"""

from __future__ import annotations

import re
from pathlib import Path

from .errors import SafeBoxError
from .profiles import parse_command
from .sandbox import SandboxAdapter


def run_checks(adapter: SandboxAdapter, ref: str, candidate: Path, checks: list[dict]) -> tuple[str, dict]:
    """Return (verdict, report). ERROR means the checks could not run; it never counts as a pass."""
    results = []
    verdict = "PASS" if checks else "ERROR"
    try:
        for spec in checks:
            command = parse_command(spec)
            adapter.create(ref, candidate)  # one clean sandbox per check
            result = adapter.exec(ref, command)
            pattern = command.profile.pass_pattern
            passed = result.exit_code == 0 and (pattern is None or bool(re.search(pattern, result.stdout)))
            if not passed:
                verdict = "FAIL"
            results.append(
                {
                    "check": spec,
                    "passed": passed,
                    "exit_code": result.exit_code,
                    "timed_out": result.timed_out,
                    "duration_ms": result.duration_ms,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "truncated": result.truncated,
                }
            )
    except (SafeBoxError, OSError) as exc:
        return "ERROR", {"checks": results, "error": str(exc)}
    finally:
        try:
            adapter.destroy(ref)
        except (SafeBoxError, OSError):
            pass  # the next create() removes a leftover of the same name
    return verdict, {"checks": results}
