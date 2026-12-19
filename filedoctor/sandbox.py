"""Run the parser in a child process with a timeout and a CPU cap.

The child only imports parsers. It does not receive a shell and it is killed
if it runs long. This is a resource sandbox, not a claim of perfect isolation.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_parser(path: Path, timeout: float) -> dict:
    env = os.environ.copy()
    env["FILEDOCTOR_PARSE_TIMEOUT"] = str(max(int(timeout), 1))
    root = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [sys.executable, "-m", "filedoctor.worker", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=env,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill(proc)
        return {
            "format": "unknown",
            "ok": False,
            "errors": [
                {
                    "message": "Parser sandbox timed out. The file was not opened in its native application.",
                    "line": None,
                    "column": None,
                    "offset": None,
                }
            ],
            "warnings": [],
            "details": {"sandboxed": True, "timed_out": True},
        }
    if proc.returncode != 0:
        tail = (stderr or stdout or "parser sandbox failed").strip().splitlines()
        return {
            "format": "unknown",
            "ok": False,
            "errors": [
                {
                    "message": "Parser sandbox failed: " + (tail[-1] if tail else "unknown error"),
                    "line": None,
                    "column": None,
                    "offset": None,
                }
            ],
            "warnings": [],
            "details": {"sandboxed": True},
        }
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return {
            "format": "unknown",
            "ok": False,
            "errors": [
                {
                    "message": "Parser sandbox returned data that was not JSON.",
                    "line": None,
                    "column": None,
                    "offset": None,
                }
            ],
            "warnings": [],
            "details": {"sandboxed": True},
        }
    parsed.setdefault("details", {})
    parsed["details"]["sandboxed"] = True
    return parsed
