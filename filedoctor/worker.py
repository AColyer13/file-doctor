"""Child process entry point. Reads one file and prints a JSON parse result."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def _cap_cpu() -> None:
    seconds = int(os.environ.get("FILEDOCTOR_PARSE_TIMEOUT", "8"))
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (max(seconds, 1), max(seconds, 1) + 1))
    except (ImportError, ValueError, OSError):
        return


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m filedoctor.worker FILE", file=sys.stderr)
        return 2
    _cap_cpu()
    path = Path(argv[0])
    from filedoctor.config import Limits
    from filedoctor.parsers import parse_file

    try:
        result = parse_file(path, Limits.load())
    except Exception as exc:  # last resort so the parent gets JSON, not a traceback-only crash
        result = {
            "format": "unknown",
            "ok": False,
            "errors": [
                {
                    "message": f"{exc.__class__.__name__}: {exc}",
                    "line": None,
                    "column": None,
                    "offset": None,
                }
            ],
            "warnings": [],
            "details": {},
        }
    json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
