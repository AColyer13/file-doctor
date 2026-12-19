"""Command line: filedoctor scan PATH [--cloud] [--vt] [--json]."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from filedoctor import __version__
from filedoctor.config import ConfigError
from filedoctor.engine import scan_entries
from filedoctor.malware import clamav_available, virustotal_configured, yara_status
from filedoctor.render import print_estimate, print_file, print_summary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filedoctor",
        description="Debug files, estimate local versus cloud analysis cost, and scan for malware. File contents are not uploaded.",
    )
    parser.add_argument("--version", action="version", version=f"filedoctor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path", type=Path)
    scan.add_argument(
        "--cloud",
        action="store_true",
        help="Highlight the cloud price. Does not upload file contents or call a model.",
    )
    scan.add_argument("--json", action="store_true", help="Print the full report as JSON")
    scan.add_argument(
        "--vt",
        action="store_true",
        help="Look up each SHA-256 on VirusTotal. Sends the hash only. Requires VIRUSTOTAL_API_KEY.",
    )
    scan.add_argument("--model", default=None, help="Model id from config/pricing.yaml used as the cloud headline")

    serve = sub.add_parser("serve", help="Run the local web UI")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=None, help="Defaults to $PORT or 8847")

    sub.add_parser("health", help="Check config, YARA rules, and ClamAV")
    return parser


def _scan(args: argparse.Namespace) -> int:
    target = args.path
    from filedoctor.config import Limits
    from filedoctor.engine import collect_files

    pairs, notices = collect_files(target, Limits.load())
    entries = [{"path": path, "display": display} for path, display in pairs]
    exit_code = 0
    report = None
    first = True
    for event in scan_entries(entries, cloud=args.cloud, vt=args.vt, model=args.model, notices=notices):
        if args.json:
            if event["event"] == "done":
                report = event["report"]
            continue
        if event["event"] == "estimate":
            if first:
                print_estimate(event["estimate"])
                sys.stdout.flush()
                first = False
        elif event["event"] == "file":
            print_file(event["file"])
            sys.stdout.flush()
        elif event["event"] == "done":
            report = event["report"]
            for notice in report.get("notices") or []:
                print(f"notice    {notice}", file=sys.stderr)
            print_summary(event["summary"])
    if report is None:
        print("Scan produced no report.", file=sys.stderr)
        return 2
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    summary = report["summary"]
    if summary["malicious"] or summary["suspicious"]:
        exit_code = 1
    return exit_code


def _health() -> int:
    from filedoctor.config import Limits, load_pricing

    try:
        pricing = load_pricing()
        limits = Limits.load()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    yara = yara_status()
    clam = clamav_available()
    payload = {
        "ok": yara["rules_loaded"] > 0 and bool(pricing["models"]),
        "version": __version__,
        "models": [model["id"] for model in pricing["models"]],
        "max_file_bytes": limits.max_file_bytes,
        "yara": yara,
        "clamav": clam,
        "virustotal_configured": virustotal_configured(),
        "content_upload": False,
    }
    json.dump(payload, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if payload["ok"] else 1


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from filedoctor.webapp import app

    port = args.port if args.port is not None else int(os.environ.get("PORT", "8847"))
    uvicorn.run(app, host=args.host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "serve":
            return _serve(args)
        if args.command == "health":
            return _health()
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130
    return 2
