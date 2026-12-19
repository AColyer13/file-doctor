"""Scan orchestration.

The cost estimate is built from a header sniff and file sizes before any parser,
YARA rule, or ClamAV scan runs. File bytes are never uploaded.
"""

from __future__ import annotations

import os
from datetime import date, datetime, timezone
from pathlib import Path

from filedoctor import __version__
from filedoctor.config import Limits, default_model_id, load_pricing
from filedoctor.identify import extension_of, identify
from filedoctor.malware import clam_scan, clamav_available, sha256_file, virustotal_lookup, yara_scan
from filedoctor.parsers import select_format
from filedoctor.pricing import build_estimate, price_tokens
from filedoctor.sandbox import run_parser
from filedoctor.traits import collect_traits, zip_info_for

HIGH_TRAITS = {"office_macro", "executable_disguised", "double_extension", "pdf_javascript", "pdf_launch", "archive_bomb", "image_bomb"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _read_head(path: Path, size: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(min(size, 8192))


def _skipped(display: str, size: int, message: str, status: str) -> dict:
    return {
        "display": display,
        "path": display,
        "size": size,
        "skipped": True,
        "status": status,
        "skip_reason": message,
        "tokens": {"input_tokens": 0, "output_tokens": 0, "basis": "skipped"},
    }


def prepare_file(path: Path, display: str, limits: Limits, pricing: dict) -> dict:
    """Cheap pass used for the estimate. Does not parse, scan, or inflate archives."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return _skipped(display, 0, f"Could not stat file: {exc}", "error")
    if size > limits.max_file_bytes:
        return _skipped(
            display,
            size,
            f"File is {size} bytes, over the {limits.max_file_bytes}-byte limit, and was not opened.",
            "skipped",
        )
    try:
        head = _read_head(path, size)
    except OSError as exc:
        return _skipped(display, size, f"Could not read file: {exc}", "error")
    ident = identify(head, display, inspect_containers=False)
    text = None
    if ident["kind"] in {"text", "rtf", "empty"}:
        try:
            text = head.decode("utf-8")
        except UnicodeDecodeError:
            text = None
    fmt = select_format(ident["kind"], extension_of(display), text)
    return {
        "path": path,
        "display": display,
        "size": size,
        "skipped": False,
        "status": "scanned",
        "pre_kind": ident["kind"],
        "pre_format": fmt,
        "tokens": tokens_for(size, fmt, pricing),
    }


def tokens_for(size: int, fmt: str, pricing: dict) -> dict:
    from filedoctor.pricing import tokens_for_file

    return tokens_for_file(size, fmt, pricing)


def _warning(message: str) -> dict:
    return {"message": message, "line": None, "column": None, "offset": None}


def _verdict(clam: dict, yara: dict, vt: dict, traits: list[dict]) -> str:
    yara_hit = any(match.get("class") == "malware" for match in yara.get("matches") or [])
    if clam.get("infected") or yara_hit or int(vt.get("malicious") or 0) > 0:
        return "malicious"
    high = any(trait["severity"] == "high" or trait["id"] in HIGH_TRAITS for trait in traits)
    if high or int(vt.get("suspicious") or 0) > 0:
        return "suspicious"
    return "clean"


def analyze_prepared(item: dict, limits: Limits, pricing: dict, *, vt: bool, model_id: str, on: date) -> dict:
    display = item["display"]
    if item.get("skipped"):
        return {
            "path": display,
            "size": item["size"],
            "sha256": None,
            "skipped": True,
            "magic": None,
            "debug": {
                "format": "skipped",
                "ok": False,
                "errors": [_warning(item["skip_reason"]) | {"severity": "error"}],
                "warnings": [],
                "details": {},
            },
            "traits": [],
            "malware": {
                "verdict": "skipped" if item["status"] == "skipped" else "error",
                "clamav": {"available": False, "infected": False, "signature": None, "error": "not scanned"},
                "yara": {"matches": [], "rules_loaded": 0, "errors": [], "engine": None},
                "virustotal": {"queried": False, "reason": "File was not scanned."},
            },
            "cost": {"input_tokens": 0, "output_tokens": 0, "basis": "skipped", "selected_model": model_id, "selected_usd": "0.00000000"},
        }
    path: Path = item["path"]
    blob = path.read_bytes()
    digest = sha256_file(path)
    ident = identify(blob, display, inspect_containers=True)
    zip_info = zip_info_for(path, blob, ident, limits)
    traits = collect_traits(blob, display, ident, limits, zip_info=zip_info)
    parsed = run_parser(path, timeout=limits.parse_timeout_seconds)
    if parsed.get("details", {}).get("bomb"):
        trait_id = "image_bomb" if parsed["format"] in {"png", "jpeg", "gif", "webp", "bmp", "tiff"} else "archive_bomb"
        if not any(trait["id"] == trait_id for trait in traits):
            traits.append(
                {
                    "id": trait_id,
                    "severity": "high",
                    "title": "Decompression bomb" if trait_id == "image_bomb" else "Archive bomb",
                    "detail": parsed["errors"][0]["message"] if parsed.get("errors") else "Expansion was stopped.",
                    "offset": 0,
                }
            )
    if not ident["extension_matches"] and not any(trait["id"] == "executable_disguised" for trait in traits):
        parsed.setdefault("warnings", []).append(
            _warning(
                f"Extension {ident['extension'] or '(none)'} does not match the detected type {ident['kind']}."
            )
        )
    yara = yara_scan(path, limits.yara_timeout_seconds)
    clam = clam_scan(path, limits.clam_timeout_seconds)
    if vt:
        vt_result = virustotal_lookup(digest, limits.vt_timeout_seconds)
    else:
        vt_result = {
            "queried": False,
            "reason": "Hash lookup is off. Pass --vt or tick the checkbox. Only the SHA-256 would be sent.",
        }
    model = next(row for row in pricing["models"] if row["id"] == model_id)
    priced = price_tokens(model, item["tokens"]["input_tokens"], item["tokens"]["output_tokens"], on)
    verdict = _verdict(clam, yara, vt_result, traits)
    return {
        "path": display,
        "size": item["size"],
        "sha256": digest,
        "skipped": False,
        "magic": ident,
        "debug": parsed,
        "traits": traits,
        "malware": {"verdict": verdict, "clamav": clam, "yara": yara, "virustotal": vt_result},
        "cost": {
            "input_tokens": item["tokens"]["input_tokens"],
            "output_tokens": item["tokens"]["output_tokens"],
            "basis": item["tokens"]["basis"],
            "selected_model": model_id,
            "selected_usd": priced["usd"],
        },
    }


def summarize(files: list[dict]) -> dict:
    counts = {"malicious": 0, "suspicious": 0, "clean": 0, "skipped": 0, "error": 0}
    parse_failures = 0
    for item in files:
        verdict = item["malware"]["verdict"]
        if verdict not in counts:
            verdict = "error"
        counts[verdict] += 1
        if not item.get("skipped") and not item["debug"]["ok"]:
            parse_failures += 1
    counts["files"] = len(files)
    counts["parse_failures"] = parse_failures
    return counts


def collect_files(target: Path, limits: Limits) -> tuple[list[tuple[Path, str]], list[str]]:
    if not target.exists():
        raise FileNotFoundError(f"No such file or directory: {target}")
    if target.is_file():
        return [(target, target.name)], []
    if not target.is_dir():
        raise FileNotFoundError(f"Not a file or directory: {target}")
    found: list[tuple[Path, str]] = []
    notices: list[str] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                notices.append(f"Skipped symlink {path}")
                continue
            if not path.is_file():
                continue
            found.append((path, str(path.relative_to(target))))
            if len(found) >= limits.max_files:
                notices.append(f"Stopped after {limits.max_files} files.")
                return found, notices
    return found, notices


def scan_entries(
    entries: list[dict],
    *,
    cloud: bool = False,
    vt: bool = False,
    model: str | None = None,
    on: date | None = None,
    notices: list[str] | None = None,
):
    """Yield estimate, then one event per file, then a done event.

    `entries` items are `{"path": Path, "display": str}` or
    `{"oversize": True, "display": str, "size": int}`.
    """
    limits = Limits.load()
    pricing = load_pricing()
    on = on or date.today()
    plan = "cloud" if cloud else "local"
    model_id = model or default_model_id(pricing)
    prepared = []
    for entry in entries:
        if entry.get("oversize"):
            prepared.append(
                _skipped(
                    entry["display"],
                    int(entry.get("size") or 0),
                    f"Upload is over the {limits.max_file_bytes}-byte limit and was not opened.",
                    "skipped",
                )
            )
        else:
            prepared.append(prepare_file(Path(entry["path"]), entry["display"], limits, pricing))
    engine = clamav_available().get("engine")
    estimate = build_estimate(
        prepared,
        plan=plan,
        model_id=model_id,
        clam_engine=engine,
        pricing=pricing,
        on=on,
        vt_requested=vt,
    )
    yield {"event": "estimate", "estimate": estimate}
    files = []
    for item in prepared:
        report = analyze_prepared(item, limits, pricing, vt=vt, model_id=model_id, on=on)
        files.append(report)
        yield {"event": "file", "file": report}
    summary = summarize(files)
    report = {
        "tool": "filedoctor",
        "version": __version__,
        "generated_at": _now(),
        "plan": plan,
        "content_uploaded": False,
        "notices": notices or [],
        "limits": {"max_file_bytes": limits.max_file_bytes, "max_files": limits.max_files},
        "estimate": estimate,
        "summary": summary,
        "files": files,
    }
    yield {"event": "done", "summary": summary, "report": report}


def scan_path(target: Path, *, cloud: bool = False, vt: bool = False, model: str | None = None, on: date | None = None) -> dict:
    limits = Limits.load()
    pairs, notices = collect_files(target, limits)
    entries = [{"path": path, "display": display} for path, display in pairs]
    done = None
    for event in scan_entries(entries, cloud=cloud, vt=vt, model=model, on=on, notices=notices):
        if event["event"] == "done":
            done = event["report"]
    if done is None:
        raise RuntimeError("scan produced no report")
    return done
