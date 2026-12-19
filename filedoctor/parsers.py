"""Validate common formats. Nothing here launches the file's native application."""

from __future__ import annotations

import ast
import csv
import gzip
import io
import re
import zipfile
from pathlib import Path

import yaml
from defusedxml.ElementTree import ParseError as XmlParseError
from defusedxml.ElementTree import fromstring as xml_fromstring
from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from filedoctor.archive import inspect_zip
from filedoctor.config import Limits
from filedoctor.identify import extension_of, identify

try:
    import olefile
except ImportError:  # pragma: no cover
    olefile = None


class _NoAliasLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects anchors and aliases (billion-laughs style)."""

    def compose_node(self, parent, index):  # type: ignore[override]
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(None, None, "YAML aliases are disabled", event.start_mark)
        return super().compose_node(parent, index)


def _issue(message: str, line: int | None = None, column: int | None = None, offset: int | None = None) -> dict:
    return {"message": message, "line": line, "column": column, "offset": offset}


def _result(fmt: str, errors: list[dict] | None = None, warnings: list[dict] | None = None, details: dict | None = None) -> dict:
    errors = errors or []
    warnings = warnings or []
    return {
        "format": fmt,
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "details": details or {},
    }


def _offset_at(text: str, line: int | None, column: int | None) -> int | None:
    if not line or line < 1:
        return None
    lines = text.splitlines(keepends=True)
    if line > len(lines):
        return len(text)
    return sum(len(part) for part in lines[: line - 1]) + max((column or 1) - 1, 0)


def _decode(blob: bytes) -> tuple[str | None, dict | None]:
    if blob.startswith(b"\xef\xbb\xbf"):
        blob = blob[3:]
    try:
        return blob.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, _issue(f"Not valid UTF-8: {exc.reason}", offset=exc.start)


def select_format(kind: str, ext: str, text: str | None) -> str:
    if kind not in {"text", "empty"}:
        return kind
    if kind == "empty":
        return "empty"
    if text is None:
        return "text"
    stripped = text.lstrip("\ufeff \t\r\n")
    first = text.splitlines()[0] if text.splitlines() else ""
    if ext == ".py" or (first.startswith("#!") and "python" in first.lower()):
        return "python"
    if ext == ".json" or (stripped[:1] in "{[" and ext not in {".py"}):
        if ext == ".json" or stripped[:1] in "{[":
            return "json"
    if ext in {".xml", ".svg", ".xhtml"} or stripped.startswith("<?xml"):
        return "xml"
    if ext in {".html", ".htm"} or stripped.lower().startswith("<!doctype html") or stripped.lower().startswith("<html"):
        return "html"
    if ext in {".yml", ".yaml"} or stripped.startswith("---"):
        return "yaml"
    if ext in {".csv", ".tsv"}:
        return "csv"
    if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        return "javascript"
    if ext in {".c", ".h", ".cc", ".cpp", ".java", ".go", ".rs", ".css"}:
        return "source"
    return "text"


def _parse_json(text: str) -> dict:
    import json

    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        return _result(
            "json",
            errors=[_issue(exc.msg, line=exc.lineno, column=exc.colno, offset=exc.pos)],
        )
    kind = type(value).__name__
    return _result("json", details={"top_type": kind, "bytes": len(text.encode("utf-8"))})


def _parse_yaml(text: str) -> dict:
    try:
        value = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 — aliases disabled, safe loader
    except yaml.YAMLError as exc:
        line = column = None
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = mark.line + 1
            column = mark.column + 1
        return _result(
            "yaml",
            errors=[_issue(str(exc).splitlines()[0], line=line, column=column, offset=_offset_at(text, line, column))],
        )
    return _result("yaml", details={"top_type": type(value).__name__})


def _parse_xml(text: str, fmt: str = "xml") -> dict:
    try:
        root = xml_fromstring(text.encode("utf-8"))
    except XmlParseError as exc:
        line = column = None
        position = getattr(exc, "position", None)
        if position:
            line, column = position
        return _result(fmt, errors=[_issue(str(exc).splitlines()[0], line=line, column=column, offset=_offset_at(text, line, column))])
    except Exception as exc:  # defusedxml raises EntitiesForbidden and friends
        return _result(fmt, errors=[_issue(exc.__class__.__name__ + ": " + str(exc).splitlines()[0])])
    return _result(fmt, details={"root": root.tag})


def _parse_html(text: str) -> dict:
    warnings = []
    if re.search(r"<\s*script\b", text, flags=re.IGNORECASE):
        warnings.append(
            _issue(
                "HTML contains a script element. It was not executed.",
                line=1,
            )
        )
    # Well-formed XHTML still gets a structured parse. Ordinary HTML is reported, not rejected.
    stripped = text.lstrip()
    if stripped.startswith("<?xml"):
        parsed = _parse_xml(text, "html")
        parsed["warnings"] = warnings + parsed["warnings"]
        parsed["ok"] = not parsed["errors"]
        return parsed
    return _result("html", warnings=warnings, details={"bytes": len(text.encode("utf-8"))})


def _parse_csv(text: str, ext: str, limits: Limits) -> dict:
    delimiter = "\t" if ext == ".tsv" else ","
    if ext not in {".csv", ".tsv"}:
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",\t;|")
            delimiter = dialect.delimiter
        except csv.Error:
            delimiter = ","
    rows = []
    try:
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        for index, row in enumerate(reader, start=1):
            if index > limits.max_csv_rows:
                return _result(
                    "csv",
                    warnings=[_issue(f"Stopped after {limits.max_csv_rows} rows.", line=limits.max_csv_rows)],
                    details={"delimiter": delimiter, "rows_seen": limits.max_csv_rows},
                )
            if any(cell.strip() for cell in row):
                rows.append((index, row))
    except csv.Error as exc:
        return _result("csv", errors=[_issue(str(exc))])
    if not rows:
        return _result("csv", warnings=[_issue("CSV has no data rows.", line=1)], details={"delimiter": delimiter})
    width = len(rows[0][1])
    for line, row in rows[1:]:
        if len(row) != width:
            return _result(
                "csv",
                errors=[
                    _issue(
                        f"Row {line} has {len(row)} fields; the first row has {width}.",
                        line=line,
                        column=1,
                        offset=_offset_at(text, line, 1),
                    )
                ],
                details={"delimiter": delimiter, "expected_fields": width},
            )
    return _result("csv", details={"delimiter": delimiter, "rows": len(rows), "fields": width})


def _parse_python(text: str) -> dict:
    try:
        ast.parse(text)
    except SyntaxError as exc:
        return _result(
            "python",
            errors=[
                _issue(
                    exc.msg or "invalid syntax",
                    line=exc.lineno,
                    column=exc.offset,
                    offset=_offset_at(text, exc.lineno, exc.offset),
                )
            ],
        )
    return _result("python", details={"parser": "ast"})


def _brace_check(text: str, fmt: str) -> dict:
    pairs = {")": "(", "]": "[", "}": "{"}
    opening = set(pairs.values())
    stack: list[tuple[str, int, int]] = []
    line = 1
    column = 0
    in_string: str | None = None
    escape = False
    for index, char in enumerate(text):
        column += 1
        if char == "\n":
            line += 1
            column = 0
            continue
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == in_string:
                in_string = None
            continue
        if char in {"'", '"', "`"}:
            in_string = char
            continue
        if char in opening:
            stack.append((char, line, column))
        elif char in pairs:
            if not stack or stack[-1][0] != pairs[char]:
                return _result(
                    fmt,
                    errors=[_issue(f"Unmatched {char}", line=line, column=column, offset=index)],
                )
            stack.pop()
    if stack:
        opener, line, column = stack[-1]
        return _result(
            fmt,
            errors=[_issue(f"Unclosed {opener}", line=line, column=column, offset=_offset_at(text, line, column))],
        )
    return _result(fmt, details={"parser": "brace-balance"})


def _parse_pdf(path: Path) -> dict:
    warnings: list[dict] = []
    try:
        reader = PdfReader(str(path), strict=False)
    except (PdfReadError, OSError, ValueError) as exc:
        return _result("pdf", errors=[_issue(str(exc).splitlines()[0] or "PDF could not be parsed")])
    except Exception as exc:
        return _result("pdf", errors=[_issue(f"{exc.__class__.__name__}: {exc}")])
    encrypted = bool(getattr(reader, "is_encrypted", False))
    if encrypted:
        warnings.append(_issue("PDF is encrypted. Page text was not extracted."))
    pages = None
    try:
        pages = len(reader.pages)
    except Exception as exc:
        warnings.append(_issue(f"Page tree could not be read: {exc}"))
    return _result("pdf", warnings=warnings, details={"pages": pages, "encrypted": encrypted, "parser": "pypdf"})


def _parse_image(path: Path, kind: str, limits: Limits) -> dict:
    Image.MAX_IMAGE_PIXELS = limits.max_image_pixels
    try:
        with Image.open(path) as image:
            image.verify()
        with Image.open(path) as image:
            image.load()
            size = image.size
            fmt = image.format
    except Image.DecompressionBombError as exc:
        return _result(
            kind,
            errors=[_issue(f"Image decompression bomb: {exc}")],
            details={"bomb": True},
        )
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        return _result(kind, errors=[_issue(str(exc).splitlines()[0] or "image could not be decoded")])
    return _result(kind, details={"format": fmt, "size": list(size), "parser": "pillow"})


def _parse_zip(path: Path, kind: str, limits: Limits) -> dict:
    info = inspect_zip(path, limits)
    if not info["ok"]:
        return _result(kind, errors=[_issue(info["error"] or "invalid zip", offset=0)])
    warnings = [_issue(note) for note in info.get("read_notes") or []]
    errors = []
    if info["bomb"]:
        errors.append(
            _issue(
                "Archive was not decompressed because it looks like a bomb. " + " ".join(info["bomb_reasons"]),
                offset=0,
            )
        )
    elif info["encrypted"]:
        warnings.append(_issue("Archive contains encrypted members. Those members were not extracted."))
    details = {
        "members": info["member_count"],
        "uncompressed_bytes": info["total_uncompressed"],
        "max_ratio": info["max_ratio"],
        "decompressed": not info["bomb"],
    }
    if info["bomb"]:
        return _result(kind, errors=errors, warnings=warnings, details=details)
    for name, payload in info["members"].items():
        if not name.lower().endswith(".xml"):
            continue
        text, decode_error = _decode(payload)
        if decode_error:
            errors.append(_issue(f"{name}: {decode_error['message']}", offset=decode_error["offset"]))
            continue
        parsed = _parse_xml(text or "", "xml")
        if parsed["errors"]:
            first = parsed["errors"][0]
            errors.append(
                _issue(
                    f"{name}: {first['message']}",
                    line=first["line"],
                    column=first["column"],
                    offset=first["offset"],
                )
            )
    return _result(kind, errors=errors, warnings=warnings, details=details)


def _parse_ole(path: Path, kind: str) -> dict:
    if olefile is None:
        return _result(kind, warnings=[_issue("olefile is not installed; OLE streams were not listed.")])
    try:
        if not olefile.isOleFile(str(path)):
            return _result(kind, errors=[_issue("OLE header did not match a readable compound file.", offset=0)])
        with olefile.OleFileIO(str(path)) as ole:
            streams = ["/".join(part) for part in ole.listdir()]
    except Exception as exc:
        return _result(kind, errors=[_issue(f"OLE directory could not be read: {exc}")])
    return _result(kind, details={"streams": streams[:80], "stream_count": len(streams), "parser": "olefile"})


def _parse_gzip(path: Path, limits: Limits) -> dict:
    raw = path.read_bytes()
    if len(raw) < 10:
        return _result("gzip", errors=[_issue("gzip header is truncated", offset=len(raw))])
    produced = 0
    cap = min(limits.max_archive_uncompressed_bytes, limits.max_member_bytes)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as handle:
            while produced <= cap:
                chunk = handle.read(64 * 1024)
                if not chunk:
                    break
                produced += len(chunk)
                if produced > cap:
                    break
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        return _result("gzip", errors=[_issue(str(exc).splitlines()[0] or "gzip could not be read", offset=0)])
    if produced > cap:
        return _result(
            "gzip",
            errors=[_issue(f"gzip expanded past {cap} bytes and was stopped", offset=0)],
            details={"produced_bytes": produced, "bomb": True},
        )
    ratio = produced / max(len(raw), 1)
    warnings = []
    if ratio > limits.max_compression_ratio and produced > 1024 * 1024:
        warnings.append(_issue(f"High gzip ratio ({ratio:.0f}:1). Expansion stopped at the configured cap."))
    return _result("gzip", warnings=warnings, details={"uncompressed_bytes": produced, "ratio": round(ratio, 2)})


def parse_file(path: Path, limits: Limits | None = None) -> dict:
    limits = limits or Limits.load()
    blob = path.read_bytes()
    if len(blob) > limits.max_file_bytes:
        return _result("skipped", errors=[_issue("File exceeds the size limit and was not parsed.", offset=0)])
    ident = identify(blob, path.name)
    text, decode_error = (None, None)
    if ident["kind"] in {"text", "rtf"}:
        text, decode_error = _decode(blob)
    fmt = select_format(ident["kind"], extension_of(path.name), text)
    if fmt == "empty":
        return _result("empty", errors=[_issue("File is empty.", line=1, column=1, offset=0)])
    if decode_error and fmt in {"json", "yaml", "xml", "html", "csv", "python", "javascript", "source", "text"}:
        return _result(fmt, errors=[decode_error])
    if fmt == "json":
        return _parse_json(text or "")
    if fmt == "yaml":
        return _parse_yaml(text or "")
    if fmt == "xml":
        return _parse_xml(text or "")
    if fmt == "html":
        return _parse_html(text or "")
    if fmt == "csv":
        return _parse_csv(text or "", extension_of(path.name), limits)
    if fmt == "python":
        return _parse_python(text or "")
    if fmt in {"javascript", "source"}:
        return _brace_check(text or "", fmt)
    if fmt == "pdf":
        return _parse_pdf(path)
    if fmt in {"png", "jpeg", "gif", "webp", "bmp", "tiff"}:
        parsed = _parse_image(path, fmt, limits)
        if parsed["details"].get("bomb"):
            parsed["details"]["trait"] = "image_bomb"
        return parsed
    if fmt in {"zip", "docx", "xlsx", "pptx"}:
        return _parse_zip(path, fmt, limits)
    if fmt in {"ole", "doc", "xls", "ppt"}:
        return _parse_ole(path, fmt)
    if fmt == "gzip":
        return _parse_gzip(path, limits)
    if fmt in {"rar", "7z"}:
        return _result(fmt, warnings=[_issue(f"{fmt.upper()} contents were not extracted. There is no sandboxed reader for this format.")])
    if fmt in {"pe", "elf", "macho", "dos", "java-class"}:
        return _result(
            fmt,
            warnings=[_issue(f"{ident['description']} was identified and not executed.")],
            details={"executed": False},
        )
    if fmt == "text":
        lines = (text or "").count("\n") + (1 if text else 0)
        return _result("text", details={"lines": lines, "bytes": len(blob)})
    return _result(fmt, warnings=[_issue("No format-specific parser ran. The file was not opened in a native application.")])
