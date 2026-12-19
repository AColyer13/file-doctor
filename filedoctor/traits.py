"""Risky structural traits. These are not malware verdicts by themselves."""

from __future__ import annotations

import re
from pathlib import Path

from filedoctor.archive import inspect_zip
from filedoctor.config import Limits
from filedoctor.identify import OLE_MAGIC, EXECUTABLE_KINDS, extension_of

DOC_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".txt",
    ".csv", ".rtf", ".html", ".htm", ".xml",
}
BAIT_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs",
    ".vbe", ".ps1", ".msi", ".dll", ".hta", ".lnk", ".jar", ".app",
    ".pif", ".cpl", ".wsf",
}

PDF_JS = re.compile(br"/JavaScript\b")
PDF_JS_SHORT = re.compile(br"/JS[\s(/<]")
PDF_LAUNCH = re.compile(br"/Launch\b")
PDF_OPEN = re.compile(br"/OpenAction\b")


def _trait(trait_id: str, severity: str, title: str, detail: str, offset: int | None = None) -> dict:
    return {
        "id": trait_id,
        "severity": severity,
        "title": title,
        "detail": detail,
        "offset": offset,
    }


def _double_extension(name: str) -> str | None:
    base = Path(name.replace("\\", "/")).name
    path = Path(base)
    final = path.suffix.lower()
    inner = Path(path.stem).suffix.lower()
    if final in BAIT_EXTENSIONS and inner in DOC_EXTENSIONS:
        return f"{inner}{final}"
    return None


def _office_macro_names(names: list[str]) -> list[str]:
    found = []
    for name in names:
        lowered = name.lower()
        if lowered.endswith("vbaproject.bin") or lowered.endswith("vbadata.xml"):
            found.append(name)
    return found


def collect_traits(blob: bytes, name: str, ident: dict, limits: Limits, zip_info: dict | None = None) -> list[dict]:
    traits: list[dict] = []
    kind = ident["kind"]
    ext = extension_of(name)

    disguise = _double_extension(name)
    if disguise:
        traits.append(
            _trait(
                "double_extension",
                "high",
                "Double extension",
                f"The name ends in {disguise}. The last extension is a program or script type sitting behind a document or image extension.",
            )
        )

    if kind in EXECUTABLE_KINDS and ext not in BAIT_EXTENSIONS and ext not in {".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".msi", ".sys", ".ocx", ".drv", ".class"}:
        traits.append(
            _trait(
                "executable_disguised",
                "high",
                "Executable disguised by extension",
                f"Magic bytes say this is a {ident['description']}, but the extension is {ext or 'missing'}. The file was not executed.",
                offset=0,
            )
        )

    if kind == "pdf":
        js = PDF_JS.search(blob)
        js_short = PDF_JS_SHORT.search(blob)
        launch = PDF_LAUNCH.search(blob)
        opened = PDF_OPEN.search(blob)
        if js or js_short:
            match = js or js_short
            traits.append(
                _trait(
                    "pdf_javascript",
                    "high",
                    "Embedded JavaScript in PDF",
                    "The PDF contains a JavaScript action. The script was not executed.",
                    offset=match.start() if match else None,
                )
            )
        if launch:
            traits.append(
                _trait(
                    "pdf_launch",
                    "high",
                    "PDF launch action",
                    "The PDF contains a /Launch action, which can ask a reader to open another program. It was not launched.",
                    offset=launch.start(),
                )
            )
        if opened and not (js or js_short or launch):
            traits.append(
                _trait(
                    "pdf_open_action",
                    "medium",
                    "PDF open action",
                    "The PDF runs an action when opened. No JavaScript or launch action was seen in the bytes. It was not opened in a PDF reader.",
                    offset=opened.start(),
                )
            )

    if kind in {"zip", "docx", "xlsx", "pptx"} or blob.startswith(b"PK"):
        info = zip_info if zip_info is not None else None
        names = info["names"] if info else []
        macros = _office_macro_names(names)
        if not macros and b"vbaProject.bin" in blob and blob.startswith(b"PK"):
            macros = ["vbaProject.bin"]
        if macros:
            traits.append(
                _trait(
                    "office_macro",
                    "high",
                    "Office macro",
                    "The package contains "
                    + ", ".join(macros)
                    + ". The macro project was not executed or opened in Office.",
                )
            )
        if info and info.get("bomb"):
            traits.append(
                _trait(
                    "archive_bomb",
                    "high",
                    "Archive bomb",
                    "The ZIP directory claims an unsafe expansion and was not inflated. "
                    + " ".join(info.get("bomb_reasons") or []),
                )
            )

    if blob.startswith(OLE_MAGIC):
        ascii_hit = blob.find(b"_VBA_PROJECT")
        utf_hit = blob.find("_VBA_PROJECT".encode("utf-16le"))
        hit = ascii_hit if ascii_hit >= 0 else utf_hit
        if hit >= 0:
            traits.append(
                _trait(
                    "office_macro",
                    "high",
                    "Office macro",
                    "This OLE compound file contains a VBA project stream. The macro was not executed.",
                    offset=hit,
                )
            )

    return traits


def zip_info_for(path: Path, blob: bytes, ident: dict, limits: Limits) -> dict | None:
    if ident["kind"] in {"zip", "docx", "xlsx", "pptx"} or blob.startswith(b"PK\x03\x04"):
        return inspect_zip(path, limits)
    return None
