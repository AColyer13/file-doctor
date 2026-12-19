"""Detect a file's type from magic bytes.

Text formats share the same 'text' signature, so JSON, YAML, XML, CSV, and
source are classified from the content itself. The extension is used only as
a hint after the bytes have already been read, and it never overrides a
binary signature.
"""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
TEXT_KINDS = {"text", "empty"}
EXECUTABLE_KINDS = {"pe", "elf", "macho", "dos", "java-class"}

# Extension families used only to report a mismatch. Binary detection does not
# consult this table.
EXTENSION_KINDS = {
    ".pdf": {"pdf"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".webp": {"webp"},
    ".bmp": {"bmp"},
    ".tif": {"tiff"},
    ".tiff": {"tiff"},
    ".docx": {"docx"},
    ".xlsx": {"xlsx"},
    ".xlsm": {"xlsx"},
    ".pptx": {"pptx"},
    ".zip": {"zip", "docx", "xlsx", "pptx"},
    ".gz": {"gzip"},
    ".tgz": {"gzip"},
    ".rar": {"rar"},
    ".7z": {"7z"},
    ".exe": {"pe", "dos"},
    ".dll": {"pe"},
    ".scr": {"pe", "dos"},
    ".so": {"elf"},
    ".elf": {"elf"},
    ".dylib": {"macho"},
    ".class": {"java-class"},
    ".json": {"text"},
    ".txt": {"text"},
    ".csv": {"text"},
    ".tsv": {"text"},
    ".xml": {"text"},
    ".html": {"text"},
    ".htm": {"text"},
    ".py": {"text"},
    ".yml": {"text"},
    ".yaml": {"text"},
    ".js": {"text"},
    ".rtf": {"rtf"},
    ".doc": {"ole", "doc"},
    ".xls": {"ole", "xls"},
    ".ppt": {"ole", "ppt"},
}


def extension_of(name: str) -> str:
    base = Path(name.replace("\\", "/")).name
    return Path(base).suffix.lower()


def is_mostly_text(blob: bytes) -> bool:
    if not blob:
        return False
    sample = blob[:8192]
    if b"\x00" in sample:
        return False
    controls = sum(1 for byte in sample if byte < 9 or 13 < byte < 32)
    return controls / len(sample) < 0.02


def _pe_kind(blob: bytes) -> str | None:
    if not blob.startswith(b"MZ") or len(blob) < 64:
        return "dos" if blob.startswith(b"MZ") else None
    e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    if 0 <= e_lfanew <= len(blob) - 4 and blob[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
        return "pe"
    return "dos"


def _macho_kind(blob: bytes) -> str | None:
    if len(blob) < 4:
        return None
    magic = blob[:4]
    if magic in {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}:
        return "macho"
    return None


def _zip_office_kind(blob: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            names = [info.filename.replace("\\", "/").lower() for info in archive.infolist()]
    except zipfile.BadZipFile:
        return "zip"
    if any(name.endswith("word/document.xml") for name in names):
        return "docx"
    if any(name.endswith("xl/workbook.xml") for name in names):
        return "xlsx"
    if any(name.endswith("ppt/presentation.xml") for name in names):
        return "pptx"
    return "zip"


def _ole_kind(blob: bytes) -> str:
    # Stream names are visible in the directory as ASCII or UTF-16. This does
    # not execute macros. olefile does a structured listing later, in the parser.
    if b"WordDocument" in blob or "WordDocument".encode("utf-16le") in blob:
        return "doc"
    if b"Workbook" in blob or "Workbook".encode("utf-16le") in blob:
        return "xls"
    if b"PowerPoint Document" in blob or "PowerPoint Document".encode("utf-16le") in blob:
        return "ppt"
    return "ole"


def identify(blob: bytes, name: str = "", inspect_containers: bool = True) -> dict:
    """Return the magic-byte identification for a file body."""
    ext = extension_of(name)
    kind = "unknown"
    mime = "application/octet-stream"
    description = "Unknown binary"
    offset = 0
    signature = None

    if len(blob) == 0:
        kind, mime, description = "empty", "application/x-empty", "Empty file"
    elif blob.startswith(b"%PDF"):
        kind, mime, description, signature = "pdf", "application/pdf", "PDF document", "%PDF"
    elif blob.startswith(b"\x89PNG\r\n\x1a\n"):
        kind, mime, description, signature = "png", "image/png", "PNG image", "PNG"
    elif blob.startswith(b"\xff\xd8\xff"):
        kind, mime, description, signature = "jpeg", "image/jpeg", "JPEG image", "FF D8 FF"
    elif blob.startswith((b"GIF87a", b"GIF89a")):
        kind, mime, description, signature = "gif", "image/gif", "GIF image", "GIF8"
    elif blob.startswith(b"RIFF") and len(blob) >= 12 and blob[8:12] == b"WEBP":
        kind, mime, description, signature = "webp", "image/webp", "WebP image", "RIFF/WEBP"
    elif blob.startswith(b"BM") and len(blob) >= 14:
        kind, mime, description, signature = "bmp", "image/bmp", "BMP image", "BM"
    elif blob.startswith((b"II*\x00", b"MM\x00*")):
        kind, mime, description, signature = "tiff", "image/tiff", "TIFF image", "TIFF"
    elif blob.startswith(b"PK") and blob[2:4] in {b"\x03\x04", b"\x05\x06", b"\x07\x08"}:
        kind = _zip_office_kind(blob) if inspect_containers else "zip"
        labels = {
            "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Word document (Office Open XML)"),
            "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Excel workbook (Office Open XML)"),
            "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "PowerPoint deck (Office Open XML)"),
            "zip": ("application/zip", "ZIP archive"),
        }
        mime, description = labels[kind]
        signature = "PK"
    elif blob.startswith(OLE_MAGIC):
        kind = _ole_kind(blob)
        labels = {
            "doc": ("application/msword", "Legacy Word document (OLE)"),
            "xls": ("application/vnd.ms-excel", "Legacy Excel workbook (OLE)"),
            "ppt": ("application/vnd.ms-powerpoint", "Legacy PowerPoint deck (OLE)"),
            "ole": ("application/x-ole-storage", "OLE compound file"),
        }
        mime, description = labels[kind]
        signature = "D0 CF 11 E0"
    elif blob.startswith(b"\x7fELF"):
        kind, mime, description, signature = "elf", "application/x-elf", "ELF executable", "7F ELF"
    elif (macho := _macho_kind(blob)):
        kind, mime, description, signature = macho, "application/x-mach-binary", "Mach-O executable", "Mach-O"
    elif blob.startswith(b"MZ"):
        kind = _pe_kind(blob) or "dos"
        if kind == "pe":
            mime, description, signature = "application/vnd.microsoft.portable-executable", "Windows PE executable", "MZ/PE"
        else:
            mime, description, signature = "application/x-dosexec", "DOS executable", "MZ"
    elif blob.startswith(b"\xca\xfe\xba\xbe"):
        kind, mime, description, signature = "java-class", "application/java-vm", "Java class file", "CA FE BA BE"
    elif blob.startswith(b"\x1f\x8b"):
        kind, mime, description, signature = "gzip", "application/gzip", "gzip compressed data", "1F 8B"
    elif blob.startswith(b"Rar!\x1a\x07"):
        kind, mime, description, signature = "rar", "application/vnd.rar", "RAR archive", "Rar!"
    elif blob.startswith(b"7z\xbc\xaf\x27\x1c"):
        kind, mime, description, signature = "7z", "application/x-7z-compressed", "7-Zip archive", "7z"
    elif blob.startswith(b"{\\rtf"):
        kind, mime, description, signature = "rtf", "text/rtf", "Rich Text Format", "{\\rtf"
    elif is_mostly_text(blob):
        kind, mime, description = "text", "text/plain", "Text, no binary signature"
        signature = None
    else:
        kind, mime, description = "unknown", "application/octet-stream", "Unknown binary"

    expected = EXTENSION_KINDS.get(ext)
    extension_matches = True if not ext or expected is None else kind in expected
    return {
        "kind": kind,
        "mime": mime,
        "description": description,
        "offset": offset,
        "signature": signature,
        "extension": ext,
        "extension_matches": extension_matches,
        "basis": "empty" if kind == "empty" else ("text-content" if kind == "text" else "magic-bytes"),
    }
