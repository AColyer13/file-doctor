"""ZIP inspection that refuses to inflate archive bombs."""

from __future__ import annotations

import zipfile
from pathlib import Path

from filedoctor.config import Limits

INTERESTING_SUFFIXES = (".xml", ".rels")


def inspect_zip(path: Path, limits: Limits) -> dict:
    """Read the central directory. Decompress a member only when it is small and the ratio is sane."""
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        return {
            "ok": False,
            "error": f"ZIP central directory is not valid: {exc}",
            "names": [],
            "bomb": False,
            "members": {},
            "encrypted": False,
            "total_uncompressed": 0,
            "member_count": 0,
            "max_ratio": 0.0,
        }

    with archive:
        infos = archive.infolist()
        names = [info.filename.replace("\\", "/") for info in infos]
        total = sum(max(info.file_size, 0) for info in infos)
        max_ratio = 0.0
        reasons: list[str] = []
        for info in infos:
            compressed = info.compress_size or 0
            if compressed > 0 and info.file_size > 0:
                ratio = info.file_size / compressed
                max_ratio = max(max_ratio, ratio)
                if ratio > limits.max_compression_ratio and info.file_size > 1024 * 1024:
                    reasons.append(
                        f"{info.filename} claims a compression ratio of {ratio:.0f}:1 "
                        f"({info.file_size} bytes uncompressed, {compressed} compressed)"
                    )
            elif compressed == 0 and info.file_size > limits.max_member_bytes:
                reasons.append(f"{info.filename} claims {info.file_size} uncompressed bytes with an empty payload")
        if len(infos) > limits.max_archive_members:
            reasons.append(f"archive has {len(infos)} members (limit {limits.max_archive_members})")
        if total > limits.max_archive_uncompressed_bytes:
            reasons.append(
                f"archive claims {total} uncompressed bytes (limit {limits.max_archive_uncompressed_bytes})"
            )
        bomb = bool(reasons)
        encrypted = any(info.flag_bits & 0x1 for info in infos)
        members: dict[str, bytes] = {}
        read_notes: list[str] = []
        if not bomb:
            for info in infos:
                if info.is_dir():
                    continue
                lowered = info.filename.replace("\\", "/").lower()
                if lowered.endswith("vbaproject.bin"):
                    continue
                if not lowered.endswith(INTERESTING_SUFFIXES):
                    continue
                if info.flag_bits & 0x1:
                    read_notes.append(f"{info.filename} is encrypted and was not extracted")
                    continue
                if info.file_size > limits.max_member_bytes:
                    read_notes.append(
                        f"{info.filename} is {info.file_size} bytes, over the member cap, and was not extracted"
                    )
                    continue
                try:
                    members[info.filename.replace("\\", "/")] = archive.read(info)
                except RuntimeError as exc:
                    read_notes.append(f"{info.filename} could not be read: {exc}")
        return {
            "ok": True,
            "error": None,
            "names": names,
            "bomb": bomb,
            "bomb_reasons": reasons,
            "members": members,
            "encrypted": encrypted,
            "total_uncompressed": total,
            "member_count": len(infos),
            "max_ratio": round(max_ratio, 2),
            "read_notes": read_notes,
        }
