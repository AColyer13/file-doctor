"""Local web UI. Uploads are written to a temp directory, scanned, and deleted."""

from __future__ import annotations

import json
import shutil
import tempfile
import uuid
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from filedoctor import __version__
from filedoctor.config import ConfigError, Limits, default_model_id, load_pricing
from filedoctor.engine import scan_entries
from filedoctor.malware import clamav_available, virustotal_configured, yara_status

app = FastAPI(title="File Doctor", version=__version__)
WEB_DIR = Path(__file__).resolve().parent / "web"
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


def _safe_display(name: str | None) -> str:
    raw = (name or "upload").replace("\\", "/").replace("\x00", "").lstrip("/")
    parts = [part for part in raw.split("/") if part not in {"", ".", ".."}]
    cleaned = "/".join(parts)[:240]
    return cleaned or "upload"


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.get("/api/health")
def health() -> dict:
    pricing = load_pricing()
    limits = Limits.load()
    return {
        "ok": True,
        "version": __version__,
        "clamav": clamav_available(),
        "yara": yara_status(),
        "virustotal_configured": virustotal_configured(),
        "content_upload": False,
        "default_model": default_model_id(pricing),
        "limits": {"max_file_bytes": limits.max_file_bytes, "max_files": limits.max_files},
    }


@app.get("/api/pricing")
def pricing() -> dict:
    sheet = load_pricing()
    return {
        "default_model": default_model_id(sheet),
        "models": [
            {
                "id": model["id"],
                "provider": model["provider"],
                "default": bool(model.get("default")),
                "source_url": model["source_url"],
                "source_date": str(model["source_date"]),
                "notes": model.get("notes") or "",
            }
            for model in sheet["models"]
        ],
    }


def _store_uploads(files: list[UploadFile], limits: Limits, tmp: Path) -> tuple[list[dict], str | None]:
    if len(files) > limits.max_files:
        return [], f"Too many files. The limit is {limits.max_files}."
    stored: list[dict] = []
    for upload in files:
        display = _safe_display(upload.filename)
        upload.file.seek(0)
        # Read one byte past the cap so an oversize file is rejected without a full parse.
        data = upload.file.read(limits.max_file_bytes + 1)
        if len(data) > limits.max_file_bytes:
            stored.append({"oversize": True, "display": display, "size": len(data)})
            continue
        suffix = Path(display).name
        dest = tmp / f"{uuid.uuid4().hex}-{suffix}"
        dest.write_bytes(data)
        stored.append({"path": dest, "display": display})
    return stored, None


def _ndjson(entries: list[dict], *, cloud: bool, vt: bool, model: str | None):
    try:
        for event in scan_entries(entries, cloud=cloud, vt=vt, model=model or None):
            yield json.dumps(event) + "\n"
    except ConfigError as exc:
        yield json.dumps({"event": "error", "message": str(exc)}) + "\n"


@app.post("/api/scan")
async def scan(
    request: Request,
    files: list[UploadFile] = File(...),
    cloud: str = Form("false"),
    vt: str = Form("false"),
    model: str = Form(""),
):
    limits = Limits.load()
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > limits.max_files * limits.max_file_bytes + 2_000_000:
        return JSONResponse({"error": "Upload is larger than the configured limit."}, status_code=413)
    tmp = Path(tempfile.mkdtemp(prefix="filedoctor-"))
    try:
        stored, error = _store_uploads(files, limits, tmp)
        if error:
            return JSONResponse({"error": error}, status_code=400)
        if not stored:
            return JSONResponse({"error": "Choose at least one file."}, status_code=400)
        report = None
        for event in scan_entries(
            stored,
            cloud=cloud.lower() in {"1", "true", "yes", "on"},
            vt=vt.lower() in {"1", "true", "yes", "on"},
            model=model or None,
        ):
            if event["event"] == "done":
                report = event["report"]
        return JSONResponse(report)
    except ConfigError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@app.post("/api/scan/stream")
async def scan_stream(
    request: Request,
    files: list[UploadFile] = File(...),
    cloud: str = Form("false"),
    vt: str = Form("false"),
    model: str = Form(""),
):
    limits = Limits.load()
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > limits.max_files * limits.max_file_bytes + 2_000_000:
        return JSONResponse({"error": "Upload is larger than the configured limit."}, status_code=413)
    tmp = Path(tempfile.mkdtemp(prefix="filedoctor-"))
    try:
        stored, error = _store_uploads(files, limits, tmp)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if error or not stored:
        shutil.rmtree(tmp, ignore_errors=True)
        return JSONResponse({"error": error or "Choose at least one file."}, status_code=400)

    def generate():
        try:
            yield from _ndjson(
                stored,
                cloud=cloud.lower() in {"1", "true", "yes", "on"},
                vt=vt.lower() in {"1", "true", "yes", "on"},
                model=model or None,
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return StreamingResponse(generate(), media_type="application/x-ndjson")
