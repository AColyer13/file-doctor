"""Turn file sizes into a local CPU estimate and a cloud token bill.

Prices come only from config/pricing.yaml. This module does not contact a
provider and does not upload file bytes.
"""

from __future__ import annotations

import math
from datetime import date
from decimal import Decimal, ROUND_HALF_UP

from filedoctor.config import ConfigError, default_model_id, load_pricing

TEXT_FORMATS = {"text", "json", "yaml", "xml", "html", "csv", "python", "javascript", "source", "rtf", "empty"}


def money(value: Decimal) -> str:
    quantized = value.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP)
    return f"{quantized:.8f}"


def _decimal(value: object, label: str) -> Decimal:
    try:
        number = Decimal(str(value))
    except Exception as exc:
        raise ConfigError(f"{label} is not a number.") from exc
    if number < 0:
        raise ConfigError(f"{label} cannot be negative.")
    return number


def _parse_date(value: object | None) -> date | None:
    if value in (None, ""):
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        raise ConfigError(f"Bad date {value!r} in the price sheet.") from exc


def select_tier(model: dict, input_tokens: int, on: date) -> dict:
    matches = []
    for tier in model["tiers"]:
        start = _parse_date(tier.get("effective_from"))
        end = _parse_date(tier.get("effective_until"))
        if start and on < start:
            continue
        if end and on > end:
            continue
        cap = tier.get("max_input_tokens")
        if cap is not None and input_tokens > int(cap):
            continue
        matches.append(tier)
    if not matches:
        raise ConfigError(
            f"No price tier for {model['id']} on {on.isoformat()} at {input_tokens} input tokens. "
            "Update config/pricing.yaml."
        )
    def sort_key(tier: dict) -> tuple:
        cap = tier.get("max_input_tokens")
        return (int(cap) if cap is not None else 10**18,)

    return sorted(matches, key=sort_key)[0]


def tokens_for_file(size: int, fmt: str, pricing: dict) -> dict:
    settings = pricing["tokens"]
    overhead = int(settings["prompt_overhead_tokens"])
    output_tokens = int(settings["output_tokens_per_file"])
    if fmt in TEXT_FORMATS:
        chars_per = int(settings["chars_per_token"])
        body = math.ceil(size / chars_per) if size else 0
        basis = "text"
    else:
        body = int(settings["binary_summary_tokens"])
        basis = "binary-summary"
    return {
        "input_tokens": overhead + body,
        "output_tokens": output_tokens,
        "basis": basis,
    }


def price_tokens(model: dict, input_tokens: int, output_tokens: int, on: date) -> dict:
    tier = select_tier(model, input_tokens, on)
    input_rate = _decimal(tier["input_usd_per_million"], model["id"] + " input")
    output_rate = _decimal(tier["output_usd_per_million"], model["id"] + " output")
    usd = (Decimal(input_tokens) / Decimal(1_000_000)) * input_rate + (
        Decimal(output_tokens) / Decimal(1_000_000)
    ) * output_rate
    return {
        "id": model["id"],
        "provider": model["provider"],
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "input_usd_per_million": money(input_rate),
        "output_usd_per_million": money(output_rate),
        "usd": money(usd),
        "source_url": model["source_url"],
        "source_date": str(model["source_date"]),
        "notes": model.get("notes") or "",
        "tier": {
            "effective_from": tier.get("effective_from"),
            "effective_until": tier.get("effective_until"),
            "max_input_tokens": tier.get("max_input_tokens"),
        },
    }


def build_estimate(
    files: list[dict],
    *,
    plan: str,
    model_id: str | None,
    clam_engine: str | None,
    pricing: dict | None = None,
    on: date | None = None,
    vt_requested: bool = False,
) -> dict:
    pricing = pricing if pricing is not None else load_pricing()
    on = on or date.today()
    chosen = model_id or default_model_id(pricing)
    known = {model["id"] for model in pricing["models"]}
    if chosen not in known:
        raise ConfigError(f"Unknown model {chosen!r}. Edit config/pricing.yaml or pick one of: {', '.join(sorted(known))}.")

    scanned = [item for item in files if not item.get("skipped")]
    input_tokens = sum(item["tokens"]["input_tokens"] for item in scanned)
    output_tokens = sum(item["tokens"]["output_tokens"] for item in scanned)
    total_bytes = sum(item["size"] for item in scanned)

    model_rows = []
    for model in pricing["models"]:
        row = price_tokens(model, input_tokens, output_tokens, on)
        row["selected"] = model["id"] == chosen
        model_rows.append(row)
    selected_row = next(row for row in model_rows if row["selected"])

    cpu = pricing["local"]["cpu_ms"]
    per_file_engine = cpu["clamd"] if clam_engine == "clamdscan" else cpu["clamscan"]
    millis = float(cpu["base"])
    for item in scanned:
        megabytes = item["size"] / (1024 * 1024)
        millis += float(cpu["per_file"])
        millis += float(cpu["per_mb_parse"]) * megabytes
        millis += float(cpu["per_mb_yara"]) * megabytes
        millis += float(per_file_engine)
    local_usd = _decimal(pricing["local"]["usd"], "local.usd")

    lookups = len(scanned)
    scanner_rows = []
    scanner_usd = Decimal("0")
    for scanner in pricing.get("scanners") or []:
        each = _decimal(scanner["usd_per_lookup"], scanner["id"])
        total = each * lookups
        scanner_usd += total
        scanner_rows.append(
            {
                "id": scanner["id"],
                "provider": scanner.get("provider"),
                "lookups": lookups,
                "usd_per_lookup": money(each),
                "usd": money(total),
                "uploads_content": bool(scanner["uploads_content"]),
                "source_url": scanner["source_url"],
                "source_date": str(scanner["source_date"]),
                "notes": scanner.get("notes") or "",
                "rate_limit": scanner.get("rate_limit"),
                "queried": bool(vt_requested and scanner["id"] == "virustotal-hash-lookup"),
            }
        )

    cloud_usd = _decimal(selected_row["usd"], "cloud") + scanner_usd
    settings = pricing["tokens"]
    assumptions = (
        f"Text files are priced at about {settings['chars_per_token']} characters per token, "
        f"plus {settings['prompt_overhead_tokens']} prompt tokens and "
        f"{settings['output_tokens_per_file']} output tokens per file. "
        f"Binary files are priced as a {settings['binary_summary_tokens']}-token structural summary, "
        "not as raw bytes. Cache, batch, regional, and search-grounding fees are not included. "
        "This run does not upload file contents."
    )
    return {
        "file_count": len(scanned),
        "skipped_files": len(files) - len(scanned),
        "scanned_bytes": total_bytes,
        "priced_on": on.isoformat(),
        "assumptions": assumptions,
        "content_uploaded": False,
        "local": {
            "usd": money(local_usd),
            "cpu_seconds": round(millis / 1000, 3),
            "engine": clam_engine or "none",
            "notes": pricing["local"].get("notes") or "",
        },
        "cloud": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "models": model_rows,
            "scanners": scanner_rows,
            "selected_model": chosen,
            "selected_usd": money(cloud_usd),
        },
        "selected_plan": plan,
        "selected_usd": money(local_usd) if plan == "local" else money(cloud_usd),
    }
