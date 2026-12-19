"""Load the editable YAML config that ships with File Doctor."""

from __future__ import annotations

import os
from dataclasses import dataclass, fields
from pathlib import Path

import yaml


class ConfigError(Exception):
    """The price sheet or limits file is missing a required field."""


def package_root() -> Path:
    return Path(__file__).resolve().parent


def project_root() -> Path:
    return package_root().parent


def config_dir() -> Path:
    override = os.environ.get("FILEDOCTOR_CONFIG")
    if override:
        path = Path(override)
        if not path.is_dir():
            raise ConfigError(f"FILEDOCTOR_CONFIG is not a directory: {path}")
        return path
    bundled = project_root() / "config"
    if (bundled / "pricing.yaml").is_file():
        return bundled
    raise ConfigError(
        "Could not find config/pricing.yaml. Run File Doctor from the project "
        "directory or set FILEDOCTOR_CONFIG."
    )


def _read_yaml(name: str) -> dict:
    path = config_dir() / name
    if not path.is_file():
        raise ConfigError(f"Missing config file: {path}")
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must be a YAML mapping.")
    return data


@dataclass
class Limits:
    max_file_bytes: int = 26_214_400
    max_files: int = 500
    max_archive_members: int = 2_000
    max_archive_uncompressed_bytes: int = 104_857_600
    max_compression_ratio: int = 100
    max_member_bytes: int = 8_388_608
    max_image_pixels: int = 20_000_000
    parse_timeout_seconds: int = 8
    max_csv_rows: int = 100_000
    yara_timeout_seconds: int = 15
    clam_timeout_seconds: int = 120
    vt_timeout_seconds: int = 20

    @classmethod
    def load(cls) -> "Limits":
        raw = _read_yaml("limits.yaml")
        known = {item.name for item in fields(cls)}
        values = {}
        for key, value in raw.items():
            if key not in known:
                continue
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ConfigError(f"limits.yaml field {key} must be a non-negative integer.")
            values[key] = value
        return cls(**values)


def load_pricing() -> dict:
    raw = _read_yaml("pricing.yaml")
    tokens = raw.get("tokens") or {}
    for key in ("chars_per_token", "prompt_overhead_tokens", "output_tokens_per_file", "binary_summary_tokens"):
        value = tokens.get(key)
        if not isinstance(value, int) or value <= 0:
            raise ConfigError(f"pricing.yaml tokens.{key} must be a positive integer.")
    local = raw.get("local") or {}
    if "usd" not in local or "cpu_ms" not in local:
        raise ConfigError("pricing.yaml local.usd and local.cpu_ms are required.")
    cpu = local["cpu_ms"]
    for key in ("base", "per_file", "per_mb_parse", "per_mb_yara", "clamscan", "clamd"):
        if key not in cpu:
            raise ConfigError(f"pricing.yaml local.cpu_ms.{key} is required.")
    models = raw.get("models")
    if not isinstance(models, list) or not models:
        raise ConfigError("pricing.yaml models must be a non-empty list.")
    defaults = 0
    for model in models:
        for key in ("id", "provider", "source_url", "source_date", "tiers"):
            if key not in model:
                raise ConfigError(f"Model {model.get('id', '?')} is missing {key}.")
        if not str(model["source_url"]).startswith("https://"):
            raise ConfigError(f"Model {model['id']} source_url must be an https URL.")
        if model.get("default"):
            defaults += 1
        if not model["tiers"]:
            raise ConfigError(f"Model {model['id']} needs at least one price tier.")
        for tier in model["tiers"]:
            for price_key in ("input_usd_per_million", "output_usd_per_million"):
                if price_key not in tier:
                    raise ConfigError(f"Model {model['id']} tier is missing {price_key}.")
    if defaults > 1:
        raise ConfigError("Only one model may set default: true.")
    scanners = raw.get("scanners") or []
    for scanner in scanners:
        for key in ("id", "usd_per_lookup", "source_url", "source_date", "uploads_content"):
            if key not in scanner:
                raise ConfigError(f"Scanner {scanner.get('id', '?')} is missing {key}.")
        if scanner["uploads_content"] not in (True, False):
            raise ConfigError(f"Scanner {scanner['id']} uploads_content must be true or false.")
    return raw


def default_model_id(pricing: dict | None = None) -> str:
    pricing = pricing if pricing is not None else load_pricing()
    for model in pricing["models"]:
        if model.get("default"):
            return str(model["id"])
    return str(pricing["models"][0]["id"])
