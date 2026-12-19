"""Plain-text report for the CLI."""

from __future__ import annotations

import sys


def _location(issue: dict) -> str:
    bits = []
    if issue.get("line"):
        bits.append(f"line {issue['line']}")
    if issue.get("column"):
        bits.append(f"column {issue['column']}")
    if issue.get("offset") is not None:
        bits.append(f"offset {issue['offset']}")
    prefix = ", ".join(bits)
    if prefix:
        return f"{prefix}: {issue['message']}"
    return issue["message"]


def print_estimate(estimate: dict, stream=None) -> None:
    stream = stream or sys.stdout
    local = estimate["local"]
    cloud = estimate["cloud"]
    print("File Doctor", file=stream)
    print(f"Plan: {estimate['selected_plan']}    Content uploaded: no", file=stream)
    print("", file=stream)
    print("Estimate (before parsing and malware engines)", file=stream)
    print(
        f"  {estimate['file_count']} file(s), {estimate['scanned_bytes']} bytes, "
        f"{estimate['skipped_files']} skipped",
        file=stream,
    )
    print(
        f"  Local   ${local['usd']}    about {local['cpu_seconds']}s CPU"
        + (f" ({local['engine']})" if local.get("engine") else ""),
        file=stream,
    )
    print(f"  Cloud   selected {cloud['selected_model']}  ${cloud['selected_usd']}", file=stream)
    print(
        f"          {cloud['input_tokens']} input tokens, {cloud['output_tokens']} output tokens",
        file=stream,
    )
    for model in cloud["models"]:
        mark = "*" if model["selected"] else " "
        print(
            f"        {mark} {model['id']:<22} ${model['usd']}   "
            f"in ${model['input_usd_per_million']}/1M  out ${model['output_usd_per_million']}/1M",
            file=stream,
        )
        print(f"            {model['source_url']}  ({model['source_date']})", file=stream)
    for scanner in cloud["scanners"]:
        queried = "queried" if scanner["queried"] else "not queried"
        print(
            f"  Scanner {scanner['id']}: {scanner['lookups']} x ${scanner['usd_per_lookup']} = ${scanner['usd']} ({queried})",
            file=stream,
        )
        print(f"          uploads content: {str(scanner['uploads_content']).lower()}", file=stream)
        print(f"          {scanner['source_url']}  ({scanner['source_date']})", file=stream)
    print("", file=stream)
    print(f"  {estimate['assumptions']}", file=stream)
    print("", file=stream)


def print_file(report: dict, stream=None) -> None:
    stream = stream or sys.stdout
    verdict = report["malware"]["verdict"].upper()
    print(f"{report['path']}", file=stream)
    print(f"  verdict   {verdict}", file=stream)
    if report.get("sha256"):
        print(f"  sha256    {report['sha256']}", file=stream)
    magic = report.get("magic") or {}
    if magic:
        match = "matches extension" if magic.get("extension_matches") else "extension does not match"
        print(
            f"  type      {magic.get('description')} [{magic.get('kind')}]  "
            f"via {magic.get('basis')}  {match}",
            file=stream,
        )
        if magic.get("signature"):
            print(f"            signature {magic['signature']} at offset {magic.get('offset', 0)}", file=stream)
    debug = report.get("debug") or {}
    state = "ok" if debug.get("ok") else "errors"
    print(f"  debug     {debug.get('format', 'unknown')} {state}", file=stream)
    for issue in debug.get("errors") or []:
        print(f"            error  {_location(issue)}", file=stream)
    for issue in debug.get("warnings") or []:
        print(f"            warn   {_location(issue)}", file=stream)
    details = debug.get("details") or {}
    interesting = {key: details[key] for key in ("pages", "encrypted", "size", "members", "top_type", "rows", "fields") if key in details}
    if interesting:
        print(f"            details {interesting}", file=stream)
    traits = report.get("traits") or []
    if not traits:
        print("  traits    none", file=stream)
    for trait in traits:
        where = f" at offset {trait['offset']}" if trait.get("offset") is not None else ""
        print(f"  trait     {trait['severity']}: {trait['title']}{where}", file=stream)
        print(f"            {trait['detail']}", file=stream)
    clam = report["malware"]["clamav"]
    if not clam.get("available"):
        print(f"  clamav    unavailable  {clam.get('error') or ''}".rstrip(), file=stream)
    elif clam.get("infected"):
        print(f"  clamav    DETECTED  {clam.get('signature')}  ({clam.get('engine')})", file=stream)
    else:
        print(f"  clamav    clean  ({clam.get('engine')})", file=stream)
    yara = report["malware"]["yara"]
    names = [match["rule"] for match in yara.get("matches") or []]
    if names:
        print(f"  yara      {', '.join(names)}", file=stream)
    else:
        extra = f"  ({'; '.join(yara.get('errors') or [])})" if yara.get("errors") else ""
        print(f"  yara      no matches  [{yara.get('rules_loaded', 0)} rules]{extra}", file=stream)
    vt = report["malware"]["virustotal"]
    if not vt.get("queried"):
        print(f"  vt        skipped  {vt.get('reason', '')}", file=stream)
    elif vt.get("error"):
        print(f"  vt        error  {vt['error']}", file=stream)
    elif not vt.get("found", True):
        print(f"  vt        {vt.get('reason')}", file=stream)
    else:
        print(
            f"  vt        malicious {vt.get('malicious', 0)}, suspicious {vt.get('suspicious', 0)} "
            "(hash only)",
            file=stream,
        )
    cost = report.get("cost") or {}
    if cost.get("basis") != "skipped":
        print(
            f"  cost      {cost.get('input_tokens')} in / {cost.get('output_tokens')} out "
            f"({cost.get('basis')})  {cost.get('selected_model')} ${cost.get('selected_usd')}",
            file=stream,
        )
    print("", file=stream)


def print_summary(summary: dict, stream=None) -> None:
    stream = stream or sys.stdout
    print(
        "Summary  "
        f"{summary['files']} files, "
        f"{summary['malicious']} malicious, "
        f"{summary['suspicious']} suspicious, "
        f"{summary['clean']} clean, "
        f"{summary['parse_failures']} with parse errors, "
        f"{summary['skipped']} skipped",
        file=stream,
    )
