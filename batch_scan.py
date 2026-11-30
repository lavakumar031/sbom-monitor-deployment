#!/usr/bin/env python3
"""Batch-scan public GitHub repositories with Syft and Grype.

This script records one factual JSON-line entry per attempted repository. Failed
repositories are recorded and processing continues unless --stop-on-error is used.
It does not contain database passwords or upload any data.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_records(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    records = data.get("records") if isinstance(data, dict) else data
    if not isinstance(records, list):
        raise ValueError("The target file must contain a records list.")
    return [record for record in records if isinstance(record, dict) and record.get("repository_url")]


def successful_urls(log_file: Path) -> set[str]:
    if not log_file.exists():
        return set()
    completed = set()
    for line in log_file.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get("status") == "completed" and row.get("repository_url"):
            completed.add(row["repository_url"])
    return completed


def command_exists(command: str) -> bool:
    return Path(command).is_file() if "/" in command else shutil.which(command) is not None


def run(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, timeout=timeout, check=False)


def short_error(result: subprocess.CompletedProcess[str] | Exception) -> str:
    if isinstance(result, Exception):
        return str(result)[-900:]
    message = (result.stderr or result.stdout or f"Command failed with exit code {result.returncode}").strip()
    return message[-900:]


def safe_name(record: dict) -> str:
    text = str(record.get("repository_name") or record.get("rank") or "repository")
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:80] or "repository"


def package_count(sbom_path: Path) -> int:
    try:
        data = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    components = data.get("components")
    if isinstance(components, list):
        return len(components)
    artifacts = data.get("artifacts")
    return len(artifacts) if isinstance(artifacts, list) else 0


def vulnerability_summary(report_path: Path) -> tuple[int, dict[str, int]]:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0, {}
    matches = data.get("matches")
    if not isinstance(matches, list):
        return 0, {}
    counts: Counter[str] = Counter()
    for match in matches:
        vulnerability = match.get("vulnerability", {}) if isinstance(match, dict) else {}
        severity = str(vulnerability.get("severity") or "Unknown").title()
        counts[severity] += 1
    return len(matches), dict(sorted(counts.items()))


def append_log(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_summary(log_path: Path, summary_path: Path) -> None:
    if not log_path.exists():
        return
    rows = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        rows.append(row)
    fields = ("timestamp_utc", "repository_name", "repository_url", "status", "package_count", "vulnerability_count", "severity_counts", "note")
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: json.dumps(row[field], ensure_ascii=False) if isinstance(row.get(field), dict) else row.get(field, "") for field in fields})


def scan_one(record: dict, args, syft: str, grype: str) -> dict:
    result = {
        "timestamp_utc": utc_now(),
        "repository_name": record.get("repository_name", ""),
        "repository_url": record.get("repository_url", ""),
        "clone_url": record.get("clone_url") or f"{record['repository_url'].rstrip('/')}.git",
        "status": "failed",
        "package_count": 0,
        "vulnerability_count": 0,
        "severity_counts": {},
        "sbom_report": "",
        "vulnerability_report": "",
        "note": "",
    }
    reports_dir = args.reports_dir.resolve()
    reports_dir.mkdir(parents=True, exist_ok=True)
    prefix = f"{int(record.get('rank') or 0):04d}-{safe_name(record)}"
    sbom_file = reports_dir / f"{prefix}-sbom.cdx.json"
    vulnerabilities_file = reports_dir / f"{prefix}-vulnerabilities.json"
    result["sbom_report"] = str(sbom_file.relative_to(Path.cwd())) if sbom_file.is_relative_to(Path.cwd()) else str(sbom_file)
    result["vulnerability_report"] = str(vulnerabilities_file.relative_to(Path.cwd())) if vulnerabilities_file.is_relative_to(Path.cwd()) else str(vulnerabilities_file)

    workspace_root = args.work_dir.resolve()
    workspace_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"{prefix}-", dir=workspace_root) as run_dir:
        source_dir = Path(run_dir) / "source"
        try:
            clone = run(["git", "clone", "--depth", "1", "--quiet", result["clone_url"], str(source_dir)], args.timeout)
            if clone.returncode != 0:
                result["note"] = f"Clone failed: {short_error(clone)}"
                return result

            sbom = run([syft, f"dir:{source_dir}", "-o", f"cyclonedx-json={sbom_file}"], args.timeout)
            if sbom.returncode != 0 or not sbom_file.exists():
                result["note"] = f"SBOM generation failed: {short_error(sbom)}"
                return result

            vulnerabilities = run([grype, f"sbom:{sbom_file}", "-o", "json"], args.timeout)
            if vulnerabilities.returncode not in (0, 2):
                result["note"] = f"Vulnerability analysis failed: {short_error(vulnerabilities)}"
                return result
            vulnerabilities_file.write_text(vulnerabilities.stdout, encoding="utf-8")
            result["package_count"] = package_count(sbom_file)
            result["vulnerability_count"], result["severity_counts"] = vulnerability_summary(vulnerabilities_file)
            result["status"] = "completed"
            result["note"] = "Completed with a shallow clone."
            return result
        except subprocess.TimeoutExpired:
            result["note"] = f"Timed out after {args.timeout} seconds."
            return result
        except Exception as error:
            result["note"] = f"Unexpected error: {short_error(error)}"
            return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=Path, default=Path("data/repository_targets_1000.json"))
    parser.add_argument("--start", type=int, default=1, help="One-based position in the targets list.")
    parser.add_argument("--limit", type=int, default=10, help="Maximum repositories to attempt.")
    parser.add_argument("--work-dir", type=Path, default=Path(".scan-work"))
    parser.add_argument("--reports-dir", type=Path, default=Path("reports/batch"))
    parser.add_argument("--log-file", type=Path, default=Path("logs/batch_scan_log.jsonl"))
    parser.add_argument("--syft", default=os.getenv("SYFT_PATH", "syft"))
    parser.add_argument("--grype", default=os.getenv("GRYPE_PATH", "grype"))
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--rescan", action="store_true", help="Include URLs already completed in the log.")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--stop-on-error", action="store_true")
    args = parser.parse_args()

    if args.start < 1 or args.limit < 1:
        parser.error("--start and --limit must be positive.")
    if not args.targets.exists():
        parser.error(f"Target file not found: {args.targets}")
    if not args.dry_run:
        missing = [tool for tool in (args.syft, args.grype, "git") if not command_exists(tool)]
        if missing:
            parser.error("Required tool not found: " + ", ".join(missing))

    records = load_records(args.targets)
    completed = successful_urls(args.log_file) if not args.rescan else set()
    selected = []
    for record in records[args.start - 1:]:
        if record["repository_url"] in completed:
            continue
        selected.append(record)
        if len(selected) == args.limit:
            break
    if not selected:
        print("No eligible repositories remain for this selection.")
        return 0

    for number, record in enumerate(selected, start=1):
        print(f"[{number}/{len(selected)}] {record.get('repository_name')}") 
        if args.dry_run:
            continue
        outcome = scan_one(record, args, args.syft, args.grype)
        append_log(args.log_file, outcome)
        print(f"  {outcome['status']}: {outcome['note']}")
        if outcome["status"] != "completed" and args.stop_on_error:
            break

    if not args.dry_run:
        write_summary(args.log_file, args.reports_dir / "batch_summary.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
