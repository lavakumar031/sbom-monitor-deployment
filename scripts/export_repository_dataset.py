#!/usr/bin/env python3
"""Export a clean 1,000-record repository target file for batch scanning."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse


SOURCE_ROOTS = (
    Path("/Users/lavakumarreddy/Documents/Lavakumar_SBOM_Project"),
    Path("/Users/lavakumarreddy/Documents/ChatGPT/CAPSTONE"),
)

ALIASES = {
    "rank": ("new_list_rank", "New List Rank", "rank", "Rank", "old_list_rank", "Old List Rank"),
    "repository_name": ("repository_name", "Repository Name", "full_name", "name", "repository"),
    "repository_url": ("repository_url", "Repository URL", "url", "html_url", "URL"),
    "clone_url": ("clone_url", "Clone URL", "git_url"),
    "description": ("description", "Description"),
    "stars": ("stars", "Stars", "stargazers_count"),
    "forks": ("forks", "Forks", "forks_count"),
    "size_kb": ("size_kb", "Size (KB)", "size"),
    "license": ("license", "Licence", "License"),
    "last_updated_at": ("last_updated_at", "Last Updated", "updated_at"),
    "archived": ("archived", "Archived"),
    "scan_use": ("scan_use", "MacBook Scan Use", "Scan Use"),
}


def value_for(row: dict, names: tuple[str, ...]):
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return value
    return None


def records_from(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("records", "repositories", "data", "rows"):
            if isinstance(data.get(key), list):
                return data[key]
    return None


def normalise_url(value) -> str | None:
    if not isinstance(value, str):
        return None
    url = value.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() != "github.com":
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return None
    return f"https://github.com/{parts[0]}/{parts[1].removesuffix('.git')}"


def normalise_row(row: dict, fallback_rank: int):
    url = normalise_url(value_for(row, ALIASES["repository_url"]))
    clone_url = value_for(row, ALIASES["clone_url"])
    if not url and isinstance(clone_url, str):
        url = normalise_url(clone_url)
    if not url:
        return None

    name = value_for(row, ALIASES["repository_name"])
    if not isinstance(name, str) or not name.strip():
        name = url.removeprefix("https://github.com/")

    target = {
        "rank": value_for(row, ALIASES["rank"]) or fallback_rank,
        "repository_name": name.strip(),
        "repository_url": url,
        "clone_url": clone_url.strip() if isinstance(clone_url, str) and clone_url.strip() else f"{url}.git",
    }
    for field in ("description", "stars", "forks", "size_kb", "license", "last_updated_at", "archived", "scan_use"):
        value = value_for(row, ALIASES[field])
        if value not in (None, ""):
            target[field] = value
    return target


def candidate_files(output: Path):
    seen = set()
    for root in SOURCE_ROOTS:
        if not root.exists():
            continue
        for pattern in ("new_1000_rows.json", "*1000*.json", "*rows.json"):
            for path in root.rglob(pattern):
                if path == output or ".git" in path.parts or ".venv" in path.parts:
                    continue
                if path not in seen:
                    seen.add(path)
                    yield path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "data" / "repository_targets_1000.json",
    )
    parser.add_argument("--source", type=Path, help="Optional source JSON file.")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)

    sources = [args.source] if args.source else list(candidate_files(args.output))
    for source in sources:
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
            source_records = records_from(data)
        except (OSError, json.JSONDecodeError):
            continue
        if not source_records:
            continue

        clean_records = []
        urls = set()
        for index, row in enumerate(source_records, start=1):
            if not isinstance(row, dict):
                continue
            target = normalise_row(row, index)
            if target and target["repository_url"] not in urls:
                urls.add(target["repository_url"])
                clean_records.append(target)

        if len(clean_records) >= 1000:
            payload = {
                "dataset_name": "Public GitHub Repository Candidate Dataset",
                "record_count": 1000,
                "source_record_count": len(source_records),
                "records": clean_records[:1000],
            }
            args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"Wrote {args.output} from {source}")
            return 0

    print("Unable to find a usable source JSON file containing at least 1,000 public GitHub repositories.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
