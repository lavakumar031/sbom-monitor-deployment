#!/usr/bin/env python3
"""Import completed batch-scan JSONL records into the deployment database."""

import argparse
import hashlib
import json
import os
from pathlib import Path

import pymysql


def number(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-file", default="logs/batch_scan.jsonl")
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Import only the first N valid scan records; use 0 for all records.",
    )
    args = parser.parse_args()

    log_file = Path(args.log_file)
    if not log_file.is_file():
        raise SystemExit(f"Scan log not found: {log_file}")

    connection = pymysql.connect(
        host=os.environ["SBOM_DB_HOST"],
        port=int(os.environ.get("SBOM_DB_PORT", "3306")),
        user=os.environ["SBOM_DB_USER"],
        password=os.environ["SBOM_DB_PASSWORD"],
        database=os.environ["SBOM_DB_NAME"],
        charset="utf8mb4",
        autocommit=False,
    )

    create_sql = """
    CREATE TABLE IF NOT EXISTS batch_scan_records (
        record_id CHAR(64) NOT NULL PRIMARY KEY,
        timestamp_utc VARCHAR(40) NULL,
        repository_name VARCHAR(255) NULL,
        repository_url TEXT NULL,
        clone_url TEXT NULL,
        scan_status VARCHAR(32) NULL,
        package_count INT NOT NULL DEFAULT 0,
        vulnerability_count INT NOT NULL DEFAULT 0,
        critical_count INT NOT NULL DEFAULT 0,
        high_count INT NOT NULL DEFAULT 0,
        medium_count INT NOT NULL DEFAULT 0,
        low_count INT NOT NULL DEFAULT 0,
        sbom_report TEXT NULL,
        vulnerability_report TEXT NULL,
        scan_note TEXT NULL,
        imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_batch_scan_repository (repository_name),
        INDEX idx_batch_scan_status (scan_status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """
    insert_sql = """
    INSERT IGNORE INTO batch_scan_records
    (record_id, timestamp_utc, repository_name, repository_url, clone_url,
     scan_status, package_count, vulnerability_count, critical_count,
     high_count, medium_count, low_count, sbom_report,
     vulnerability_report, scan_note)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """

    imported = duplicates = invalid = 0
    with connection.cursor() as cursor:
        cursor.execute(create_sql)
        for line in log_file.read_text(encoding="utf-8").splitlines():
            if args.limit and imported >= args.limit:
                break
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                invalid += 1
                continue

            severity = record.get("severity_counts") or {}
            record_id = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            cursor.execute(
                insert_sql,
                (
                    record_id,
                    record.get("timestamp_utc"),
                    record.get("repository_name"),
                    record.get("repository_url"),
                    record.get("clone_url"),
                    record.get("status"),
                    number(record.get("package_count")),
                    number(record.get("vulnerability_count")),
                    number(severity.get("Critical")),
                    number(severity.get("High")),
                    number(severity.get("Medium")),
                    number(severity.get("Low")),
                    record.get("sbom_report"),
                    record.get("vulnerability_report"),
                    record.get("note"),
                ),
            )
            if cursor.rowcount:
                imported += 1
            else:
                duplicates += 1
    connection.commit()
    connection.close()
    print(f"Imported {imported} scan records; {duplicates} records already existed; {invalid} invalid lines skipped.")


if __name__ == "__main__":
    main()
