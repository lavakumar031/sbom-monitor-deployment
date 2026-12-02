#!/usr/bin/env python3
"""Import completed batch-scan JSONL records into the deployment database."""

import argparse
from datetime import datetime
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
    parser.add_argument(
        "--original-dashboard",
        action="store_true",
        help="Also import the scan reports into the tables used by ui_app.py.",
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

    core_schema_sql = """
    CREATE TABLE IF NOT EXISTS scan (
        scan_id INT AUTO_INCREMENT PRIMARY KEY,
        target_id VARCHAR(512) NOT NULL,
        scan_time DATETIME NOT NULL
    );
    CREATE TABLE IF NOT EXISTS packages_name (
        package_id INT AUTO_INCREMENT PRIMARY KEY,
        package_name VARCHAR(255) NOT NULL,
        version VARCHAR(512) NOT NULL,
        UNIQUE KEY uq_package_version (package_name, version)
    );
    CREATE TABLE IF NOT EXISTS vulnerability (
        vulnerability_id INT AUTO_INCREMENT PRIMARY KEY,
        cve_id VARCHAR(255) NOT NULL,
        severity VARCHAR(50),
        UNIQUE KEY uq_cve (cve_id)
    );
    CREATE TABLE IF NOT EXISTS package_vuln_observation (
        observation_id INT AUTO_INCREMENT PRIMARY KEY,
        scan_id INT NOT NULL,
        package_id INT NOT NULL,
        vulnerability_id INT NOT NULL,
        detected_version VARCHAR(255),
        fixed_version VARCHAR(255),
        FOREIGN KEY (scan_id) REFERENCES scan(scan_id),
        FOREIGN KEY (package_id) REFERENCES packages_name(package_id),
        FOREIGN KEY (vulnerability_id) REFERENCES vulnerability(vulnerability_id)
    );
    CREATE TABLE IF NOT EXISTS batch_scan_core_imports (
        record_id CHAR(64) NOT NULL PRIMARY KEY,
        scan_id INT NOT NULL,
        imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    """

    def scan_time(value):
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00").replace("T", " ").split("+")[0])
        except (TypeError, ValueError):
            return datetime.now()

    def load_json(path_value):
        if not path_value:
            return {}
        try:
            return json.loads(Path(path_value).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def import_original_dashboard(cursor, record, record_id):
        cursor.execute("SELECT scan_id FROM batch_scan_core_imports WHERE record_id = %s", (record_id,))
        if cursor.fetchone():
            return False

        cursor.execute(
            "INSERT INTO scan (target_id, scan_time) VALUES (%s, %s)",
            (str(record.get("repository_name") or record.get("repository_url") or "unknown"), scan_time(record.get("timestamp_utc"))),
        )
        scan_id = cursor.lastrowid

        package_ids = {}
        def package_id(name, version):
            name, version = str(name or "unknown")[:255], str(version or "unknown")[:512]
            key = (name, version)
            if key not in package_ids:
                cursor.execute(
                    "INSERT INTO packages_name (package_name, version) VALUES (%s, %s) "
                    "ON DUPLICATE KEY UPDATE package_id = LAST_INSERT_ID(package_id)", key,
                )
                package_ids[key] = cursor.lastrowid
            return package_ids[key]

        sbom = load_json(record.get("sbom_report"))
        for component in sbom.get("components", []) or []:
            package_id(component.get("name"), component.get("version"))

        findings = load_json(record.get("vulnerability_report")).get("matches", []) or []
        for finding in findings:
            artifact = finding.get("artifact") or {}
            vuln = finding.get("vulnerability") or {}
            vuln_name = str(vuln.get("id") or "unknown")[:255]
            severity = str(vuln.get("severity") or "Unknown")[:50]
            cursor.execute(
                "INSERT INTO vulnerability (cve_id, severity) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE severity = VALUES(severity), vulnerability_id = LAST_INSERT_ID(vulnerability_id)",
                (vuln_name, severity),
            )
            vulnerability_id = cursor.lastrowid
            fix = vuln.get("fix") or {}
            versions = fix.get("versions") or []
            fixed_version = ", ".join(map(str, versions))[:255] if versions else None
            detected_version = str(artifact.get("version") or "unknown")[:255]
            cursor.execute(
                "INSERT INTO package_vuln_observation "
                "(scan_id, package_id, vulnerability_id, detected_version, fixed_version) VALUES (%s, %s, %s, %s, %s)",
                (scan_id, package_id(artifact.get("name"), artifact.get("version")), vulnerability_id, detected_version, fixed_version),
            )

        cursor.execute("INSERT INTO batch_scan_core_imports (record_id, scan_id) VALUES (%s, %s)", (record_id, scan_id))
        return True

    imported = duplicates = invalid = core_imported = processed = 0
    with connection.cursor() as cursor:
        cursor.execute(create_sql)
        if args.original_dashboard:
            for statement in core_schema_sql.split(";"):
                if statement.strip():
                    cursor.execute(statement)
        for line in log_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                invalid += 1
                continue
            if args.limit and processed >= args.limit:
                break
            processed += 1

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
            if args.original_dashboard and import_original_dashboard(cursor, record, record_id):
                core_imported += 1
    connection.commit()
    connection.close()
    print(f"Imported {imported} batch records; {core_imported} original-dashboard records; {duplicates} batch records already existed; {invalid} invalid lines skipped.")


if __name__ == "__main__":
    main()
