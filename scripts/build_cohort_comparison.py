#!/usr/bin/env python3
"""Build an evidence-based comparison of baseline scans and the new 1,000-repository batch."""

import html
import json
import os
from datetime import datetime
from pathlib import Path

import pymysql


def query(cursor, sql):
    cursor.execute(sql)
    return cursor.fetchall()


def number(value):
    return int(value or 0)


def main():
    output_dir = Path("reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    connection = pymysql.connect(
        host=os.environ["SBOM_DB_HOST"],
        port=int(os.environ.get("SBOM_DB_PORT", "3306")),
        user=os.environ["SBOM_DB_USER"],
        password=os.environ["SBOM_DB_PASSWORD"],
        database=os.environ["SBOM_DB_NAME"],
        cursorclass=pymysql.cursors.DictCursor,
    )

    cohort_sql = """
        SELECT
            CASE WHEN imported.record_id IS NULL THEN 'Baseline / existing scans' ELSE 'New 1,000-repository batch' END AS cohort,
            COUNT(DISTINCT s.target_id) AS repositories,
            COUNT(DISTINCT s.scan_id) AS scans,
            COUNT(DISTINCT pvo.package_id) AS packages,
            COUNT(pvo.spr_id) AS vulnerabilities,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'critical'), 0) AS critical,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'high'), 0) AS high,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'medium'), 0) AS medium,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'low'), 0) AS low
        FROM scan s
        LEFT JOIN batch_scan_core_imports imported ON imported.scan_id = s.scan_id
        LEFT JOIN package_vuln_observation pvo ON pvo.scan_id = s.scan_id
        LEFT JOIN vulnerability v ON v.vulnerability_id = pvo.vulnerability_id
        GROUP BY cohort
        ORDER BY cohort
    """
    top_sql = """
        SELECT
            CASE WHEN imported.record_id IS NULL THEN 'Baseline / existing scans' ELSE 'New 1,000-repository batch' END AS cohort,
            s.target_id AS repository,
            COUNT(pvo.spr_id) AS vulnerabilities,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'critical'), 0) AS critical,
            COALESCE(SUM(LOWER(COALESCE(v.severity, '')) = 'high'), 0) AS high
        FROM scan s
        LEFT JOIN batch_scan_core_imports imported ON imported.scan_id = s.scan_id
        LEFT JOIN package_vuln_observation pvo ON pvo.scan_id = s.scan_id
        LEFT JOIN vulnerability v ON v.vulnerability_id = pvo.vulnerability_id
        GROUP BY cohort, s.target_id
        ORDER BY cohort, vulnerabilities DESC, critical DESC, high DESC, repository
    """
    overlap_sql = """
        SELECT COUNT(*) AS overlap_repositories
        FROM (
            SELECT s.target_id
            FROM scan s
            LEFT JOIN batch_scan_core_imports imported ON imported.scan_id = s.scan_id
            GROUP BY s.target_id
            HAVING SUM(imported.record_id IS NULL) > 0 AND SUM(imported.record_id IS NOT NULL) > 0
        ) overlap
    """

    try:
        with connection.cursor() as cursor:
            cohorts = query(cursor, cohort_sql)
            top_rows = query(cursor, top_sql)
            overlap = number(query(cursor, overlap_sql)[0]["overlap_repositories"])
    finally:
        connection.close()

    by_cohort = {row["cohort"]: row for row in cohorts}
    labels = ["Baseline / existing scans", "New 1,000-repository batch"]
    for label in labels:
        by_cohort.setdefault(label, {"cohort": label, "repositories": 0, "scans": 0, "packages": 0, "vulnerabilities": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    top = {label: [] for label in labels}
    for row in top_rows:
        if row["cohort"] in top and len(top[row["cohort"]]) < 5:
            top[row["cohort"]].append(row)

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "methodology": "New batch scans are identified by batch_scan_core_imports. Baseline scans are all other scans already stored in the database.",
        "overlap_repositories": overlap,
        "cohorts": [by_cohort[label] for label in labels],
        "top_repositories": top,
    }
    (output_dir / "cohort_comparison.json").write_text(
        json.dumps(payload, indent=2, default=str), encoding="utf-8"
    )

    def cell(value):
        return html.escape(str(value))

    headers = ["Repositories", "Scans", "Packages", "Vulnerabilities", "Critical", "High", "Medium", "Low"]
    rows = "".join(
        "<tr><th>" + cell(label) + "</th>" + "".join(f"<td>{number(by_cohort[label][key]):,}</td>" for key in ("repositories", "scans", "packages", "vulnerabilities", "critical", "high", "medium", "low")) + "</tr>"
        for label in labels
    )
    top_sections = "".join(
        "<section><h2>Top risk — " + cell(label) + "</h2><table><tr><th>Repository</th><th>Findings</th><th>Critical</th><th>High</th></tr>" +
        "".join(f"<tr><td>{cell(row['repository'])}</td><td>{number(row['vulnerabilities']):,}</td><td>{number(row['critical']):,}</td><td>{number(row['high']):,}</td></tr>" for row in top[label]) +
        ("" if top[label] else "<tr><td colspan=4>No stored scans in this cohort.</td></tr>") + "</table></section>"
        for label in labels
    )
    page = f"""<!doctype html><html><head><meta charset=utf-8><title>SBOM Cohort Comparison</title>
<style>body{{font-family:Arial,sans-serif;background:#f4f7fb;color:#13233f;margin:0}}header{{background:#10264a;color:#fff;padding:32px 8%}}main{{max-width:1160px;margin:28px auto;padding:0 20px}}table{{width:100%;border-collapse:collapse;background:#fff;margin:16px 0 28px}}th,td{{padding:13px;border-bottom:1px solid #dfe5ee;text-align:left}}th{{background:#eaf1fc}}.note{{background:#fff;padding:16px;border-left:5px solid #2864d7}}.cards{{display:flex;gap:16px;flex-wrap:wrap}}.card{{background:#fff;border-radius:10px;padding:18px;min-width:230px;box-shadow:0 1px 5px #d8dce5}}.value{{font-size:32px;font-weight:bold;color:#185abd}}</style></head><body>
<header><h1>SBOM Monitoring: Cohort Comparison</h1><p>Baseline 500 repositories versus new 1,000-repository batch</p></header><main>
<div class=cards><div class=card><div>Cross-cohort overlap</div><div class=value>{overlap:,}</div><small>Repositories scanned in both cohorts</small></div><div class=card><div>Generated</div><div class=value>{cell(payload['generated_at'])}</div><small>Server-side evidence report</small></div></div>
<p class=note>{cell(payload['methodology'])}</p><h2>Security comparison</h2><table><tr><th>Cohort</th>{''.join(f'<th>{h}</th>' for h in headers)}</tr>{rows}</table>{top_sections}</main></body></html>"""
    (output_dir / "cohort_comparison.html").write_text(page, encoding="utf-8")
    print("Created reports/cohort_comparison.html and reports/cohort_comparison.json")


if __name__ == "__main__":
    main()
