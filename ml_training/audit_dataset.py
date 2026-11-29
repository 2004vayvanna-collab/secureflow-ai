"""Audit an exploratory NVD + KEV join, WITHOUT creating ML training labels.

Input: CSV written by ml_training.join_nvd_kev.
Output: JSON summary with cohort size, data quality, and KEV timing counts.

KEV inclusion dates are NOT observed exploitation dates. Current NVD
content is NOT a historical point-in-time feature snapshot.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

REQUIRED_COLUMNS = {
    "cve_id", "published", "last_modified", "status", "description",
    "cvss_score", "cwe_ids", "kev_snapshot_membership", "kev_date_added",
}


def parse_date(value: str) -> date:
    """Convert an ISO date or NVD ISO timestamp to a UTC calendar date."""
    value = str(value).strip()
    if not value:
        raise ValueError("Missing date")
    if len(value) == 10:
        return date.fromisoformat(value)
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc).date()


def read_joined_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        absent = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if absent:
            raise ValueError(
                "Missing expected columns: " + ", ".join(sorted(absent))
            )
        rows = list(reader)

    ids = [str(row.get("cve_id", "")).strip().upper() for row in rows]
    if any(not value.startswith("CVE-") for value in ids):
        raise ValueError("Found missing or invalid CVE ID")
    if len(ids) != len(set(ids)):
        raise ValueError("Found duplicate CVE IDs")
    return rows


def audit_rows(rows: list[dict[str, str]], horizon_days: int = 90) -> dict:
    if horizon_days < 1 or horizon_days > 365:
        raise ValueError("Horizon must be between 1 and 365 days")

    counts = Counter()
    status_counts = Counter()
    matching_examples = []
    ids_seen = set()

    for row in rows:
        cve_id = str(row.get("cve_id", "")).strip().upper()
        if not cve_id.startswith("CVE-") or cve_id in ids_seen:
            raise ValueError("Missing, invalid, or duplicate CVE identifier")
        ids_seen.add(cve_id)

        counts["total_nvd_cves"] += 1
        status = (row.get("status") or "Unknown").strip()
        status_counts[status] += 1

        if not (row.get("description") or "").strip():
            counts["missing_description"] += 1
        if not (row.get("cvss_score") or "").strip():
            counts["missing_cvss_score"] += 1
        if not (row.get("cwe_ids") or "").strip():
            counts["missing_cwe"] += 1

        published = None
        try:
            published = parse_date(row.get("published") or "")
        except (ValueError, TypeError):
            counts["invalid_published_date"] += 1

        try:
            modified = parse_date(row.get("last_modified") or "")
        except (ValueError, TypeError):
            counts["invalid_last_modified_date"] += 1
        else:
            if published is not None and modified > published:
                counts["modified_after_published_day"] += 1

        member = (row.get("kev_snapshot_membership") or "").strip()
        if member == "not_listed":
            counts["not_listed_in_kev_snapshot"] += 1
            continue
        if member != "listed":
            raise ValueError(f"Invalid KEV membership for {cve_id}: {member!r}")

        counts["listed_in_kev_snapshot"] += 1
        try:
            added = parse_date(row.get("kev_date_added") or "")
        except (ValueError, TypeError):
            counts["listed_with_invalid_kev_date"] += 1
            continue

        if published is None:
            counts["listed_with_unknown_publication_date"] += 1
        elif added <= published:
            counts["kev_added_on_or_before_nvd_publication_day"] += 1
        elif added <= published + timedelta(days=horizon_days):
            counts["kev_added_after_publication_within_window"] += 1
            if len(matching_examples) < 8:
                matching_examples.append({
                    "cve_id": cve_id,
                    "published": published.isoformat(),
                    "kev_date_added": added.isoformat(),
                })
        else:
            counts["kev_added_after_window"] += 1

    keys = [
        "total_nvd_cves", "listed_in_kev_snapshot",
        "not_listed_in_kev_snapshot", "kev_added_on_or_before_nvd_publication_day",
        "kev_added_after_publication_within_window", "kev_added_after_window",
        "listed_with_invalid_kev_date", "listed_with_unknown_publication_date",
        "invalid_published_date", "invalid_last_modified_date",
        "modified_after_published_day", "missing_description",
        "missing_cvss_score", "missing_cwe",
    ]
    return {
        "horizon_days": horizon_days,
        "counts": {key: counts[key] for key in keys},
        "nvd_status_counts": dict(status_counts),
        "sample_future_kev_additions": matching_examples,
        "training_ready": False,
        "limitations": [
            "No supervised ML target labels have been assigned.",
            "A CVE absent from KEV is not proven unexploited.",
            "A KEV dateAdded event is not the first exploitation date.",
            "Today's NVD fields may include post-publication information.",
            "A one-week publication cohort may contain too few future KEV additions for ML.",
        ],
    }


def newest_joined_csv(directory: Path) -> Path:
    candidates = list(directory.glob("nvd_kev_exploratory_*.csv"))
    if not candidates:
        raise FileNotFoundError(
            "No joined dataset found. Run: python -m ml_training.join_nvd_kev"
        )
    return max(candidates, key=lambda path: path.stat().st_mtime)


def run_audit(csv_path: Path, horizon_days: int, output_dir: Path) -> dict:
    rows = read_joined_csv(csv_path)
    summary = audit_rows(rows, horizon_days)
    now = datetime.now(timezone.utc)
    summary.update({
        "audited_at_utc": now.isoformat(),
        "input_csv": str(csv_path),
        "input_sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
    })
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = output_dir / (
        "dataset_audit_" + now.strftime("%Y%m%dT%H%M%SZ") + ".json"
    )
    destination.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return {"summary": summary, "report_path": str(destination)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit CVE / KEV joined data")
    parser.add_argument("--joined", type=Path, default=None)
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--out", type=Path, default=Path("data/audits"))
    args = parser.parse_args()
    try:
        csv_path = args.joined or newest_joined_csv(Path("data/joined"))
        result = run_audit(csv_path, args.days, args.out)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Dataset audit error: {exc}\n")

    counts = result["summary"]["counts"]
    print("NVD + KEV exploratory dataset audit completed")
    print("NVD CVEs:", counts["total_nvd_cves"])
    print("Listed in KEV snapshot:", counts["listed_in_kev_snapshot"])
    print("Not listed in KEV snapshot:", counts["not_listed_in_kev_snapshot"])
    print(f"KEV additions within {args.days} days after publication:",
          counts["kev_added_after_publication_within_window"])
    print("Listed on or before NVD publication:",
          counts["kev_added_on_or_before_nvd_publication_day"])
    print("Listed after the observation window:", counts["kev_added_after_window"])
    print("Missing CVSS scores:", counts["missing_cvss_score"])
    print("NVD records modified after publication day:",
          counts["modified_after_published_day"])
    print("Audit report:", result["report_path"])
    print("WARNING: Exploratory statistics only — NOT training labels.")


if __name__ == "__main__":
    main()
