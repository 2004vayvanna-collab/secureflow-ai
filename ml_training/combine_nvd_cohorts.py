"""Combine downloaded NVD publication cohorts for exploratory dataset auditing.

This does NOT produce supervised labels or historical point-in-time features.
Only CSVs produced by ml_training.collect_nvd are considered.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

PATTERN = re.compile(
    r"^nvd_(\d{4}-\d{2}-\d{2})_to_(\d{4}-\d{2}-\d{2})_"
    r"(\d{8}T\d{6}Z)\.csv$"
)
REQUIRED = {
    "cve_id", "published", "last_modified", "status", "description",
    "cvss_version", "cvss_score", "cvss_severity", "cwe_ids",
}


def source_cohorts(folder: Path) -> list[tuple[date, date, Path]]:
    """Use the latest download for each exact date range; reject overlapping ranges."""
    selected = {}
    for path in folder.glob("nvd_*.csv"):
        match = PATTERN.fullmatch(path.name)
        if not match:
            continue
        start, end = date.fromisoformat(match[1]), date.fromisoformat(match[2])
        if start > end:
            raise ValueError(f"Invalid date range in {path.name}")
        key = (start, end)
        # Timestamp embedded by our collector is lexicographically sortable.
        if key not in selected or match[3] > selected[key][0]:
            selected[key] = (match[3], path)
    if not selected:
        raise FileNotFoundError(f"No collect_nvd CSVs were found in {folder}")

    cohorts = [(start, end, selected[(start, end)][1]) for start, end in sorted(selected)]
    for previous, current in zip(cohorts, cohorts[1:]):
        if current[0] <= previous[1]:
            raise ValueError(
                f"Overlapping publication ranges: {previous[2].name} and "
                f"{current[2].name}. Collect non-overlapping date ranges."
            )
    return cohorts


def read_cohort(path: Path, start: date, end: date) -> tuple[list[str], list[dict]]:
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        columns = reader.fieldnames or []
        if len(set(columns)) != len(columns) or not REQUIRED.issubset(columns):
            raise ValueError(f"Invalid or missing NVD columns in {path.name}")
        rows = list(reader)
    for row in rows:
        ident = (row.get("cve_id") or "").strip().upper()
        publication = (row.get("published") or "").strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", ident):
            raise ValueError(f"Invalid CVE ID in {path.name}: {ident!r}")
        try:
            day = date.fromisoformat(publication[:10])
        except ValueError as exc:
            raise ValueError(f"Invalid publication date for {ident}") from exc
        if day < start or day > end:
            raise ValueError(f"{ident} is outside its filename's date range")
        row["cve_id"] = ident
    return columns, rows


def combine_cohorts(input_dir: Path, output_dir: Path) -> dict:
    cohorts = source_cohorts(input_dir)
    combined = []
    seen = set()
    columns = None
    sources = []
    for start, end, path in cohorts:
        source_columns, rows = read_cohort(path, start, end)
        if columns is None:
            columns = source_columns
        elif columns != source_columns:
            raise ValueError(f"Different column schema in {path.name}")
        for row in rows:
            ident = row["cve_id"]
            if ident in seen:
                raise ValueError(f"Duplicate CVE across cohorts: {ident}")
            seen.add(ident)
            combined.append(row)
        sources.append({
            "file": str(path),
            "publication_start": start.isoformat(),
            "publication_end": end.isoformat(),
            "cve_count": len(rows),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        })

    combined.sort(key=lambda row: (row["published"], row["cve_id"]))
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y%m%dT%H%M%SZ")
    versioned = output_dir / f"nvd_combined_{timestamp}.csv"
    stable = output_dir / "nvd_combined_current.csv"
    manifest_path = output_dir / f"nvd_combined_{timestamp}_manifest.json"

    # The stable filename makes it easy to call the existing join script.
    # Original per-cohort snapshots remain untouched.
    for target in (versioned, stable):
        with target.open("w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=columns)
            writer.writeheader()
            writer.writerows(combined)
    output_hash = hashlib.sha256(versioned.read_bytes()).hexdigest()
    manifest = {
        "purpose": "EXPLORATORY NVD COHORT COMBINATION — NOT ML TRAINING DATA",
        "created_at_utc": now.isoformat(),
        "number_of_cohorts": len(cohorts),
        "total_unique_cves": len(combined),
        "source_snapshots": sources,
        "output_csv": str(versioned),
        "output_sha256": output_hash,
        "latest_alias_csv": str(stable),
        "limitations": [
            "Current NVD fields can contain post-publication updates (data leakage).",
            "No KEV labels or negative exploitation labels have been created.",
            "This file is for exploratory joins and data quality audits only.",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "cohorts": len(cohorts),
        "count": len(combined),
        "csv": str(stable),
        "manifest": str(manifest_path),
        "sources": sources,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Combine exploratory NVD cohorts")
    parser.add_argument("--input-dir", type=Path, default=Path("data/nvd"))
    parser.add_argument("--output-dir", type=Path, default=Path("data/nvd_combined"))
    args = parser.parse_args()
    try:
        result = combine_cohorts(args.input_dir, args.output_dir)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Combination error: {exc}\n")
    print("NVD exploratory cohorts combined successfully")
    print("Publication cohorts:", result["cohorts"])
    for source in result["sources"]:
        print(" -", source["publication_start"], "to", source["publication_end"],
              ":", source["cve_count"], "CVEs")
    print("Total unique CVEs:", result["count"])
    print("Combined CSV:", result["csv"])
    print("Manifest:", result["manifest"])
    print("CAUTION: exploratory NVD data only; no ML labels assigned.")


if __name__ == "__main__":
    main()
