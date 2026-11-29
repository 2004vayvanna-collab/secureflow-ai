"""Exploratory join of current NVD CVE rows with a CISA KEV catalog snapshot.

This output is for DATA AUDITING only, NOT a historical ML training dataset.
KEV absence is not evidence that a CVE was never exploited.
Current NVD features can contain post-publication revisions (temporal leakage).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

NVD_REQUIRED = {"cve_id", "published", "description", "cvss_score", "cwe_ids"}
KEV_REQUIRED = {"cve_id", "date_added_to_kev", "vendor", "product"}


def read_csv(path: Path, required: set[str]) -> list[dict]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fields = set(reader.fieldnames or [])
        missing = required - fields
        if missing:
            raise ValueError(f"{path.name} is missing columns: {', '.join(sorted(missing))}")
        rows = list(reader)
    ids = [row["cve_id"].strip().upper() for row in rows]
    if any(not ident.startswith("CVE-") for ident in ids):
        raise ValueError(f"{path.name} contains an invalid CVE identifier")
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path.name} contains duplicate CVE identifiers")
    return rows


def join_rows(nvd_rows: list[dict], kev_rows: list[dict]) -> tuple[list[dict], dict]:
    kev_by_id = {row["cve_id"].strip().upper(): row for row in kev_rows}
    output = []
    matches = 0

    for nvd in nvd_rows:
        cve_id = nvd["cve_id"].strip().upper()
        found = kev_by_id.get(cve_id)
        if found is not None:
            matches += 1
        output.append({
            **nvd,
            "kev_snapshot_membership": "listed" if found else "not_listed",
            "kev_date_added": found["date_added_to_kev"] if found else "",
            "kev_vendor": found["vendor"] if found else "",
            "kev_product": found["product"] if found else "",
        })

    summary = {
        "nvd_cohort_count": len(nvd_rows),
        "kev_catalog_count": len(kev_rows),
        "nvd_cves_listed_in_kev_snapshot": matches,
        "nvd_cves_not_listed_in_kev_snapshot": len(nvd_rows) - matches,
    }
    return output, summary


def latest_csv(folder: Path, pattern: str) -> Path:
    candidates = list(folder.glob(pattern))
    if not candidates:
        raise FileNotFoundError(f"No {pattern} found under {folder}")
    return max(candidates, key=lambda p: p.stat().st_mtime)


def create_join(nvd_path: Path, kev_path: Path, output_root: Path) -> dict:
    nvd_rows = read_csv(nvd_path, NVD_REQUIRED)
    kev_rows = read_csv(kev_path, KEV_REQUIRED)
    rows, summary = join_rows(nvd_rows, kev_rows)
    output_root.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stem = "nvd_kev_exploratory_" + now.strftime("%Y%m%dT%H%M%SZ")
    csv_path = output_root / (stem + ".csv")
    manifest_path = output_root / (stem + "_manifest.json")
    fieldnames = list(rows[0]) if rows else [
        *sorted(NVD_REQUIRED), "kev_snapshot_membership", "kev_date_added",
        "kev_vendor", "kev_product",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    manifest = {
        "purpose": "EXPLORATORY JOIN ONLY — NOT HISTORICAL ML TRAINING LABELS",
        "created_at_utc": now.isoformat(),
        "nvd_csv": str(nvd_path),
        "kev_csv": str(kev_path),
        "nvd_source_sha256": hashlib.sha256(nvd_path.read_bytes()).hexdigest(),
        "kev_source_sha256": hashlib.sha256(kev_path.read_bytes()).hexdigest(),
        "joined_csv": str(csv_path),
        **summary,
        "limitations": [
            "not_listed does not mean never exploited and is NOT a negative label",
            "NVD descriptions/CVSS may have changed after CVE publication",
            "KEV date_added is catalog inclusion date, not first exploitation date",
            "Do not use this joined file directly for historical predictive ML training",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {**summary, "csv": str(csv_path), "manifest": str(manifest_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Exploratory CVE-to-KEV data audit")
    parser.add_argument("--nvd", type=Path, default=None)
    parser.add_argument("--kev", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=Path("data/joined"))
    args = parser.parse_args()
    try:
        nvd = args.nvd or latest_csv(Path("data/nvd"), "nvd_*.csv")
        kev = args.kev or latest_csv(Path("data/kev"), "kev_*.csv")
        info = create_join(nvd, kev, args.out)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Join error: {error}\n")
    print("Exploratory NVD + KEV join completed")
    print("NVD CVEs:", info["nvd_cohort_count"])
    print("KEV catalog entries:", info["kev_catalog_count"])
    print("Listed in KEV:", info["nvd_cves_listed_in_kev_snapshot"])
    print("Not listed in KEV:", info["nvd_cves_not_listed_in_kev_snapshot"])
    print("CSV:", info["csv"])
    print("Manifest:", info["manifest"])
    print("NOTE: This dataset is exploratory; no ML target labels were assigned.")


if __name__ == "__main__":
    main()
