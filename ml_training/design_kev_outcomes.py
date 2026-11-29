"""SecureFlow AI Step 7.10: audit an observed 90-day KEV-inclusion outcome.

This is an OUTCOME-ONLY research table, not training-ready features.
A zero means 'no KEV *addition* observed within the defined window',
NOT 'not exploited'. NVD descriptions/CVSS in the joined input can be
revised long after publication and MUST NOT be used as historical features.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from ml_training.audit_dataset import newest_joined_csv, parse_date, read_joined_csv

FIELDS = [
    "cve_id", "published_date", "horizon_end_date", "kev_snapshot_as_of",
    "kev_membership", "kev_date_added", "outcome_status",
    "observed_kev_addition_in_window",  # "1", "0", or blank (not eligible)
]


def outcome_for_row(row: dict[str, str], as_of: date, days: int = 90) -> dict[str, str]:
    """Derive observable KEV inclusion outcome; do not create exploitation labels."""
    if not 1 <= days <= 365:
        raise ValueError("Observation window must be 1..365 days")
    cve = (row.get("cve_id") or "").strip().upper()
    published = parse_date(row["published"])
    membership = (row.get("kev_snapshot_membership") or "").strip()
    if membership not in {"listed", "not_listed"}:
        raise ValueError(f"Invalid membership for {cve}: {membership!r}")
    kev_raw = (row.get("kev_date_added") or "").strip()
    if membership == "listed" and not kev_raw:
        raise ValueError(f"Missing KEV inclusion date for {cve}")
    if membership == "not_listed" and kev_raw:
        raise ValueError(f"Unlisted CVE {cve} has KEV inclusion date")
    added = parse_date(kev_raw) if kev_raw else None
    if added and added > as_of:
        raise ValueError(f"KEV date after catalog release date for {cve}")

    horizon_end = published + timedelta(days=days)
    outcome = ""
    if added and added <= published:
        status = "excluded_already_in_kev"
    elif published > as_of or horizon_end > as_of:
        status = "censored_incomplete_window"
    elif added and published < added <= horizon_end:
        status, outcome = "added_within_window", "1"
    elif added:
        status, outcome = "kev_added_after_window", "0"
    else:
        status, outcome = "not_added_in_snapshot_window", "0"

    return {
        "cve_id": cve,
        "published_date": published.isoformat(),
        "horizon_end_date": horizon_end.isoformat(),
        "kev_snapshot_as_of": as_of.isoformat(),
        "kev_membership": membership,
        "kev_date_added": added.isoformat() if added else "",
        "outcome_status": status,
        "observed_kev_addition_in_window": outcome,
    }


def resolve_catalog_date(joined_path: Path, override: str | None) -> tuple[date, str]:
    """Read source KEV manifest (catalog release date), not the machine clock."""
    if override:
        return parse_date(override), "CLI --as-of override"
    join_manifest = joined_path.with_name(joined_path.stem + "_manifest.json")
    if not join_manifest.exists():
        raise ValueError(f"Missing join manifest: {join_manifest}; use --as-of YYYY-MM-DD")
    join_meta = json.loads(join_manifest.read_text(encoding="utf-8"))
    kev_csv = Path(join_meta["kev_csv"])
    kev_manifest = kev_csv.with_name(kev_csv.stem + "_manifest.json")
    if not kev_manifest.exists():
        raise ValueError(f"Missing source KEV manifest: {kev_manifest}; use --as-of YYYY-MM-DD")
    kev_meta = json.loads(kev_manifest.read_text(encoding="utf-8"))
    if "catalog_release_date" not in kev_meta:
        raise ValueError("KEV manifest has no catalog_release_date; use --as-of YYYY-MM-DD")
    return parse_date(kev_meta["catalog_release_date"]), str(kev_manifest)


def create_outcome_audit(joined_path: Path, output_dir: Path, as_of: date, days=90) -> dict:
    rows = read_joined_csv(joined_path)
    if not rows:
        raise ValueError("Joined CSV is empty")
    events = [outcome_for_row(row, as_of, days) for row in rows]
    counts = Counter(event["outcome_status"] for event in events)
    positives = sum(e["observed_kev_addition_in_window"] == "1" for e in events)
    negatives = sum(e["observed_kev_addition_in_window"] == "0" for e in events)
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = output_dir / f"kev_outcome_audit_{now}.csv"
    manifest_path = output_dir / f"kev_outcome_audit_{now}_manifest.json"
    # No current description / CVSS columns are written: outcome metadata only.
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(events)
    manifest = {
        "purpose": "OUTCOME AUDIT ONLY - NOT A MODEL TRAINING DATASET",
        "joined_input_csv": str(joined_path),
        "joined_input_sha256": hashlib.sha256(joined_path.read_bytes()).hexdigest(),
        "kev_catalog_as_of": as_of.isoformat(),
        "outcome_window_days": days,
        "total": len(events),
        "outcome_positive": positives,
        "outcome_zero": negatives,
        "excluded_or_censored": len(events) - positives - negatives,
        "statuses": dict(sorted(counts.items())),
        "output_csv": str(path),
        "limitations": [
            "Target is future KEV CATALOG ADDITION, not confirmed exploitation onset.",
            "Outcome zero means no KEV addition within the horizon; NOT proven unexploited.",
            "Known KEV entries on/before publication excluded from future-addition target.",
            "Censored windows receive no outcome.",
            "Current NVD attributes are NOT historically valid features; this is not training-ready.",
            "Six positives (if counts match prior audit) are too few for credible evaluation.",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {**manifest, "manifest_path": str(manifest_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit future KEV catalog-inclusion outcomes, NOT exploitation labels")
    parser.add_argument("--joined", type=Path, default=None)
    parser.add_argument("--as-of", default=None, help="KEV catalog release YYYY-MM-DD; auto from source manifest if omitted")
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--out", type=Path, default=Path("data/outcomes"))
    args = parser.parse_args()
    try:
        joined = args.joined or newest_joined_csv(Path("data/joined"))
        as_of, origin = resolve_catalog_date(joined, args.as_of)
        result = create_outcome_audit(joined, args.out, as_of, args.days)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        parser.exit(1, f"Outcome audit error: {exc}\n")
    print("KEV outcome design audit completed")
    print("CVE records:", result["total"])
    print("KEV snapshot as-of:", result["kev_catalog_as_of"], f"({origin})")
    print("Observed KEV additions within window:", result["outcome_positive"])
    print("No KEV addition within window observed:", result["outcome_zero"])
    print("Excluded or censored:", result["excluded_or_censored"])
    for name, count in result["statuses"].items():
        print(" -", name + ":", count)
    print("Outcome CSV:", result["output_csv"])
    print("Manifest:", result["manifest_path"])
    print("CAUTION: outcome audit ONLY. No historical model features and no model trained.")


if __name__ == "__main__":
    main()
