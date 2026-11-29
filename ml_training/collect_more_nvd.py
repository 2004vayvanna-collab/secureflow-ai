"""Step 7.11 — expand NVD publication cohorts safely and resumably.

Calls the existing collect_nvd() function. Results are exploratory *current*
NVD snapshots, not historically point-in-time ML features.
"""
from __future__ import annotations

import argparse
import csv
from datetime import date
import json
from pathlib import Path
import time

from ml_training.collect_nvd import collect_nvd
from ml_training.combine_nvd_cohorts import PATTERN, source_cohorts


# 2024 January/February was already downloaded in earlier tutorial steps.
WINDOWS_2024 = [
    ("2024-03-01", "2024-05-31"),
    ("2024-06-01", "2024-08-31"),
    ("2024-09-01", "2024-11-30"),
    ("2024-12-01", "2024-12-31"),
]


def planned_windows(year: int) -> list[tuple[str, str]]:
    """Return publication windows under the NVD API's 120-day maximum."""
    if year == 2024:
        return list(WINDOWS_2024)
    if year in (2023, 2025):
        return [
            (f"{year}-01-01", f"{year}-03-31"),
            (f"{year}-04-01", f"{year}-06-30"),
            (f"{year}-07-01", f"{year}-09-30"),
            (f"{year}-10-01", f"{year}-12-31"),
        ]
    raise ValueError("Supported years: 2023, 2024, 2025")


def existing_snapshots(folder: Path) -> dict[tuple[str, str], Path]:
    """Pick the latest complete CSV for each exact publication window."""
    selected: dict[tuple[str, str], Path] = {}
    for path in folder.glob("nvd_*.csv"):
        match = PATTERN.fullmatch(path.name)
        if not match:
            continue
        key = (match[1], match[2])
        prev = selected.get(key)
        if prev is None or path.name > prev.name:
            selected[key] = path
    return selected


def verify_snapshot(csv_path: Path, start: str, end: str) -> int:
    """Validate existing snapshot metadata and row count before skipping it."""
    manifest_path = csv_path.with_name(csv_path.stem + "_manifest.json")
    raw_path = csv_path.with_suffix(".json")
    if not manifest_path.exists() or not raw_path.exists():
        raise ValueError(f"Incomplete snapshot for {start} to {end}: {csv_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (str(manifest.get("publication_start_utc", ""))[:10] != start
            or str(manifest.get("publication_end_utc", ""))[:10] != end):
        raise ValueError(f"Inconsistent publication range: {manifest_path}")
    with csv_path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "cve_id" not in reader.fieldnames:
            raise ValueError(f"Missing cve_id column: {csv_path}")
        count = sum(1 for _ in reader)
    if count != manifest.get("cve_count"):
        raise ValueError(f"CSV record count disagrees with manifest: {csv_path}")
    return count


def check_nonoverlapping(folder: Path, windows: list[tuple[str, str]]) -> None:
    """Prevent duplicate publication ranges that break cohort combination."""
    existing = existing_snapshots(folder)
    for start, end in windows:
        a, b = date.fromisoformat(start), date.fromisoformat(end)
        if (b - a).days >= 120:
            raise ValueError(f"NVD range exceeds 120 days: {start} to {end}")
        for old_start, old_end in existing:
            if (old_start, old_end) == (start, end):
                continue  # exact existing window is safe to resume
            c, d = date.fromisoformat(old_start), date.fromisoformat(old_end)
            if a <= d and c <= b:
                raise ValueError(
                    f"Window {start} to {end} overlaps existing cohort "
                    f"{old_start} to {old_end}; adjust the collection plan."
                )
    # Additional guard: ensure previously collected cohorts don't overlap.
    if existing:
        source_cohorts(folder)


def collect_more(year: int, folder: Path, *, dry_run: bool = False,
                 pause_seconds: float = 8.0) -> dict[str, int]:
    windows = planned_windows(year)
    folder.mkdir(parents=True, exist_ok=True)
    check_nonoverlapping(folder, windows)
    completed = existing_snapshots(folder)
    new_count = old_count = skipped = 0
    successful_requests = 0
    for start, end in windows:
        print(f"\nPublication cohort: {start} to {end}", flush=True)
        if (start, end) in completed:
            count = verify_snapshot(completed[(start, end)], start, end)
            print(f"  Already collected: {count} CVEs; skipping.", flush=True)
            old_count += count
            skipped += 1
            continue
        if dry_run:
            print("  Planned: not downloading (--dry-run).", flush=True)
            continue
        # Existing NVD collector waits between API pages. Leave an additional
        # pause between publication windows for unauthenticated rate limits.
        if successful_requests:
            time.sleep(pause_seconds)
        result = collect_nvd(start, end, output_root=str(folder))
        print(f"  Saved: {result['count']} CVEs -> {result['csv']}", flush=True)
        new_count += int(result["count"])
        successful_requests += 1
    print("\nYear expansion complete" if not dry_run else "\nDry run complete")
    print("New records fetched:", new_count)
    print("Records already saved in matching windows:", old_count)
    print("Windows skipped:", skipped)
    print("NOTE: present-day NVD attributes cannot be treated as historical features.")
    return {"new_records": new_count, "existing_records": old_count,
            "skipped_windows": skipped}


def main() -> None:
    parser = argparse.ArgumentParser(description="Resumable exploratory NVD collection")
    parser.add_argument("--year", type=int, choices=[2023, 2024, 2025], default=2024)
    parser.add_argument("--out", type=Path, default=Path("data/nvd"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        collect_more(args.year, args.out, dry_run=args.dry_run)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        parser.exit(1, f"Collection stopped: {exc}\n")


if __name__ == "__main__":
    main()
