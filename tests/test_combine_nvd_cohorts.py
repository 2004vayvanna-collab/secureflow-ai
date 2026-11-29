import csv
import json
from pathlib import Path

import pytest

from ml_training.combine_nvd_cohorts import combine_cohorts, source_cohorts

COLUMNS = [
    "cve_id", "published", "last_modified", "status", "description",
    "cvss_version", "cvss_score", "cvss_severity", "cwe_ids",
]


def make_csv(folder: Path, start: str, end: str, stamp: str, rows: list[dict]):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"nvd_{start}_to_{end}_{stamp}.csv"
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    return path


def row(cve, published):
    return dict(cve_id=cve, published=published, last_modified=published,
                status="Analyzed", description="Example", cvss_version="3.1",
                cvss_score="8.0", cvss_severity="HIGH", cwe_ids="CWE-79")


def test_two_cohorts_combine_without_labels(tmp_path):
    source, output = tmp_path / "nvd", tmp_path / "combined"
    make_csv(source, "2024-01-01", "2024-01-07", "20261129T155044Z",
             [row("CVE-2024-1001", "2024-01-01T12:00:00.000")])
    make_csv(source, "2024-01-08", "2024-02-29", "20261129T160100Z",
             [row("CVE-2024-1002", "2024-02-01T12:00:00.000")])
    result = combine_cohorts(source, output)
    assert result["count"] == 2
    assert result["cohorts"] == 2
    with open(result["csv"], newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == 2
    assert "label" not in reader.fieldnames
    assert "kev_snapshot_membership" not in reader.fieldnames
    manifest = json.loads(Path(result["manifest"]).read_text())
    assert manifest["total_unique_cves"] == 2
    assert len(manifest["source_snapshots"]) == 2


def test_repeated_download_same_range_uses_latest(tmp_path):
    source = tmp_path / "nvd"
    make_csv(source, "2024-01-01", "2024-01-07", "20261129T150000Z",
             [row("CVE-2024-1001", "2024-01-01")])
    newer = make_csv(source, "2024-01-01", "2024-01-07", "20261129T160000Z",
                     [row("CVE-2024-1002", "2024-01-03")])
    assert source_cohorts(source) == [
        ( __import__("datetime").date(2024, 1, 1),
          __import__("datetime").date(2024, 1, 7), newer)
    ]
    assert combine_cohorts(source, tmp_path / "out")["count"] == 1


def test_overlapping_ranges_rejected(tmp_path):
    source = tmp_path / "nvd"
    make_csv(source, "2024-01-01", "2024-01-10", "20261129T150000Z",
             [row("CVE-2024-1001", "2024-01-01")])
    make_csv(source, "2024-01-08", "2024-01-20", "20261129T160000Z",
             [row("CVE-2024-1002", "2024-01-08")])
    with pytest.raises(ValueError, match="Overlapping"):
        combine_cohorts(source, tmp_path / "out")


def test_duplicate_id_detected(tmp_path):
    source = tmp_path / "nvd"
    make_csv(source, "2024-01-01", "2024-01-07", "20261129T150000Z",
             [row("CVE-2024-1001", "2024-01-01")])
    make_csv(source, "2024-01-08", "2024-01-20", "20261129T160000Z",
             [row("CVE-2024-1001", "2024-01-08")])
    with pytest.raises(ValueError, match="Duplicate CVE"):
        combine_cohorts(source, tmp_path / "out")


def test_publication_date_must_match_filename_range(tmp_path):
    source = tmp_path / "nvd"
    make_csv(source, "2024-01-01", "2024-01-07", "20261129T150000Z",
             [row("CVE-2024-1001", "2024-02-01")])
    with pytest.raises(ValueError, match="outside"):
        combine_cohorts(source, tmp_path / "out")
