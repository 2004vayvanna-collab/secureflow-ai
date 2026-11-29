import csv
from datetime import date

import pytest

from ml_training.audit_dataset import audit_rows, parse_date, read_joined_csv


def row(i, *, status="not_listed", kev_date=""):
    return {
        "cve_id": f"CVE-2024-{1000+i}",
        "published": "2024-01-01T08:00:00.000Z",
        "last_modified": "2024-02-01T08:00:00.000Z",
        "status": "Analyzed",
        "description": "Example vulnerability",
        "cvss_score": "7.5",
        "cwe_ids": "CWE-79",
        "kev_snapshot_membership": status,
        "kev_date_added": kev_date,
    }


def test_date_parser_handles_nvd_timestamps():
    assert parse_date("2024-01-01T08:00:00.000Z") == date(2024, 1, 1)


def test_kev_timing_categories():
    rows = [
        row(1),
        row(2, status="listed", kev_date="2024-01-01"),
        row(3, status="listed", kev_date="2024-03-31"),
        row(4, status="listed", kev_date="2024-04-01"),
    ]
    report = audit_rows(rows)
    counts = report["counts"]
    assert counts["total_nvd_cves"] == 4
    assert counts["not_listed_in_kev_snapshot"] == 1
    assert counts["listed_in_kev_snapshot"] == 3
    assert counts["kev_added_on_or_before_nvd_publication_day"] == 1
    assert counts["kev_added_after_publication_within_window"] == 1
    assert counts["kev_added_after_window"] == 1
    assert report["training_ready"] is False


def test_no_labels_for_not_listed():
    report = audit_rows([row(1)])
    assert "target" not in report
    assert report["counts"]["not_listed_in_kev_snapshot"] == 1


def test_duplicates_are_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        audit_rows([row(1), row(1)])


def test_read_joined_csv_with_bom(tmp_path):
    p = tmp_path / "joined.csv"
    sample = row(2, status="listed", kev_date="2024-01-05")
    with p.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(sample))
        writer.writeheader()
        writer.writerow(sample)
    assert read_joined_csv(p)[0]["cve_id"] == sample["cve_id"]
