import csv
import json
from datetime import date

import pytest

from ml_training.design_kev_outcomes import (
    create_outcome_audit,
    outcome_for_row,
    resolve_catalog_date,
)


def row(member="not_listed", added="", published="2024-01-01T12:00:00.000Z"):
    return {
        "cve_id": "CVE-2024-1234", "published": published,
        "last_modified": published, "status": "Analyzed",
        "description": "Test", "cvss_score": "9.1", "cwe_ids": "CWE-79",
        "kev_snapshot_membership": member, "kev_date_added": added,
    }


def test_added_day_90_is_positive():
    result = outcome_for_row(row("listed", "2024-03-31"), date(2026, 11, 27))
    assert result["observed_kev_addition_in_window"] == "1"
    assert result["outcome_status"] == "added_within_window"


def test_already_listed_is_excluded():
    result = outcome_for_row(row("listed", "2024-01-01"), date(2026, 11, 27))
    assert result["outcome_status"] == "excluded_already_in_kev"
    assert result["observed_kev_addition_in_window"] == ""


def test_later_kevinclusion_is_zero_for_90_day_only():
    result = outcome_for_row(row("listed", "2024-04-01"), date(2026, 11, 27))
    assert result["outcome_status"] == "kev_added_after_window"
    assert result["observed_kev_addition_in_window"] == "0"


def test_unlisted_zero_not_unexploited_label():
    result = outcome_for_row(row(), date(2026, 11, 27))
    assert result["observed_kev_addition_in_window"] == "0"
    assert "exploited" not in result["outcome_status"]


def test_incomplete_window_is_censored():
    result = outcome_for_row(row(published="2026-11-01T08:00:00Z"), date(2026, 11, 27))
    assert result["outcome_status"] == "censored_incomplete_window"
    assert result["observed_kev_addition_in_window"] == ""


def test_invalid_kev_date_rejected():
    with pytest.raises(ValueError, match="after catalog release"):
        outcome_for_row(row("listed", "2027-01-01"), date(2026, 11, 27))


def test_manifest_resolution(tmp_path):
    joined = tmp_path / "joined.csv"
    joined.write_text("", encoding="utf-8")
    kev = tmp_path / "kev.csv"
    kev.write_text("", encoding="utf-8")
    (tmp_path / "joined_manifest.json").write_text(json.dumps({"kev_csv": str(kev)}))
    (tmp_path / "kev_manifest.json").write_text(json.dumps({"catalog_release_date": "2026-11-27T12:00:00Z"}))
    got, where = resolve_catalog_date(joined, None)
    assert got == date(2026, 11, 27)
    assert where.endswith("kev_manifest.json")


def test_output_omits_current_nvd_features(tmp_path):
    path = tmp_path / "joined.csv"
    columns = list(row().keys())
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns)
        writer.writeheader()
        writer.writerow(row())
    result = create_outcome_audit(path, tmp_path / "out", date(2026, 11, 27))
    assert result["total"] == 1
    with open(result["output_csv"], encoding="utf-8-sig", newline="") as fh:
        parsed = list(csv.DictReader(fh))
    assert "description" not in parsed[0]
    assert "cvss_score" not in parsed[0]
    assert parsed[0]["observed_kev_addition_in_window"] == "0"
