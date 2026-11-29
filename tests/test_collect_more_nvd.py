from pathlib import Path
import csv
import json

import pytest

from ml_training import collect_more_nvd as batch


def test_2024_begins_after_existing_february_cohort():
    planned = batch.planned_windows(2024)
    assert planned[0] == ("2024-03-01", "2024-05-31")
    assert planned[-1] == ("2024-12-01", "2024-12-31")


def test_date_windows_are_short_and_nonoverlapping():
    for year in (2023, 2024, 2025):
        plan = batch.planned_windows(year)
        assert len(plan) == 4
        for begin, finish in plan:
            assert begin <= finish
        for (_, finish), (begin, _) in zip(plan, plan[1:]):
            assert finish < begin


def test_rejects_existing_overlapping_window(tmp_path):
    overlapping = tmp_path / "nvd_2024-04-01_to_2024-04-30_20261129T123456Z.csv"
    overlapping.write_text("cve_id\n", encoding="utf-8")
    with pytest.raises(ValueError, match="overlaps existing cohort"):
        batch.check_nonoverlapping(tmp_path, batch.planned_windows(2024))


def test_dry_run_never_calls_nvd(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("No network call expected")
    monkeypatch.setattr(batch, "collect_nvd", forbidden)
    result = batch.collect_more(2025, tmp_path, dry_run=True)
    assert result["new_records"] == 0


def test_resume_skips_completed_window(tmp_path, monkeypatch):
    first, last = batch.planned_windows(2024)[0]
    name = f"nvd_{first}_to_{last}_20261129T123456Z"
    csv_path = tmp_path / (name + ".csv")
    with csv_path.open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=["cve_id"])
        writer.writeheader()
        writer.writerow({"cve_id": "CVE-2024-1234"})
    csv_path.with_suffix(".json").write_text("{}", encoding="utf-8")
    csv_path.with_name(name + "_manifest.json").write_text(json.dumps({
        "publication_start_utc": first + "T00:00:00.000Z",
        "publication_end_utc": last + "T23:59:59.999Z",
        "cve_count": 1,
    }), encoding="utf-8")

    calls = []
    def fake_collect(start, end, output_root):
        calls.append((start, end))
        return {"count": 3, "csv": "mock.csv"}
    monkeypatch.setattr(batch, "collect_nvd", fake_collect)
    monkeypatch.setattr(batch.time, "sleep", lambda seconds: None)
    result = batch.collect_more(2024, tmp_path)
    assert result["skipped_windows"] == 1
    assert result["new_records"] == 9
    assert len(calls) == 3
