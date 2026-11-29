import csv

import pytest

from ml_training.join_nvd_kev import create_join, join_rows, read_csv


def test_join_preserves_unlisted_as_unknown_not_negative():
    nvd = [{"cve_id": "CVE-2024-1001", "published": "2024-01-02", "description": "example", "cvss_score": "8.0", "cwe_ids": "CWE-79"}]
    merged, stats = join_rows(nvd, [])
    assert merged[0]["kev_snapshot_membership"] == "not_listed"
    assert "label" not in merged[0]
    assert stats["nvd_cves_not_listed_in_kev_snapshot"] == 1


def test_join_matches_cve_id():
    nvd = [{"cve_id": "CVE-2024-1001", "published": "2024-01-02", "description": "example", "cvss_score": "8.0", "cwe_ids": ""}]
    kev = [{"cve_id": "CVE-2024-1001", "date_added_to_kev": "2025-02-03", "vendor": "Vendor", "product": "Product"}]
    merged, stats = join_rows(nvd, kev)
    assert merged[0]["kev_date_added"] == "2025-02-03"
    assert merged[0]["kev_snapshot_membership"] == "listed"
    assert stats["nvd_cves_listed_in_kev_snapshot"] == 1


def test_duplicate_cve_rejected(tmp_path):
    sample = tmp_path / "a.csv"
    sample.write_text("cve_id,published,description,cvss_score,cwe_ids\nCVE-2024-1001,2024-01-02,x,2,CWE-1\nCVE-2024-1001,2024-01-02,x,2,CWE-1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        read_csv(sample, {"cve_id", "published", "description", "cvss_score", "cwe_ids"})


def test_output_and_manifest(tmp_path):
    nvd = tmp_path / "nvd.csv"
    kev = tmp_path / "kev.csv"
    nvd.write_text("cve_id,published,description,cvss_score,cwe_ids\nCVE-2024-1001,2024-01-02,Example,8.0,CWE-79\n", encoding="utf-8")
    kev.write_text("cve_id,date_added_to_kev,vendor,product\nCVE-2024-1001,2025-01-02,Vendor,Product\n", encoding="utf-8")
    result = create_join(nvd, kev, tmp_path / "out")
    assert result["nvd_cohort_count"] == 1
    with open(result["csv"], encoding="utf-8-sig", newline="") as f:
        records = list(csv.DictReader(f))
    assert records[0]["kev_snapshot_membership"] == "listed"
    assert records[0]["kev_date_added"] == "2025-01-02"
