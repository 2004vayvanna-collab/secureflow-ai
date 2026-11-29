from pathlib import Path
import pytest
from ml_training.collect_nvd import normalize_cve, date_window, collect_nvd


def test_normalization():
    row = normalize_cve({"cve": {"id": "CVE-2024-1234", "published": "2024-01-01T00:00:00",
        "descriptions": [{"lang": "en", "value": "Example"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "weaknesses": [{"description": [{"value": "CWE-79"}]}]}})
    assert row["cve_id"] == "CVE-2024-1234"
    assert row["cvss_score"] == 7.5
    assert row["cwe_ids"] == "CWE-79"


def test_date_window():
    a, b = date_window("2024-01-01", "2024-01-07")
    assert a.endswith("T00:00:00.000Z")
    assert b.endswith("T23:59:59.999Z")


def test_large_range_rejected():
    with pytest.raises(ValueError):
        date_window("2024-01-01", "2024-06-01")


def test_collection_offline(monkeypatch, tmp_path):
    from ml_training import collect_nvd as module
    page1={"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-1001","descriptions":[]}}]}
    page2={"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2024-1002","descriptions":[]}}]}
    responses=iter([page1,page2])
    monkeypatch.setattr(module, "fetch_page", lambda session, params: next(responses))
    monkeypatch.setattr(module.time, "sleep", lambda seconds: None)
    results=module.collect_nvd("2024-01-01","2024-01-07",tmp_path)
    assert results["count"] == 2
    assert Path(results["csv"]).exists()
    assert Path(results["raw"]).exists()
    assert Path(results["manifest"]).exists()
