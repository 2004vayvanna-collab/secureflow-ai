
import pytest

from app.integrations import cve_intelligence as cve


CVE_ID = "CVE-2099-1234"


# Fictional NVD data used only for testing
def sample_nvd():
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Fictional test vulnerability",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 8.1,
                                    "baseSeverity": "HIGH",
                                },
                            }
                        ]
                    },
                    "weaknesses": [
                        {
                            "description": [
                                {"value": "CWE-79"}
                            ]
                        }
                    ],
                }
            }
        ]
    }


def sample_epss():
    return {
        "data": [
            {
                "cve": CVE_ID,
                "epss": "0.12",
                "percentile": "0.91",
                "date": "2099-01-01",
            }
        ]
    }


def sample_kev():
    return {
        "catalogVersion": "test-version",
        "vulnerabilities": [
            {
                "cveID": CVE_ID,
                "dateAdded": "2099-01-02",
                "vendorProject": "Demo Vendor",
                "product": "Demo Product",
            }
        ],
    }


# TEST 1 — Valid CVE formatting
def test_valid_cve_id():
    assert cve.validate_cve_id(
        "cve-2099-1234"
    ) == CVE_ID


# TEST 2 — Invalid CVE identifier
def test_invalid_cve_id():
    with pytest.raises(ValueError):
        cve.validate_cve_id("invalid-cve")


# TEST 3 — Parse NVD information
def test_parse_nvd():
    result = cve.parse_nvd(sample_nvd(), CVE_ID)

    assert result["id"] == CVE_ID
    assert result["cvss"]["score"] == 8.1
    assert result["cvss"]["severity"] == "HIGH"
    assert "CWE-79" in result["cwes"]


# TEST 4 — Parse EPSS probability
def test_parse_epss():
    result = cve.parse_epss(sample_epss(), CVE_ID)

    assert result["probability"] == 0.12
    assert result["percentile"] == 0.91


# TEST 5 — CVE appears in KEV
def test_kev_listed():
    result = cve.parse_kev(sample_kev(), CVE_ID)

    assert result["listed"] is True
    assert result["vendor"] == "Demo Vendor"


# TEST 6 — CVE absent from KEV
def test_kev_not_listed():
    result = cve.parse_kev(
        {"vulnerabilities": []},
        CVE_ID,
    )

    assert result["listed"] is False


# TEST 7 — Combine all three sources
def test_complete_lookup(monkeypatch):

    def fake_get_json(source, url, params=None):
        if source == "NVD":
            return sample_nvd()

        if source == "FIRST EPSS":
            return sample_epss()

        if source == "CISA KEV":
            return sample_kev()

        raise AssertionError("Unexpected data source")

    monkeypatch.setattr(
        cve, "get_json", fake_get_json
    )

    result = cve.lookup_cve(CVE_ID)

    assert result["nvd"]["id"] == CVE_ID
    assert result["epss"]["probability"] == 0.12
    assert result["kev"]["listed"] is True
    assert result["source_errors"] == []


# TEST 8 — EPSS outage must not become zero probability
def test_epss_unavailable(monkeypatch):

    def fake_get_json(source, url, params=None):
        if source == "NVD":
            return sample_nvd()

        if source == "FIRST EPSS":
            raise RuntimeError("EPSS unavailable")

        if source == "CISA KEV":
            return sample_kev()

        raise AssertionError("Unexpected data source")

    monkeypatch.setattr(
        cve, "get_json", fake_get_json
    )

    result = cve.lookup_cve(CVE_ID)

    assert result["nvd"]["id"] == CVE_ID
    assert result["epss"]["probability"] is None
    assert result["kev"]["listed"] is True
    assert len(result["source_errors"]) == 1
