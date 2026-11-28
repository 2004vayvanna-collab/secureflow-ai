
import json

import pytest

from app.services.trivy_service import (
    MAX_REPORT_SIZE,
    parse_trivy_report,
)


# ==========================================
# HELPER: CREATE FAKE TRIVY REPORTS
# ==========================================

def make_report(results):
    """Convert test data into Trivy JSON bytes."""

    data = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.70.0"},
        "Results": results,
    }

    return json.dumps(data).encode("utf-8")


# ==========================================
# TEST 1: DETECT PYTHON PACKAGES
# ==========================================

def test_package_detection():

    report = make_report([
        {
            "Target": "requirements.txt",
            "Type": "pip",
            "Packages": [
                {
                    "Name": "streamlit",
                    "Version": "1.67.0",
                },
                {
                    "Name": "requests",
                    "Version": "2.34.2",
                },
            ],
        }
    ])

    result = parse_trivy_report(report)

    assert result["package_count"] == 2
    assert result["vulnerability_count"] == 0
    assert result["dependency_inventory_found"] is True
    assert result["scanner_version"] == "0.70.0"


# ==========================================
# TEST 2: EXTRACT A VULNERABILITY
# ==========================================

def test_vulnerability_detection():

    report = make_report([
        {
            "Target": "requirements.txt",
            "Type": "pip",
            "Packages": [
                {
                    "Name": "example-package",
                    "Version": "1.0.0",
                }
            ],
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-TEST-0001",
                    "PkgName": "example-package",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": "1.0.1",
                    "Severity": "HIGH",
                }
            ],
        }
    ])

    result = parse_trivy_report(report)

    assert result["vulnerability_count"] == 1
    assert result["severity_counts"]["HIGH"] == 1

    finding = result["vulnerabilities"][0]

    assert finding["CVE / Advisory"] == "CVE-TEST-0001"
    assert finding["Package"] == "example-package"
    assert finding["Installed"] == "1.0.0"
    assert finding["Fixed"] == "1.0.1"


# ==========================================
# TEST 3: NO VULNERABILITIES
# ==========================================

def test_no_vulnerabilities():

    report = make_report([
        {
            "Target": "requirements.txt",
            "Type": "pip",
            "Packages": [
                {
                    "Name": "pytest",
                    "Version": "9.2.0",
                }
            ],
        }
    ])

    result = parse_trivy_report(report)

    assert result["package_count"] == 1
    assert result["vulnerability_count"] == 0
    assert result["severity_counts"] == {}


# ==========================================
# TEST 4: EMPTY DEPENDENCY INVENTORY
# ==========================================

def test_empty_inventory():

    report = make_report([])

    result = parse_trivy_report(report)

    assert result["package_count"] == 0
    assert result["vulnerability_count"] == 0
    assert result["dependency_inventory_found"] is False


# ==========================================
# TEST 5: INVALID JSON
# ==========================================

def test_invalid_json():

    with pytest.raises(ValueError):
        parse_trivy_report(b"not valid json")


# ==========================================
# TEST 6: MISSING RESULTS FIELD
# ==========================================

def test_missing_results():

    invalid_report = json.dumps({
        "SchemaVersion": 2
    }).encode("utf-8")

    with pytest.raises(ValueError):
        parse_trivy_report(invalid_report)


# ==========================================
# TEST 7: OVERSIZED REPORT
# ==========================================

def test_oversized_report():

    oversized = b"x" * (MAX_REPORT_SIZE + 1)

    with pytest.raises(ValueError):
        parse_trivy_report(oversized)


# ==========================================
# TEST 8: IGNORE NON-PYTHON TARGETS
# ==========================================

def test_ignore_other_package_types():

    report = make_report([
        {
            "Target": "package-lock.json",
            "Type": "npm",
            "Packages": [
                {
                    "Name": "example-js-package",
                    "Version": "1.0.0",
                }
            ],
        }
    ])

    result = parse_trivy_report(report)

    assert result["package_count"] == 0
    assert result["dependency_inventory_found"] is False
