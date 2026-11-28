
import json

import pytest

from app.services.semgrep_service import (
    MAX_REPORT_SIZE,
    parse_semgrep_report,
)


def make_report(results=None, errors=None):
    """Build a fake Semgrep report for testing."""

    report = {
        "results": results if results is not None else [],
        "errors": errors if errors is not None else [],
    }

    return json.dumps(report).encode("utf-8")


# --------------------------------------
# TEST 1: NO FINDINGS
# --------------------------------------

def test_empty_report():

    result = parse_semgrep_report(make_report())

    assert result["total_findings"] == 0
    assert result["affected_files"] == 0
    assert result["severity_counts"] == {}
    assert result["scan_errors"] == []


# --------------------------------------
# TEST 2: SECURITY FINDINGS
# --------------------------------------

def test_security_findings():

    findings = [
        {
            "check_id": "test.rule1",
            "path": "app/main.py",
            "start": {"line": 10},
            "extra": {
                "severity": "WARNING",
                "message": "Potential issue A",
            },
        },
        {
            "check_id": "test.rule2",
            "path": "app/main.py",
            "start": {"line": 20},
            "extra": {
                "severity": "WARNING",
                "message": "Potential issue B",
            },
        },
        {
            "check_id": "test.rule3",
            "path": "app/config.py",
            "start": {"line": 5},
            "extra": {
                "severity": "ERROR",
                "message": "Potential issue C",
            },
        },
    ]

    result = parse_semgrep_report(
        make_report(results=findings)
    )

    assert result["total_findings"] == 3
    assert result["affected_files"] == 2
    assert result["severity_counts"]["WARNING"] == 2
    assert result["severity_counts"]["ERROR"] == 1
    assert result["findings"][0]["Line"] == 10


# --------------------------------------
# TEST 3: SCANNER ERRORS
# --------------------------------------

def test_scanner_errors():

    result = parse_semgrep_report(
        make_report(
            errors=[
                {"message": "Could not parse file"}
            ]
        )
    )

    assert len(result["scan_errors"]) == 1
    assert result["scan_errors"][0] == "Could not parse file"


# --------------------------------------
# TEST 4: INVALID JSON
# --------------------------------------

def test_invalid_json():

    with pytest.raises(ValueError):
        parse_semgrep_report(b"not valid json")


# --------------------------------------
# TEST 5: MISSING RESULTS
# --------------------------------------

def test_missing_results():

    invalid_report = json.dumps({
        "errors": []
    }).encode("utf-8")

    with pytest.raises(ValueError):
        parse_semgrep_report(invalid_report)


# --------------------------------------
# TEST 6: INVALID RESULTS TYPE
# --------------------------------------

def test_invalid_results_type():

    invalid_report = json.dumps({
        "results": "not a list",
        "errors": [],
    }).encode("utf-8")

    with pytest.raises(ValueError):
        parse_semgrep_report(invalid_report)


# --------------------------------------
# TEST 7: INVALID ROOT STRUCTURE
# --------------------------------------

def test_invalid_root():

    with pytest.raises(ValueError):
        parse_semgrep_report(b"[]")


# --------------------------------------
# TEST 8: OVERSIZED REPORT
# --------------------------------------

def test_oversized_report():

    oversized_data = b"x" * (MAX_REPORT_SIZE + 1)

    with pytest.raises(ValueError):
        parse_semgrep_report(oversized_data)
