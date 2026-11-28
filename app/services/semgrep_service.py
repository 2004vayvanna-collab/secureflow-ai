
import json
from collections import Counter


MAX_REPORT_SIZE = 5 * 1024 * 1024


def parse_semgrep_report(file_bytes: bytes) -> dict:
    """Parse and summarize a Semgrep JSON report."""

    if len(file_bytes) > MAX_REPORT_SIZE:
        raise ValueError("Report exceeds the 5 MB limit.")

    try:
        report = json.loads(file_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JSON report.") from exc

    if not isinstance(report, dict):
        raise ValueError("Expected a JSON object.")

    results = report.get("results")
    errors = report.get("errors", [])

    if not isinstance(results, list):
        raise ValueError("Missing or invalid results list.")

    if not isinstance(errors, list):
        raise ValueError("Invalid errors list.")

    findings = []

    for item in results:
        if not isinstance(item, dict):
            raise ValueError("Invalid Semgrep finding.")

        extra = item.get("extra") or {}
        start = item.get("start") or {}

        if not isinstance(extra, dict):
            extra = {}

        if not isinstance(start, dict):
            start = {}

        findings.append({
            "Rule": str(item.get("check_id") or "Unknown"),
            "Severity": str(
                extra.get("severity") or "UNKNOWN"
            ).upper(),
            "File": str(item.get("path") or "Unknown"),
            "Line": start.get("line"),
            "Message": str(
                extra.get("message") or "No description"
            ),
        })

    scan_errors = [
        str(
            error.get("message")
            or error.get("type")
            or "Unspecified error"
        )
        if isinstance(error, dict)
        else str(error)
        for error in errors
    ]

    return {
        "total_findings": len(findings),
        "severity_counts": dict(
            Counter(
                finding["Severity"]
                for finding in findings
            )
        ),
        "affected_files": len({
            finding["File"]
            for finding in findings
        }),
        "findings": findings,
        "scan_errors": scan_errors,
    }
