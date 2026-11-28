
import json
from collections import Counter


MAX_REPORT_SIZE = 10 * 1024 * 1024


def parse_trivy_report(file_bytes: bytes) -> dict:
    """Parse Trivy JSON and summarize Python dependencies."""

    # Step 1: Check report size
    if len(file_bytes) > MAX_REPORT_SIZE:
        raise ValueError("Report exceeds the 10 MB limit.")

    # Step 2: Decode JSON
    try:
        document = json.loads(
            file_bytes.decode("utf-8-sig")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            "Invalid Trivy JSON report."
        ) from exc

    # Step 3: Validate report structure
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object.")

    results = document.get("Results")

    if not isinstance(results, list):
        raise ValueError(
            "Missing or invalid Trivy Results list."
        )

    packages = []
    vulnerabilities = []
    targets = []

    # Step 4: Process scan results
    for result in results:

        if not isinstance(result, dict):
            raise ValueError(
                "Invalid entry in Trivy Results."
            )

        # This module currently analyzes Python packages
        if result.get("Type") != "pip":
            continue

        target = str(
            result.get("Target") or "Unknown target"
        )

        targets.append(target)

        raw_packages = result.get("Packages") or []
        raw_vulnerabilities = (
            result.get("Vulnerabilities") or []
        )

        if (
            not isinstance(raw_packages, list)
            or not isinstance(raw_vulnerabilities, list)
        ):
            raise ValueError(
                "Invalid package or vulnerability list."
            )

        # Step 5: Extract identified packages
        for package in raw_packages:

            if not isinstance(package, dict):
                raise ValueError(
                    "Invalid package entry."
                )

            packages.append({
                "Package": str(
                    package.get("Name") or "Unknown"
                ),
                "Version": str(
                    package.get("Version") or "Unknown"
                ),
                "Target": target,
            })

        # Step 6: Extract reported vulnerabilities
        for finding in raw_vulnerabilities:

            if not isinstance(finding, dict):
                raise ValueError(
                    "Invalid vulnerability entry."
                )

            vulnerabilities.append({
                "CVE / Advisory": str(
                    finding.get("VulnerabilityID")
                    or "Unknown"
                ),
                "Package": str(
                    finding.get("PkgName") or "Unknown"
                ),
                "Installed": str(
                    finding.get("InstalledVersion")
                    or "Unknown"
                ),
                "Fixed": str(
                    finding.get("FixedVersion")
                    or "Not specified"
                ),
                "Severity": str(
                    finding.get("Severity") or "UNKNOWN"
                ).upper(),
                "Target": target,
            })

    # Step 7: Count findings by severity
    severity_counts = dict(
        Counter(
            finding["Severity"]
            for finding in vulnerabilities
        )
    )

    trivy_info = document.get("Trivy")
    if not isinstance(trivy_info, dict):
        trivy_info = {}

    return {
        "scanner_version": trivy_info.get(
            "Version", "Unknown"
        ),
        "targets": targets,
        "packages": packages,
        "vulnerabilities": vulnerabilities,
        "package_count": len(packages),
        "vulnerability_count": len(vulnerabilities),
        "severity_counts": severity_counts,
        "dependency_inventory_found": bool(packages),
    }
