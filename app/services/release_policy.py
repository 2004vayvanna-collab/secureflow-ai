
def evaluate_release(evidence: dict) -> dict:
    """Evaluate release evidence using deterministic rules."""

    if not isinstance(evidence, dict):
        raise ValueError("Invalid release evidence.")

    candidate = evidence.get("candidate_sha")

    if not isinstance(candidate, str) or not candidate:
        raise ValueError("Candidate commit SHA is required.")

    blockers = []
    missing = []
    observations = []

    for source in ("tests", "semgrep", "trivy"):

        data = evidence.get(source)

        if not isinstance(data, dict):
            missing.append(f"{source}: evidence missing")
            continue

        # Evidence must belong to the release candidate
        if data.get("commit_sha") != candidate:
            missing.append(
                f"{source}: commit does not match candidate"
            )
            continue

        conclusion = data.get("conclusion")

        if conclusion == "failure":
            blockers.append(f"{source}: workflow failed")
            continue

        if conclusion != "success":
            missing.append(
                f"{source}: successful execution not confirmed"
            )
            continue

        # --------------------------
        # SEMGREP POLICY
        # --------------------------

        if source == "semgrep":

            findings = data.get("findings")
            errors = data.get("scan_errors")

            if not isinstance(findings, list):
                missing.append("Semgrep findings unavailable")
                continue

            if not isinstance(errors, list):
                missing.append("Semgrep error status unavailable")
                continue

            if errors:
                missing.append(
                    "Semgrep reported scanner errors"
                )

            for finding in findings:

                if not isinstance(finding, dict):
                    missing.append("Malformed Semgrep finding")
                    continue

                severity = str(
                    finding.get("Severity", "")
                ).upper()

                if severity == "ERROR":
                    blockers.append(
                        "Semgrep: ERROR-severity finding"
                    )
                elif severity == "WARNING":
                    observations.append(
                        "Semgrep: WARNING finding needs review"
                    )
                elif severity not in ("INFO",):
                    missing.append(
                        "Semgrep: unknown finding severity"
                    )

        # --------------------------
        # TRIVY POLICY
        # --------------------------

        if source == "trivy":

            if data.get("dependency_inventory_found") is not True:
                missing.append(
                    "Trivy: dependency inventory not confirmed"
                )

            vulnerabilities = data.get("vulnerabilities")

            if not isinstance(vulnerabilities, list):
                missing.append(
                    "Trivy vulnerability results unavailable"
                )
                continue

            for finding in vulnerabilities:

                if not isinstance(finding, dict):
                    missing.append("Malformed Trivy finding")
                    continue

                severity = str(
                    finding.get("Severity", "")
                ).upper()

                if severity in ("HIGH", "CRITICAL"):
                    blockers.append(
                        f"Trivy: {severity}-severity vulnerability"
                    )
                elif severity in ("LOW", "MEDIUM"):
                    observations.append(
                        f"Trivy: {severity} finding needs review"
                    )
                else:
                    missing.append(
                        "Trivy: unknown vulnerability severity"
                    )

    # --------------------------
    # FINAL POLICY DECISION
    # --------------------------

    if blockers:
        status = "BLOCKED"

    elif missing:
        status = "INCOMPLETE"

    else:
        status = "REVIEW_REQUIRED"

    return {
        "candidate_sha": candidate,
        "status": status,
        "blockers": blockers,
        "missing_evidence": missing,
        "observations": observations,
        "human_approval_required": True,
    }


# --------------------------------------
# FICTIONAL DEMONSTRATION
# --------------------------------------

if __name__ == "__main__":

    candidate = "abc123def456"

    demo = {
        "candidate_sha": candidate,

        "tests": {
            "commit_sha": candidate,
            "conclusion": "success",
        },

        "semgrep": {
            "commit_sha": candidate,
            "conclusion": "success",
            "findings": [],
            "scan_errors": [],
        },

        "trivy": {
            "commit_sha": candidate,
            "conclusion": "success",
            "dependency_inventory_found": True,
            "vulnerabilities": [],
        },
    }

    result = evaluate_release(demo)

    print("=== RELEASE ADVISOR POLICY ===")
    print("Candidate:", result["candidate_sha"])
    print("Status:", result["status"])
    print("Blockers:", result["blockers"])
    print("Missing:", result["missing_evidence"])
    print("Human approval required:",
          result["human_approval_required"])
