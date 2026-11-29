
"""Read-only CVE lookup from NVD, FIRST EPSS and CISA KEV."""

import json
import re
import sys

import requests


# ==========================================
# 1. OFFICIAL DATA SOURCES
# ==========================================

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

EPSS_URL = "https://api.first.org/data/v1/epss"

KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/"
    "develop/known_exploited_vulnerabilities.json"
)

CVE_ID_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}$")


# ==========================================
# 2. VALIDATE THE CVE IDENTIFIER
# ==========================================

def validate_cve_id(cve_id: str) -> str:
    """Check that the supplied CVE ID has the expected format."""

    if not isinstance(cve_id, str):
        raise ValueError("CVE ID must be text.")

    cleaned = cve_id.strip().upper()

    if not CVE_ID_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "Use a valid CVE ID such as CVE-2024-3094."
        )

    return cleaned


# ==========================================
# 3. COMMUNICATE WITH EXTERNAL APIS
# ==========================================

def get_json(source: str, url: str, params=None) -> dict:
    """Retrieve JSON from a predefined data source."""

    try:
        response = requests.get(
            url,
            params=params,
            headers={"Accept": "application/json"},
            timeout=25,
        )

        response.raise_for_status()

        payload = response.json()

    except (requests.RequestException, ValueError) as error:
        raise RuntimeError(
            f"{source} lookup failed: {error}"
        ) from error

    if not isinstance(payload, dict):
        raise RuntimeError(
            f"{source} response has unexpected structure."
        )

    return payload


# ==========================================
# 4. PROCESS NVD INFORMATION
# ==========================================

def parse_nvd(payload: dict, cve_id: str) -> dict:
    """Extract CVE description, CVSS, CWE and dates."""

    matches = payload.get("vulnerabilities", [])

    if not isinstance(matches, list) or not matches:
        raise ValueError(
            f"{cve_id} was not found in NVD."
        )

    cve = matches[0].get("cve", {})

    if cve.get("id") != cve_id:
        raise ValueError(
            "NVD returned an unexpected CVE record."
        )

    # Extract English description
    descriptions = cve.get("descriptions") or []

    description = next(
        (
            item.get("value")
            for item in descriptions
            if item.get("lang") == "en"
        ),
        "No English description available.",
    )

    # Extract CVSS score
    metrics = cve.get("metrics") or {}

    cvss = {
        "version": None,
        "score": None,
        "severity": None,
    }

    for key in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):

        rows = metrics.get(key) or []

        if rows:
            selected = next(
                (
                    x for x in rows
                    if x.get("type") == "Primary"
                ),
                rows[0],
            )

            data = selected.get("cvssData") or {}

            cvss = {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "severity": (
                    data.get("baseSeverity")
                    or selected.get("baseSeverity")
                ),
            }

            break

    # Extract CWE weakness categories
    cwes = sorted({
        desc.get("value")
        for item in cve.get("weaknesses", [])
        for desc in item.get("description", [])
        if (
            isinstance(desc.get("value"), str)
            and desc["value"].startswith("CWE-")
        )
    })

    return {
        "id": cve_id,
        "description": description,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "cvss": cvss,
        "cwes": cwes,
    }


# ==========================================
# 5. PROCESS FIRST EPSS DATA
# ==========================================

def parse_epss(payload: dict, cve_id: str) -> dict:
    """Extract exploitation probability and percentile."""

    rows = payload.get("data") or []

    if not isinstance(rows, list):
        raise ValueError("Invalid EPSS response.")

    match = next(
        (
            item for item in rows
            if item.get("cve") == cve_id
        ),
        None,
    )

    if match is None:
        return {
            "probability": None,
            "percentile": None,
            "date": None,
        }

    return {
        "probability": float(match["epss"]),
        "percentile": float(match["percentile"]),
        "date": match.get("date"),
    }


# ==========================================
# 6. PROCESS CISA KEV CATALOG
# ==========================================

def parse_kev(payload: dict, cve_id: str) -> dict:
    """Check whether the CVE is listed in CISA KEV."""

    rows = payload.get("vulnerabilities")

    if not isinstance(rows, list):
        raise ValueError("Invalid CISA KEV catalog.")

    match = next(
        (
            item for item in rows
            if item.get("cveID") == cve_id
        ),
        None,
    )

    return {
        "listed": match is not None,
        "date_added": (
            match.get("dateAdded") if match else None
        ),
        "vendor": (
            match.get("vendorProject") if match else None
        ),
        "product": (
            match.get("product") if match else None
        ),
        "catalog_version": payload.get("catalogVersion"),
    }


# ==========================================
# 7. COMBINE ALL THREE DATA SOURCES
# ==========================================

def lookup_cve(cve_id: str) -> dict:
    """Retrieve and normalize vulnerability intelligence."""

    cve_id = validate_cve_id(cve_id)

    # NVD is required for this lookup
    nvd = parse_nvd(
        get_json(
            "NVD",
            NVD_URL,
            {"cveId": cve_id},
        ),
        cve_id,
    )

    result = {
        "nvd": nvd,

        "epss": {
            "probability": None,
            "percentile": None,
            "date": None,
        },

        "kev": {
            "listed": None,
            "date_added": None,
            "vendor": None,
            "product": None,
            "catalog_version": None,
        },

        "source_errors": [],
    }

    # Retrieve EPSS information
    try:
        result["epss"] = parse_epss(
            get_json(
                "FIRST EPSS",
                EPSS_URL,
                {"cve": cve_id},
            ),
            cve_id,
        )

    except (
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
    ) as error:

        result["source_errors"].append(
            f"EPSS: {error}"
        )

    # Retrieve CISA KEV information
    try:
        result["kev"] = parse_kev(
            get_json(
                "CISA KEV",
                KEV_URL,
            ),
            cve_id,
        )

    except (
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
    ) as error:

        result["source_errors"].append(
            f"KEV: {error}"
        )

    return result


# ==========================================
# 8. COMMAND-LINE TEST
# ==========================================

if __name__ == "__main__":

    identifier = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "CVE-2024-3094"
    )

    try:
        result = lookup_cve(identifier)

        print(
            json.dumps(
                result,
                indent=2,
                ensure_ascii=False,
            )
        )

    except (ValueError, RuntimeError) as error:
        print(f"Lookup error: {error}")
        raise SystemExit(1) from error
