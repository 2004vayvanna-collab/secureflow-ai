"""Collect a small reproducible NVD CVE publication cohort for exploration.

Important: NVD supplies the CURRENT revised content for historic CVE IDs.
This snapshot is NOT point-in-time training data for historical prediction.
"""

from __future__ import annotations

import argparse
import csv
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import time

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIELDS = (
    "cve_id", "published", "last_modified", "status", "description",
    "cvss_version", "cvss_score", "cvss_severity", "cwe_ids",
)
METRIC_KEYS = (
    "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"
)


def normalize_cve(item: dict) -> dict:
    """Select stable columns from one current NVD CVE record."""
    cve = item.get("cve", {})
    if not isinstance(cve, dict) or not cve.get("id"):
        raise ValueError("NVD item is missing its CVE identifier.")

    descriptions = cve.get("descriptions") or []
    description = next(
        (x.get("value", "") for x in descriptions
         if isinstance(x, dict) and x.get("lang") == "en"),
        "",
    )

    score = version = severity = None
    metrics = cve.get("metrics") or {}
    for metric_key in METRIC_KEYS:
        available = metrics.get(metric_key) or []
        if not available:
            continue
        record = next(
            (x for x in available if x.get("type") == "Primary"),
            available[0],
        )
        data = record.get("cvssData") or {}
        version = data.get("version")
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or record.get("baseSeverity")
        break

    cwes = set()
    for weakness in cve.get("weaknesses") or []:
        for text in weakness.get("description") or []:
            value = text.get("value", "")
            if isinstance(value, str) and value.startswith("CWE-"):
                cwes.add(value)

    return {
        "cve_id": cve["id"],
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", ""),
        "description": description,
        "cvss_version": version,
        "cvss_score": score,
        "cvss_severity": severity,
        "cwe_ids": ";".join(sorted(cwes)),
    }


def date_window(start: str, end: str) -> tuple[str, str]:
    try:
        start_day, end_day = date.fromisoformat(start), date.fromisoformat(end)
    except ValueError as exc:
        raise ValueError("Use YYYY-MM-DD for both dates.") from exc

    if end_day < start_day:
        raise ValueError("End date must be on or after start date.")
    if (end_day - start_day).days >= 120:
        raise ValueError("NVD date ranges cannot exceed 120 consecutive days.")
    if end_day > datetime.now(timezone.utc).date():
        raise ValueError("End date must not be in the future.")
    return (f"{start_day.isoformat()}T00:00:00.000Z",
            f"{end_day.isoformat()}T23:59:59.999Z")


def fetch_page(session, params: dict, *, attempts=3) -> dict:
    for attempt in range(attempts):
        try:
            response = session.get(
                API_URL,
                params=params,
                headers={"Accept": "application/json", "User-Agent": "SecureFlowAI-Research/0.1"},
                timeout=(10, 60),
            )
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict) or not isinstance(result.get("vulnerabilities"), list):
                raise RuntimeError("Unexpected NVD JSON response structure.")
            return result
        except (requests.RequestException, ValueError) as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            # Retry only temporary/rate-limit HTTP failures and network errors.
            retryable = status in (429, 500, 502, 503, 504) or status is None
            if not retryable or attempt == attempts - 1:
                raise RuntimeError(f"NVD request failed: {exc}") from exc
            delay = 10 * (attempt + 1)
            print(f"NVD temporarily unavailable (HTTP {status or 'network'}); retrying after {delay}s...")
            time.sleep(delay)
    raise RuntimeError("NVD request failed.")


def collect_nvd(start="2024-01-01", end="2024-01-07", output_root="data/nvd") -> dict:
    """Fetch a published CVE cohort, including all API pages, then snapshot."""
    begin, finish = date_window(start, end)
    params = {"pubStartDate": begin, "pubEndDate": finish,
              "resultsPerPage": 2000, "startIndex": 0}

    pages = []
    all_records = []
    with requests.Session() as session:
        while True:
            page = fetch_page(session, params)
            batch = page["vulnerabilities"]
            pages.append(page)
            all_records.extend(batch)
            total = page.get("totalResults")
            if not isinstance(total, int) or total < 0:
                raise RuntimeError("NVD did not return a valid totalResults count.")
            print(f"Fetched {len(all_records)} / {total} CVE records")
            if len(all_records) >= total:
                break
            if not batch:
                raise RuntimeError("Empty page before all NVD records were retrieved.")
            params["startIndex"] += len(batch)
            time.sleep(7)  # Be considerate of unauthenticated NVD API limits.

    if len(all_records) != total:
        raise RuntimeError("NVD result count changed during pagination; retry later.")

    rows = [normalize_cve(item) for item in all_records]
    ids = [row["cve_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise RuntimeError("Duplicate CVE identifiers found; do not use this snapshot.")

    destination = Path(output_root)
    destination.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"nvd_{start}_to_{end}_{timestamp}"
    json_path = destination / f"{stem}.json"
    csv_path = destination / f"{stem}.csv"
    manifest_path = destination / f"{stem}_manifest.json"

    raw = json.dumps({"pages": pages}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    json_path.write_bytes(raw)

    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    manifest = {
        "source": API_URL,
        "publication_start_utc": begin,
        "publication_end_utc": finish,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "cve_count": len(rows),
        "raw_json_sha256": hashlib.sha256(raw).hexdigest(),
        "notes": [
            "Current NVD content for historically published CVEs; not point-in-time feature history.",
            "No negative exploitation labels have been assigned.",
            "Not ready for leakage-free historical model training.",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"count": len(rows), "csv": str(csv_path), "raw": str(json_path),
            "manifest": str(manifest_path)}


def main():
    parser = argparse.ArgumentParser(description="Collect an exploratory CVE cohort from NVD.")
    parser.add_argument("--start", default="2024-01-01", help="UTC publication start YYYY-MM-DD")
    parser.add_argument("--end", default="2024-01-07", help="UTC publication end YYYY-MM-DD")
    args = parser.parse_args()
    try:
        result = collect_nvd(args.start, args.end)
    except (ValueError, RuntimeError) as exc:
        parser.exit(1, f"Collection error: {exc}\n")
    print("NVD exploratory snapshot saved successfully")
    print("Records:", result["count"])
    print("Event CSV:", result["csv"])
    print("Raw JSON:", result["raw"])
    print("Manifest:", result["manifest"])
    print("CAUTION: current NVD values are not historical point-in-time features.")


if __name__ == "__main__":
    main()
