"""Collect a versioned CISA KEV snapshot for SecureFlow AI ML research.

This creates a catalog event table, NOT an ML training dataset.
"""

import csv
import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import requests

KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/"
    "develop/known_exploited_vulnerabilities.json"
)
OUT_DIR = Path("data/kev")
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,19}$")
MAX_DOWNLOAD_BYTES = 15 * 1024 * 1024


def fetch_kev_catalog() -> tuple[bytes, dict]:
    """Download and validate a current CISA KEV catalog snapshot."""
    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(f"CISA KEV download failed: {exc}") from exc

    raw = response.content
    if len(raw) > MAX_DOWNLOAD_BYTES:
        raise ValueError("KEV catalog exceeded the download size limit.")

    try:
        catalog = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("KEV response is not valid JSON.") from exc

    if not isinstance(catalog, dict):
        raise ValueError("Expected a JSON object from CISA KEV.")
    if not isinstance(catalog.get("catalogVersion"), str):
        raise ValueError("KEV catalog version is missing.")
    if not isinstance(catalog.get("dateReleased"), str):
        raise ValueError("KEV catalog release date is missing.")
    if not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError("KEV vulnerability list is missing.")
    if not catalog["vulnerabilities"]:
        raise ValueError("KEV catalog unexpectedly contains no records.")
    if catalog.get("count") != len(catalog["vulnerabilities"]):
        raise ValueError("KEV reported count does not match its records.")

    return raw, catalog


def prepare_events(catalog: dict) -> list[dict]:
    """Create a dated list of KEV catalog-inclusion events."""
    events = []
    seen = set()

    for item in catalog["vulnerabilities"]:
        if not isinstance(item, dict):
            raise ValueError("Malformed KEV catalog record.")

        cve_id = item.get("cveID", "")
        added = item.get("dateAdded", "")
        if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(f"Malformed CVE identifier: {cve_id!r}")
        if cve_id in seen:
            raise ValueError(f"Duplicate CVE identifier: {cve_id}")
        seen.add(cve_id)

        try:
            date.fromisoformat(added)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid dateAdded for {cve_id}") from exc

        events.append({
            "cve_id": cve_id,
            "date_added_to_kev": added,
            "vendor": item.get("vendorProject") or "",
            "product": item.get("product") or "",
        })

    return sorted(events, key=lambda x: (x["date_added_to_kev"], x["cve_id"]))


def save_snapshot(raw: bytes, catalog: dict, events: list[dict]) -> dict:
    """Save untouched source bytes, event CSV, and a provenance manifest."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    prefix = OUT_DIR / f"kev_{timestamp}"

    raw_path = prefix.with_suffix(".json")
    csv_path = prefix.with_suffix(".csv")
    manifest_path = OUT_DIR / f"kev_{timestamp}_manifest.json"

    raw_path.write_bytes(raw)

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["cve_id", "date_added_to_kev", "vendor", "product"],
        )
        writer.writeheader()
        writer.writerows(events)

    manifest = {
        "source": KEV_URL,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "catalog_version": catalog["catalogVersion"],
        "catalog_release_date": catalog["dateReleased"],
        "record_count": len(events),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_file": str(raw_path),
        "events_file": str(csv_path),
        "warning": (
            "date_added_to_kev is the CISA listing date, not the original "
            "exploitation date. This is not a complete ML training dataset."
        ),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    raw, catalog = fetch_kev_catalog()
    events = prepare_events(catalog)
    manifest = save_snapshot(raw, catalog, events)
    print("CISA KEV snapshot saved successfully")
    print("Catalog version:", manifest["catalog_version"])
    print("Records:", manifest["record_count"])
    print("Event CSV:", manifest["events_file"])
    print("Raw JSON:", manifest["raw_file"])
    print("Note: no negative ML labels have been assigned.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError) as error:
        print("Collection failed:", error)
        raise SystemExit(1) from error
