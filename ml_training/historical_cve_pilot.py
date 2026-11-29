"""SecureFlow AI - Step 7.13: small, auditable historical CVE description pilot.

Research only, not model-ready training data. Uses CVEProject/cvelistV5
Git revisions at the END of each NVD publication date (UTC), with no
fallback to newer records. The CVE List and NVD publication dates can
be different. A Git revision is evidence of what was in THIS MIRROR at
that time, not conclusive evidence of global public availability.

For 2023/2024, choose a deterministic small sample from eligible outcome
records (observed 90-day KEV additions vs no catalog addition observed).
This deliberately oversamples KEV positives for the pilot and must never
be used for unbiased model evaluation.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

REPO = 'CVEProject/cvelistV5'
API = f'https://api.github.com/repos/{REPO}/commits'
RAW_BASE = f'https://raw.githubusercontent.com/{REPO}'
CVE_PATTERN = re.compile(r'^CVE-(\d{4})-(\d{4,})$')
COLUMNS = [
    'cve_id', 'sample_group', 'nvd_published_date', 'cutoff_utc',
    'status', 'git_commit_sha', 'git_commit_date', 'cve_record_published',
    'archived_description', 'description_chars', 'source_path', 'reason',
]


def cve_record_path(cve_id: str) -> str:
    match = CVE_PATTERN.fullmatch(cve_id.strip().upper())
    if match is None:
        raise ValueError(f'Invalid CVE ID: {cve_id}')
    year, number = match.groups()
    thousand_group = str(int(number) // 1000) + 'xxx'
    return f'cves/{year}/{thousand_group}/{cve_id.strip().upper()}.json'


def cutoff_for_date(published_date: str) -> str:
    parsed = date.fromisoformat(published_date[:10])
    return f'{parsed.isoformat()}T23:59:59Z'


def newest_outcome_csv(folder: Path) -> Path:
    paths = sorted(folder.glob('kev_outcome_audit_*.csv'), key=lambda p: p.stat().st_mtime)
    if not paths:
        raise FileNotFoundError('No outcome audit CSV found in data/outcomes')
    return paths[-1]


def select_pilot_rows(path: Path, per_group: int = 3) -> list[dict]:
    if not 1 <= per_group <= 15:
        raise ValueError('per_group must be 1..15 (a small API-safe pilot)')
    groups = {(year, tag): [] for year in (2023, 2024) for tag in ('kev_within_90d', 'not_added_in_window')}
    with path.open('r', encoding='utf-8-sig', newline='') as handle:
        reader = csv.DictReader(handle)
        required = {'cve_id', 'published_date', 'outcome_status', 'observed_kev_addition_in_window'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f'Outcome CSV missing columns: {sorted(required - set(reader.fieldnames or []))}')
        seen = set()
        for row in reader:
            cve_id = (row.get('cve_id') or '').strip().upper()
            if not CVE_PATTERN.fullmatch(cve_id) or cve_id in seen:
                continue
            seen.add(cve_id)
            try:
                year = date.fromisoformat(row['published_date'][:10]).year
            except (ValueError, TypeError):
                continue
            if year not in (2023, 2024):
                continue
            status = (row.get('outcome_status') or '').strip()
            outcome = (row.get('observed_kev_addition_in_window') or '').strip()
            tag = (
                'kev_within_90d' if status == 'added_within_window' and outcome == '1'
                else 'not_added_in_window' if status == 'not_added_in_snapshot_window' and outcome == '0'
                else None
            )
            if tag:
                groups[(year, tag)].append({'cve_id': cve_id, 'published_date': row['published_date'][:10], 'sample_group': f'{year}_{tag}'})
    selection = []
    for key, rows in groups.items():
        # Deterministic random-like ranking, so repeated runs select the same CVEs.
        rows.sort(key=lambda r: hashlib.sha256(r['cve_id'].encode()).hexdigest())
        if len(rows) < per_group:
            raise ValueError(f'Not enough {key} cases for requested sample: {len(rows)} < {per_group}')
        selection.extend(rows[:per_group])
    return selection


def english_cna_description(record: dict) -> str | None:
    if record.get('cveMetadata', {}).get('state') != 'PUBLISHED':
        return None
    descriptions = record.get('containers', {}).get('cna', {}).get('descriptions', [])
    for item in descriptions:
        if (item.get('lang') or '').lower().startswith('en'):
            value = (item.get('value') or '').strip()
            if value:
                return value
    return None


def _get(session: requests.Session, url: str, **kwargs) -> requests.Response:
    response = session.get(url, timeout=25, **kwargs)
    if response.status_code in (403, 429) and url.startswith('https://api.github.com/'):
        raise RuntimeError('GitHub API denied the request or reached its rate limit. Stop and retry later; no fallback to current records.')
    response.raise_for_status()
    return response


def historical_commit(session: requests.Session, source_path: str, cutoff: str) -> tuple[str, str] | None:
    response = _get(session, API, params={'path': source_path, 'until': cutoff, 'per_page': 1},
                    headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'SecureFlowAI-historical-research'})
    commits = response.json()
    if not isinstance(commits, list):
        raise ValueError('Invalid commit-list response from GitHub')
    if not commits:
        return None
    item = commits[0]
    sha = item['sha']
    commit_date = item['commit']['committer']['date']
    # Reject any suspicious records later than the chosen cutoff.
    when = datetime.fromisoformat(commit_date.replace('Z', '+00:00'))
    limit = datetime.fromisoformat(cutoff.replace('Z', '+00:00'))
    if when > limit:
        raise ValueError('Historical commit timestamp is after the prediction cutoff')
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('Unexpected Git commit SHA')
    return sha, commit_date


def historical_record(session: requests.Session, source_path: str, sha: str) -> dict | None:
    # Download the content at that exact immutable Git commit, NOT at main.
    url = f'{RAW_BASE}/{sha}/{quote(source_path, safe="/")}'
    response = session.get(url, timeout=25, headers={'User-Agent': 'SecureFlowAI-historical-research'})
    if response.status_code == 404:
        return None
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError('Unexpected historical CVE JSON')
    return payload


def reconstruct_one(session: requests.Session, selected: dict) -> dict:
    cve_id, published = selected['cve_id'], selected['published_date']
    cutoff = cutoff_for_date(published)
    path = cve_record_path(cve_id)
    result = {
        'cve_id': cve_id, 'sample_group': selected['sample_group'],
        'nvd_published_date': published, 'cutoff_utc': cutoff,
        'status': '', 'git_commit_sha': '', 'git_commit_date': '',
        'cve_record_published': '', 'archived_description': '',
        'description_chars': 0, 'source_path': path, 'reason': '',
    }
    found = historical_commit(session, path, cutoff)
    if found is None:
        result.update(status='no_git_revision_by_cutoff', reason='No earlier file revision in the official CVE Git mirror')
        return result
    sha, commit_date = found
    result['git_commit_sha'], result['git_commit_date'] = sha, commit_date
    record = historical_record(session, path, sha)
    if record is None:
        result.update(status='file_unavailable_at_commit', reason='File did not exist at this historical commit')
        return result
    if record.get('cveMetadata', {}).get('cveId', '').upper() != cve_id:
        result.update(status='id_mismatch', reason='Downloaded record has a different CVE ID')
        return result
    result['cve_record_published'] = record.get('cveMetadata', {}).get('datePublished', '')
    description = english_cna_description(record)
    if description is None:
        result.update(status='no_published_english_description', reason='Not PUBLISHED or no English CNA description at cutoff')
        return result
    result.update(status='description_available', archived_description=description,
                  description_chars=len(description))
    return result


def write_csv(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8-sig', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(records)


def main() -> None:
    parser = argparse.ArgumentParser(description='Research-only historical CVE description availability pilot')
    parser.add_argument('--outcome', type=Path, default=None)
    parser.add_argument('--per-group', type=int, default=3, help='3 per year per outcome group = 12 CVEs total')
    parser.add_argument('--out', type=Path, default=Path('data/history_pilot'))
    args = parser.parse_args()

    source = args.outcome or newest_outcome_csv(Path('data/outcomes'))
    selected = select_pilot_rows(source, args.per_group)
    args.out.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out_csv = args.out / f'historical_cve_pilot_{timestamp}.csv'
    out_manifest = args.out / f'historical_cve_pilot_{timestamp}_manifest.json'
    records = []
    session = requests.Session()
    print('Historical CVE List pilot:', len(selected), 'selected records')
    print('Cutoff: 23:59:59 UTC on each NVD publication date')
    print('Source: Git revisions in CVEProject/cvelistV5')
    for i, item in enumerate(selected, 1):
        try:
            row = reconstruct_one(session, item)
        except (requests.RequestException, ValueError, KeyError, RuntimeError) as exc:
            print(f'ERROR for {item["cve_id"]}: {exc}')
            print('Partial results will be saved. Please retry later if rate-limited.')
            break
        records.append(row)
        print(f'[{i}/{len(selected)}] {row["cve_id"]}: {row["status"]}')
    write_csv(out_csv, records)
    counts = dict(sorted(Counter(row['status'] for row in records).items()))
    manifest = {
        'purpose': 'Point-in-time CVE List DESCRIPTION AVAILABILITY PILOT ONLY (not training)',
        'source_outcome_csv': str(source),
        'source_outcome_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
        'repository': REPO,
        'cutoff_rule': 'end_of_NVD_publication_day_UTC',
        'sampling': 'Deterministic balanced sample by year and observed KEV outcome; NOT representative',
        'requested': len(selected), 'completed': len(records), 'statuses': counts,
        'csv': str(out_csv),
        'limitations': [
            'Git mirror availability is not proof of global CVE public visibility at cutoff.',
            'NVD and CVE List dates may differ; original CNA dates require reconciliation.',
            'The Git revision uses CVE List CNA text, NOT historical NVD enrichment.',
            'No present-day CVE description or CVSS score is substituted for missing historical data.',
            'The small balanced sample is NOT a representative training or evaluation sample.',
            'No model has been trained or evaluated in this step.',
        ],
    }
    out_manifest.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print('Pilot result CSV:', out_csv)
    print('Manifest:', out_manifest)
    print('Status counts:', counts)
    if len(records) < len(selected):
        raise SystemExit('Pilot incomplete; partial results saved. Check network/API rate limit.')
    print('NOTE: historical availability pilot only, no model trained.')


if __name__ == '__main__':
    main()
