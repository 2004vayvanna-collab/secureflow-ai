"""SecureFlow AI Step 7.14: resumable, balanced historical description availability batch.

Research use only. These deliberately balanced samples are NOT representative,
and MUST NOT be used to report real-world precision, accuracy or probabilities.
Uses only CVE List revisions available at end of NVD publication day (UTC).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import requests

from ml_training.historical_cve_pilot import (
    COLUMNS, cutoff_for_date, newest_outcome_csv,
    reconstruct_one, select_pilot_rows, write_csv,
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_reusable_rows(folder: Path, outcome_digest: str) -> dict[str, dict]:
    """Load only earlier pilot rows generated from the exact same outcome CSV.

    Avoid silently importing rows from a different label policy/source.
    """
    rows: dict[str, dict] = {}
    for manifest_path in sorted(folder.glob('historical_cve_pilot_*_manifest.json')):
        try:
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            if manifest.get('source_outcome_sha256') != outcome_digest:
                continue
            csv_path = Path(manifest['csv'])
            if not csv_path.exists():
                continue
            with csv_path.open('r', newline='', encoding='utf-8-sig') as f:
                for row in csv.DictReader(f):
                    if row.get('cve_id') and row.get('status'):
                        rows[row['cve_id']] = row
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            continue
    return rows



def load_reusable_batch_rows(folder: Path, outcome_digest: str) -> dict[str, dict]:
    """Reuse rows from earlier completed/partial batches for this SAME outcome file.

    Matches the manifest's SHA256 first, then validates the publication day and
    cutoff when choosing a cached row. Never reuses a row from a different
    outcome snapshot or with an incompatible cutoff.
    """
    rows: dict[str, dict] = {}
    for manifest_path in sorted(folder.glob('historical_feature_batch_*_manifest.json')):
        try:
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            if manifest.get('source_outcome_sha256') != outcome_digest:
                continue
            csv_path = Path(manifest['csv'])
            if not csv_path.is_file():
                continue
            with csv_path.open('r', newline='', encoding='utf-8-sig') as handle:
                reader = csv.DictReader(handle)
                if not {'cve_id', 'status', 'nvd_published_date', 'cutoff_utc'}.issubset(reader.fieldnames or []):
                    continue
                for row in reader:
                    cve = row.get('cve_id', '')
                    if cve and row.get('status') and row.get('cutoff_utc'):
                        rows[cve] = row
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            continue
    return rows


def load_state(path: Path, expected_ids: set[str], dates: dict[str, str]) -> dict[str, dict]:
    if not path.exists():
        return {}
    with path.open('r', encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    known: dict[str, dict] = {}
    for row in rows:
        cve = row.get('cve_id', '')
        if cve in expected_ids and row.get('nvd_published_date') == dates[cve] \
                and row.get('cutoff_utc') == cutoff_for_date(dates[cve]) \
                and row.get('status'):
            known[cve] = row
    return known


def choose_cached(selected: dict, state: dict[str, dict], pilots: dict[str, dict]) -> dict | None:
    cve = selected['cve_id']
    for cache in (state, pilots):
        row = cache.get(cve)
        if row and row.get('nvd_published_date') == selected['published_date'] \
                and row.get('cutoff_utc') == cutoff_for_date(selected['published_date']):
            # Preserve current group label even if earlier selected group order differs.
            return {**row, 'sample_group': selected['sample_group']}
    return None


def check_historical_metadata(row: dict) -> dict:
    """Do not admit records claiming publication after the chosen cutoff."""
    if row.get('status') != 'description_available':
        return row
    declared = (row.get('cve_record_published') or '').strip()
    if not declared:
        return row
    try:
        published = datetime.fromisoformat(declared.replace('Z', '+00:00'))
        cutoff = datetime.fromisoformat(row['cutoff_utc'].replace('Z', '+00:00'))
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)
        if published > cutoff:
            return {**row, 'status': 'record_metadata_after_cutoff',
                    'archived_description': '', 'description_chars': 0,
                    'reason': 'CVE metadata datePublished exceeds the prediction cutoff'}
    except ValueError:
        return {**row, 'status': 'invalid_record_publication_date',
                'archived_description': '', 'description_chars': 0,
                'reason': 'Cannot validate historical CVE metadata publication timestamp'}
    return row


def run(source: Path, per_group: int, out_dir: Path, pilot_dir: Path,
        reconstruct_fn=reconstruct_one, session=None) -> dict:
    selected = select_pilot_rows(source, per_group=per_group)
    digest = sha256(source)
    out_dir.mkdir(parents=True, exist_ok=True)
    state_path = out_dir / f'feature_batch_state_n{per_group}_{digest[:12]}.csv'
    ids = {x['cve_id'] for x in selected}
    dates = {x['cve_id']: x['published_date'] for x in selected}
    state = load_state(state_path, ids, dates)
    pilot_rows = load_reusable_rows(pilot_dir, digest)
    batch_rows = load_reusable_batch_rows(out_dir, digest)
    # Earlier batch rows override pilot rows when both refer to the same CVE.
    pilot_rows.update(batch_rows)
    completed = dict(state)
    reused_pilot = 0
    fetched = 0
    error = None
    if session is None:
        session = requests.Session()
    print(f'Historical feature batch: {len(selected)} CVEs ({per_group} per outcome/year group)')
    print('Source: CVEProject/cvelistV5 Git revisions; no current-text fallback')
    for index, item in enumerate(selected, 1):
        cve = item['cve_id']
        if cve in completed:
            print(f'[{index}/{len(selected)}] {cve}: cached (batch)')
            continue
        reused = choose_cached(item, {}, pilot_rows)
        if reused:
            row = check_historical_metadata(reused)
            reused_pilot += 1
            flag = 'cached (previous pilot/batch)'
        else:
            try:
                row = check_historical_metadata(reconstruct_fn(session, item))
            except (requests.RequestException, ValueError, KeyError, RuntimeError) as exc:
                error = f'{type(exc).__name__}: {exc}'
                print(f'PAUSED at {cve}: {error}')
                break
            fetched += 1
            flag = 'retrieved'
        completed[cve] = row
        # Persist after every attempt; re-running resumes without repeated calls.
        write_csv(state_path, [completed[x['cve_id']] for x in selected if x['cve_id'] in completed])
        print(f'[{index}/{len(selected)}] {cve}: {row["status"]} ({flag})')

    now = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    output = out_dir / f'historical_feature_batch_{now}.csv'
    manifest_path = out_dir / f'historical_feature_batch_{now}_manifest.json'
    ordered = [completed[x['cve_id']] for x in selected if x['cve_id'] in completed]
    write_csv(output, ordered)
    counts = dict(Counter(r['status'] for r in ordered))
    meta = {
        'purpose': 'HISTORICAL DESCRIPTION COVERAGE RESEARCH ONLY - NOT TRAINING READY',
        'source_outcome_csv': str(source), 'source_outcome_sha256': digest,
        'source_repository': 'CVEProject/cvelistV5',
        'cutoff': 'End of NVD publication day, UTC',
        'sample_design': 'Deterministic BALANCED sampling by 2023/2024 and outcome; not representative',
        'selected': len(selected), 'completed': len(ordered),
        'reused_from_previous_pilot': reused_pilot, 'reused_from_prior_results': reused_pilot, 'new_git_api_queries': fetched,
        'status_counts': counts, 'csv': str(output), 'state_csv': str(state_path),
        'incomplete_reason': error,
        'limitations': [
            'Git history can provide historical versions but does not prove universal public availability.',
            'NVD publication day differs from CVE List publication date; date alignment is an approximation.',
            'Positive outcome means future KEV CATALOG inclusion, not first exploitation.',
            'This balanced sample cannot estimate real-world prevalence, precision or exploitation probability.',
            'No current NVD CVSS or present-day text is included as a historical feature.',
            'No model trained or evaluated.',
        ],
    }
    manifest_path.write_text(json.dumps(meta, indent=2), encoding='utf-8')
    print('Historical descriptions available:', counts.get('description_available', 0), '/', len(ordered))
    print('Reused from previous results:', reused_pilot, '| New GitHub API queries:', fetched)
    print('Feature CSV:', output)
    print('Manifest:', manifest_path)
    if error:
        print('Partial batch saved; rerun the SAME command to resume.')
    else:
        print('Research-only batch complete; no model trained.')
    return meta


def main() -> None:
    parser = argparse.ArgumentParser(description='Small resumable historical CVE description batch')
    parser.add_argument('--per-group', type=int, default=8, help='default 8 x four groups = 32 CVEs, max 15')
    parser.add_argument('--outcome', type=Path, default=None)
    parser.add_argument('--pilot-dir', type=Path, default=Path('data/history_pilot'))
    parser.add_argument('--out', type=Path, default=Path('data/history_batch'))
    args = parser.parse_args()
    if not 1 <= args.per_group <= 15:
        parser.error('--per-group must be between 1 and 15 to limit API calls')
    source = args.outcome or newest_outcome_csv(Path('data/outcomes'))
    try:
        meta = run(source, args.per_group, args.out, args.pilot_dir)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'Historical batch error: {exc}\n')
    if meta['completed'] < meta['selected']:
        sys.exit(1)


if __name__ == '__main__':
    main()
