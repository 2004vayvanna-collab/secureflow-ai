"""Step 7.16 checks that larger historical batches reuse smaller batches."""
import csv
import json
from pathlib import Path
from ml_training.historical_feature_batch import run, load_reusable_batch_rows


def write_outcomes(path, per_group=5):
    fields = ['cve_id', 'published_date', 'outcome_status', 'observed_kev_addition_in_window']
    with path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for year in (2023, 2024):
            for label in (0, 1):
                for i in range(per_group):
                    writer.writerow({
                        'cve_id': f'CVE-{year}-{1000+100*label+i}',
                        'published_date': f'{year}-06-{i+1:02}',
                        'outcome_status': 'added_within_window' if label else 'not_added_in_snapshot_window',
                        'observed_kev_addition_in_window': str(label),
                    })


def make_fake_reconstruct(calls):
    def fake(session, item):
        calls.append(item['cve_id'])
        date = item['published_date']
        return {
            'cve_id': item['cve_id'],
            'sample_group': item['sample_group'],
            'nvd_published_date': date,
            'cutoff_utc': date + 'T23:59:59Z',
            'status': 'description_available',
            'git_commit_sha': 'a' * 40,
            'git_commit_date': date + 'T12:00:00Z',
            'cve_record_published': date + 'T09:00:00Z',
            'archived_description': 'Original archived CVE text',
            'description_chars': '26',
            'source_path': 'test/path.json',
            'reason': '',
        }
    return fake


def test_expand_batch_reuses_previous_outcome_same_hash(tmp_path):
    source = tmp_path / 'outcome.csv'
    write_outcomes(source)
    calls = []
    folder = tmp_path / 'history_batch'
    fake = make_fake_reconstruct(calls)
    first = run(source, 3, folder, tmp_path / 'none', reconstruct_fn=fake, session=object())
    assert first['completed'] == 12
    assert len(calls) == 12
    second = run(source, 5, folder, tmp_path / 'none', reconstruct_fn=fake, session=object())
    assert second['completed'] == 20
    assert second['new_git_api_queries'] == 8
    assert second['reused_from_prior_results'] == 12
    assert len(calls) == 20


def test_no_cache_reuse_when_outcome_digest_differs(tmp_path):
    source = tmp_path / 'outcome.csv'
    write_outcomes(source)
    folder = tmp_path / 'history_batch'
    run(source, 3, folder, tmp_path / 'none', reconstruct_fn=make_fake_reconstruct([]), session=object())
    assert load_reusable_batch_rows(folder, 'unrelated-checksum') == {}


def test_cache_missing_csv_does_not_crash(tmp_path):
    manifest = tmp_path / 'historical_feature_batch_1_manifest.json'
    manifest.write_text(json.dumps({'source_outcome_sha256':'same','csv':str(tmp_path/'absent.csv')}), encoding='utf-8')
    assert load_reusable_batch_rows(tmp_path, 'same') == {}
