import csv
import hashlib
import json
from pathlib import Path

from ml_training.historical_feature_batch import (
    check_historical_metadata, choose_cached, load_reusable_rows,
    load_state, run,
)


def make_row(cve='CVE-2023-1234', date='2023-01-01', status='description_available'):
    return {
        'cve_id': cve, 'sample_group': '2023_kev_within_90d',
        'nvd_published_date': date, 'cutoff_utc': date + 'T23:59:59Z',
        'status': status, 'git_commit_sha': 'a'*40,
        'git_commit_date': date + 'T12:00:00Z',
        'cve_record_published': date + 'T10:00:00Z',
        'archived_description': 'Earlier vulnerability description',
        'description_chars': 33, 'source_path': 'cves/2023/1xxx/CVE-2023-1234.json',
        'reason': '',
    }


def test_future_metadata_is_rejected():
    row = make_row()
    row['cve_record_published'] = '2023-01-02T00:00:00Z'
    result = check_historical_metadata(row)
    assert result['status'] == 'record_metadata_after_cutoff'
    assert result['archived_description'] == ''


def test_available_metadata_accepted():
    assert check_historical_metadata(make_row())['status'] == 'description_available'


def test_invalid_metadata_date_not_accepted():
    row = make_row()
    row['cve_record_published'] = 'bad-date'
    assert check_historical_metadata(row)['status'] == 'invalid_record_publication_date'


def test_cached_row_must_match_publication_day():
    item = {'cve_id': 'CVE-2023-1234', 'published_date': '2023-01-01', 'sample_group': 'new'}
    assert choose_cached(item, {}, {'CVE-2023-1234': make_row()})['sample_group'] == 'new'
    assert choose_cached({**item, 'published_date': '2023-01-02'}, {}, {'CVE-2023-1234': make_row()}) is None


def test_old_pilot_reuse_checks_source_digest(tmp_path):
    csvpath = tmp_path / 'pilot.csv'
    with csvpath.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=make_row().keys())
        w.writeheader(); w.writerow(make_row())
    (tmp_path / 'historical_cve_pilot_1_manifest.json').write_text(
        json.dumps({'source_outcome_sha256': 'x', 'csv': str(csvpath)}), encoding='utf-8')
    assert not load_reusable_rows(tmp_path, 'y')
    assert 'CVE-2023-1234' in load_reusable_rows(tmp_path, 'x')


def test_resume_state_requires_correct_cutoff(tmp_path):
    state = tmp_path / 'state.csv'
    with state.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=make_row().keys()); w.writeheader(); w.writerow(make_row())
    ok = load_state(state, {'CVE-2023-1234'}, {'CVE-2023-1234':'2023-01-01'})
    bad = load_state(state, {'CVE-2023-1234'}, {'CVE-2023-1234':'2023-01-02'})
    assert len(ok) == 1 and len(bad) == 0


def write_small_outcomes(path):
    headers = ['cve_id', 'published_date', 'outcome_status', 'observed_kev_addition_in_window']
    cases = [
        ('CVE-2023-1001','2023-01-02','added_within_window','1'),
        ('CVE-2023-1002','2023-01-03','not_added_in_snapshot_window','0'),
        ('CVE-2024-1001','2024-01-02','added_within_window','1'),
        ('CVE-2024-1002','2024-01-03','not_added_in_snapshot_window','0'),
    ]
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(cases)


def test_end_to_end_batch_checkpoints_and_resumes_without_new_calls(tmp_path):
    outcome = tmp_path / 'outcome.csv'
    write_small_outcomes(outcome)
    calls = []

    def offline_reconstruct(session, item):
        calls.append(item['cve_id'])
        row = make_row(item['cve_id'], item['published_date'])
        row['sample_group'] = item['sample_group']
        return row

    output = tmp_path / 'out'
    first = run(outcome, 1, output, tmp_path / 'no-pilots',
                reconstruct_fn=offline_reconstruct, session=object())
    assert first['selected'] == 4
    assert first['completed'] == 4
    assert first['status_counts']['description_available'] == 4
    assert len(calls) == 4
    second = run(outcome, 1, output, tmp_path / 'no-pilots',
                 reconstruct_fn=offline_reconstruct, session=object())
    assert second['completed'] == 4
    assert second['new_git_api_queries'] == 0
    assert len(calls) == 4


def test_batch_partial_failure_is_preserved(tmp_path):
    outcome = tmp_path / 'outcome.csv'
    write_small_outcomes(outcome)
    call_count = [0]

    def flaky_reconstruct(session, item):
        call_count[0] += 1
        if call_count[0] == 2:
            raise RuntimeError('rate limit')
        return make_row(item['cve_id'], item['published_date'])

    output = tmp_path / 'out'
    result = run(outcome, 1, output, tmp_path / 'no-pilots',
                 reconstruct_fn=flaky_reconstruct, session=object())
    assert result['completed'] == 1
    assert result['incomplete_reason'] is not None
    assert Path(result['state_csv']).exists()
