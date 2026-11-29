import csv
from pathlib import Path
from unittest.mock import Mock

import pytest

from ml_training import historical_cve_pilot as h


def test_path_four_and_five_digits():
    assert h.cve_record_path('CVE-2024-3094') == 'cves/2024/3xxx/CVE-2024-3094.json'
    assert h.cve_record_path('CVE-2023-12345') == 'cves/2023/12xxx/CVE-2023-12345.json'


def test_invalid_id():
    with pytest.raises(ValueError):
        h.cve_record_path('not-a-cve')


def test_cutoff_is_end_of_publication_day():
    assert h.cutoff_for_date('2024-01-02') == '2024-01-02T23:59:59Z'


def test_published_english_cna_only():
    example = {'cveMetadata': {'state': 'PUBLISHED'}, 'containers': {'cna': {
        'descriptions': [{'lang': 'fr', 'value': 'français'}, {'lang': 'en', 'value': 'CVE description'}]}}}
    assert h.english_cna_description(example) == 'CVE description'
    example['cveMetadata']['state'] = 'REJECTED'
    assert h.english_cna_description(example) is None


def test_select_deterministic_balanced(tmp_path):
    path = tmp_path / 'outcomes.csv'
    with path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['cve_id','published_date','outcome_status','observed_kev_addition_in_window'])
        writer.writeheader()
        for year in (2023, 2024):
            for i, kind in enumerate(('added_within_window', 'not_added_in_snapshot_window'), 1):
                for j in range(3):
                    writer.writerow({'cve_id': f'CVE-{year}-{1000+100*i+j}',
                                     'published_date': f'{year}-02-01', 'outcome_status': kind,
                                     'observed_kev_addition_in_window': '1' if i == 1 else '0'})
    first = h.select_pilot_rows(path, 2)
    assert len(first) == 8
    assert first == h.select_pilot_rows(path, 2)
    assert len(set(row['sample_group'] for row in first)) == 4


def test_no_historical_revision_not_faked(monkeypatch):
    monkeypatch.setattr(h, 'historical_commit', lambda *args: None)
    record = h.reconstruct_one(Mock(), {'cve_id': 'CVE-2024-3094', 'published_date': '2024-03-29', 'sample_group': 'test'})
    assert record['status'] == 'no_git_revision_by_cutoff'
    assert record['archived_description'] == ''


def test_available_archived_description(monkeypatch):
    sha = 'a' * 40
    monkeypatch.setattr(h, 'historical_commit', lambda *args: (sha, '2024-03-29T10:00:00Z'))
    monkeypatch.setattr(h, 'historical_record', lambda *args: {
        'cveMetadata': {'state': 'PUBLISHED', 'cveId': 'CVE-2024-3094', 'datePublished': '2024-03-29T00:00:00Z'},
        'containers': {'cna': {'descriptions': [{'lang': 'en', 'value': 'archived text'}]}}})
    record = h.reconstruct_one(Mock(), {'cve_id': 'CVE-2024-3094', 'published_date': '2024-03-29', 'sample_group': 'test'})
    assert record['status'] == 'description_available'
    assert record['archived_description'] == 'archived text'
    assert record['git_commit_sha'] == sha


def test_historical_commit_rejects_future_timestamp():
    response = Mock(status_code=200)
    response.json.return_value = [{'sha': 'b' * 40, 'commit': {'committer': {'date': '2024-04-01T00:00:00Z'}}}]
    session = Mock()
    session.get.return_value = response
    with pytest.raises(ValueError, match='after'):
        h.historical_commit(session, 'cves/2024/3xxx/CVE-2024-3094.json', '2024-03-29T23:59:59Z')
