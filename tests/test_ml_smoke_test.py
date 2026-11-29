import csv
from datetime import datetime, timezone

import pytest
from ml_training.ml_smoke_test import select_examples, ensure_viable_split, run


def feature(cve, year, positive):
    date = f'{year}-01-10'
    return {
        'cve_id': cve,
        'sample_group': f'{year}_{"kev_within_90d" if positive else "not_added_in_window"}',
        'nvd_published_date': date,
        'cutoff_utc': date+'T23:59:59Z',
        'status': 'description_available',
        'git_commit_date': date+'T10:00:00Z',
        'cve_record_published': date+'T10:00:00Z',
        'archived_description': 'Remote code execution in service application' if positive else 'Local incorrect validation of product input',
    }


def outcome(cve, year, positive):
    return {'cve_id': cve, 'published_date': f'{year}-01-10',
            'outcome_status': 'added_within_window' if positive else 'not_added_in_snapshot_window',
            'observed_kev_addition_in_window': '1' if positive else '0'}


def fixtures():
    features, outcomes = [], []
    for year in (2023, 2024):
        for positive in (False, True):
            for i in range(3):
                cve = f'CVE-{year}-{3000 if positive else 4000+i}'
                # Correct distinct ids for each sample
                if positive:
                    cve = f'CVE-{year}-{3000+i}'
                features.append(feature(cve, year, positive))
                outcomes.append(outcome(cve, year, positive))
    return features, outcomes


def test_valid_join_uses_both_classes_and_years():
    features, outcomes = fixtures()
    selected, exclusions = select_examples(features, outcomes)
    assert len(selected) == 12
    a, b = ensure_viable_split(selected)
    assert len(a) == len(b) == 6
    assert not exclusions


def test_cannot_train_with_mismatched_outcome_group():
    features, outcomes = fixtures()
    outcomes[0]['outcome_status'] = 'added_within_window'
    outcomes[0]['observed_kev_addition_in_window'] = '1'
    selected, exclusions = select_examples(features, outcomes)
    assert len(selected) == 11
    assert exclusions['label_group_mismatch'] == 1


def test_does_not_use_git_commit_after_cutoff():
    features, outcomes = fixtures()
    features[0]['git_commit_date'] = '2023-01-11T00:00:00Z'
    selected, exclusions = select_examples(features, outcomes)
    assert len(selected) == 11
    assert exclusions['metadata_after_cutoff'] == 1


def test_missing_description_is_excluded():
    features, outcomes = fixtures()
    features[0]['status'] = 'no_git_revision_by_cutoff'
    selected, excluded = select_examples(features, outcomes)
    assert len(selected) == 11
    assert excluded['no_historical_description'] == 1


def test_single_class_rejected():
    rows = [{'year': 2023, 'label': 1}] * 10 + [{'year': 2024, 'label': 0}] * 10
    with pytest.raises(ValueError, match='needs >=2'):
        ensure_viable_split(rows)


def test_end_to_end_smoke_does_not_export_model_or_metrics(tmp_path):
    pytest.importorskip('sklearn')
    features, outcomes = fixtures()
    feat = tmp_path/'features.csv'
    dest = tmp_path/'outcomes.csv'
    for path, rows in ((feat, features), (dest, outcomes)):
        with path.open('w', newline='', encoding='utf-8') as handle:
            writer = csv.DictWriter(handle, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
    result = run(feat, dest, tmp_path/'reports')
    assert result['scoring_complete'] is True
    assert result['model_exported'] is False
    assert result['metrics_exported'] is False
    assert result['2023_train'] == 6 and result['2024_scored'] == 6
    assert len(list((tmp_path/'reports').glob('*.json'))) == 1
    assert not list((tmp_path/'reports').glob('*.joblib'))
