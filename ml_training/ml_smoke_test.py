"""SecureFlow AI Step 7.15: non-deployable ML *plumbing* smoke test.

Train a tiny TF-IDF + Logistic Regression model on a deliberately balanced
historical description sample. Its outputs are NOT valid estimates of
exploitation probability or model performance. No model is saved or served.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REQUIRED_FEATURES = {
    'cve_id', 'sample_group', 'nvd_published_date', 'cutoff_utc',
    'status', 'git_commit_date', 'cve_record_published', 'archived_description',
}
REQUIRED_OUTCOMES = {
    'cve_id', 'published_date', 'outcome_status', 'observed_kev_addition_in_window',
}
LABEL_STATUSES = {
    ('added_within_window', '1'): 1,
    ('not_added_in_snapshot_window', '0'): 0,
}


def latest_csv(folder: Path, pattern: str) -> Path:
    files = sorted(folder.glob(pattern))
    if not files:
        raise FileNotFoundError(f'No matching CSVs in {folder} ({pattern})')
    return files[-1]


def read_csv(path: Path, required: set[str]) -> list[dict[str, str]]:
    with path.open('r', newline='', encoding='utf-8-sig') as handle:
        reader = csv.DictReader(handle)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f'{path} is missing columns: {sorted(missing)}')
        return list(reader)


def parse_utc(value: str) -> datetime:
    dt = datetime.fromisoformat((value or '').strip().replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp has no timezone')
    return dt.astimezone(timezone.utc)


def select_examples(feature_rows: list[dict[str, str]],
                    outcome_rows: list[dict[str, str]]) -> tuple[list[dict], Counter]:
    """Verify independently sourced labels and historical cutoffs.

    Returns only source-consistent, historically available text. The sample
    is deliberately balanced, so it must not be used for real evaluation.
    """
    outcome_by_id: dict[str, dict] = {}
    for row in outcome_rows:
        key = row['cve_id'].strip().upper()
        if key in outcome_by_id:
            raise ValueError(f'Duplicate outcome CVE: {key}')
        outcome_by_id[key] = row

    examples: list[dict] = []
    excluded: Counter = Counter()
    feature_ids: set[str] = set()
    for row in feature_rows:
        cve = row['cve_id'].strip().upper()
        if cve in feature_ids:
            raise ValueError(f'Duplicate feature CVE: {cve}')
        feature_ids.add(cve)
        if row['status'] != 'description_available' or not row['archived_description'].strip():
            excluded['no_historical_description'] += 1
            continue
        outcome = outcome_by_id.get(cve)
        if not outcome:
            excluded['missing_outcome'] += 1
            continue
        label = LABEL_STATUSES.get((outcome['outcome_status'], outcome['observed_kev_addition_in_window']))
        if label is None:
            excluded['ineligible_outcome'] += 1
            continue
        date = row['nvd_published_date'][:10]
        if outcome['published_date'][:10] != date:
            excluded['publication_date_mismatch'] += 1
            continue
        year = int(date[:4])
        if year not in (2023, 2024):
            excluded['unsupported_year'] += 1
            continue
        expected_group = f'{year}_{"kev_within_90d" if label == 1 else "not_added_in_window"}'
        if row['sample_group'] != expected_group:
            excluded['label_group_mismatch'] += 1
            continue
        try:
            cutoff = parse_utc(row['cutoff_utc'])
            declared_cutoff = datetime.fromisoformat(date).replace(tzinfo=timezone.utc)
            if cutoff.date() != declared_cutoff.date() or cutoff.hour != 23 or cutoff.minute != 59:
                excluded['invalid_cutoff'] += 1
                continue
            commit_date = parse_utc(row['git_commit_date'])
            source_date = parse_utc(row['cve_record_published'])
            if commit_date > cutoff or source_date > cutoff:
                excluded['metadata_after_cutoff'] += 1
                continue
        except (TypeError, ValueError):
            excluded['invalid_date_metadata'] += 1
            continue
        examples.append({'cve_id': cve, 'year': year,
                         'label': label, 'text': row['archived_description'].strip()})
    return examples, excluded


def ensure_viable_split(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    train = [r for r in rows if r['year'] == 2023]
    check = [r for r in rows if r['year'] == 2024]
    for label, subset in [('2023 training', train), ('2024 check', check)]:
        counts = Counter(r['label'] for r in subset)
        if counts[0] < 2 or counts[1] < 2:
            raise ValueError(f'{label} needs >=2 examples per class; got {dict(counts)}')
    return train, check


def run(feature_file: Path, outcome_file: Path, output_dir: Path) -> dict:
    feature_rows = read_csv(feature_file, REQUIRED_FEATURES)
    outcome_rows = read_csv(outcome_file, REQUIRED_OUTCOMES)
    examples, excluded = select_examples(feature_rows, outcome_rows)
    training, holdout = ensure_viable_split(examples)

    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
    except ImportError as exc:
        raise RuntimeError('scikit-learn is required: python -m pip install scikit-learn') from exc

    vectorizer = TfidfVectorizer(stop_words='english', ngram_range=(1, 2), max_features=2000)
    x_train = vectorizer.fit_transform([r['text'] for r in training])
    x_check = vectorizer.transform([r['text'] for r in holdout])  # NEVER fit on 2024
    model = LogisticRegression(solver='liblinear', max_iter=1000, random_state=42)
    model.fit(x_train, [r['label'] for r in training])
    check_scores = model.decision_function(x_check)
    if not all(math.isfinite(float(value)) for value in check_scores):
        raise ValueError('Non-finite smoke-test scores')

    outcome = {
        'status': 'SMOKE TEST ONLY — NOT A VALID EVALUATION',
        'input_features': str(feature_file),
        'input_feature_sha256': hashlib.sha256(feature_file.read_bytes()).hexdigest(),
        'input_outcomes': str(outcome_file),
        'input_outcomes_sha256': hashlib.sha256(outcome_file.read_bytes()).hexdigest(),
        'historical_text_rows': len(examples),
        '2023_train': len(training),
        '2024_scored': len(holdout),
        '2023_class_counts': dict(Counter(str(r['label']) for r in training)),
        '2024_class_counts': dict(Counter(str(r['label']) for r in holdout)),
        'excluded_counts': dict(excluded),
        'tfidf_vocabulary_size': len(vectorizer.vocabulary_),
        'scoring_complete': True,
        'model_exported': False,
        'probabilities_exported': False,
        'metrics_exported': False,
        'limitations': [
            'Small deliberately balanced selection from the 2023/2024 outcomes, not a population sample.',
            'No accuracy, AUC, recall, ranking performance or probability calibration can be claimed.',
            'Model learned only from archived text; no current-day CVSS, EPSS or KEV status entered X.',
            'Outcome = future KEV catalog inclusion, not actual exploitation probability.',
            'No fitted vectorizer or model is saved, so the Streamlit app cannot use these scores.',
            'Git revision cutoff on NVD publication day is an approximation.',
        ],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    report_path = output_dir / f'ml_smoke_test_{now}.json'
    report_path.write_text(json.dumps(outcome, indent=2), encoding='utf-8')
    print('TF-IDF + Logistic Regression technical smoke test completed')
    print(f'Historically available labeled descriptions: {len(examples)} / {len(feature_rows)}')
    print(f'2023 rows used to fit model: {len(training)}')
    print(f'2024 rows scored (not evaluated): {len(holdout)}')
    print(f'TF-IDF vocabulary size: {len(vectorizer.vocabulary_)}')
    print('No model, probabilities, performance metrics or deployment artifact produced.')
    print(
    "CAUTION: Deliberately balanced development samples "
    "cannot validate real-world prediction quality.")
    return outcome


def main() -> None:
    parser = argparse.ArgumentParser(description='Offline TF-IDF + Logistic Regression wiring smoke test')
    parser.add_argument('--features', type=Path, default=None)
    parser.add_argument('--outcomes', type=Path, default=None)
    parser.add_argument('--out', type=Path, default=Path('data/ml_smoke'))
    args = parser.parse_args()
    try:
        feat = args.features or latest_csv(Path('data/history_batch'), 'historical_feature_batch_*.csv')
        outcomes = args.outcomes or latest_csv(Path('data/outcomes'), 'kev_outcome_audit_*.csv')
        run(feat, outcomes, args.out)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f'ML smoke-test error: {exc}\n')


if __name__ == '__main__':
    main()
