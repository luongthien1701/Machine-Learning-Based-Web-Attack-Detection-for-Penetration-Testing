"""Verify five-class filtering, alignment, train-only fitting and serving parity."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
from scipy import sparse

from categorical_pipeline import FIELDS, NUMERIC_COLUMNS, categorical_values, load_encoder
from class_policy import CLASSES, DATASET_NAME, target_onehot
from features import FEATURE_COLUMNS, extract_features, helper_hashes
PARTS = ('train', 'validation', 'test')
from prepare_text import sha
from text_pipeline import text_document

BASE = Path(__file__).resolve().parent


def verify(data):
    info = json.loads((data / 'cache_info.json').read_text(encoding='utf-8'))
    cat = json.loads((data / 'categorical_info.json').read_text(encoding='utf-8'))
    text = json.loads((data / 'text_info.json').read_text(encoding='utf-8'))
    assert info['status'] == 'complete' and info['classes'] == CLASSES
    assert info['features'] == NUMERIC_COLUMNS and info['helper_sha256'] == helper_hashes()
    assert info['categorical_pipeline'] == cat and info['text_pipeline'] == text
    assert cat['fit_partition'] == text['fit_partition'] == 'train'
    assert sha(data / 'text_preprocessor.joblib') == text['preprocessor_sha256']
    assert sha(BASE / 'text_pipeline.py') == text['helper_sha256']
    encoder = load_encoder(data, cat)
    processor = joblib.load(data / 'text_preprocessor.joblib')
    train_values = np.load(data / 'categorical_values_train.npy')
    for j in range(len(FIELDS)):
        assert np.array_equal(encoder.categories_[j], np.unique(train_values[:, j]))
    lineage = json.loads((data / 'external_id_map.json').read_text(encoding='utf-8'))
    mapped = {int(row['cache_id']): row for row in lineage}
    assert len(mapped) == len(lineage)
    ids_by_part, result = {}, {}
    for part in PARTS:
        ids = np.load(data / f'ids_{part}.npy')
        y = np.load(data / f'y_{part}.npy')
        X = np.load(data / f'X_{part}.npy', mmap_mode='r')
        values = np.load(data / f'categorical_values_{part}.npy')
        targets = np.load(data / f'y_{part}_onehot.npy')
        categorical = sparse.load_npz(data / f'categorical_{part}.npz')
        matrix = sparse.load_npz(data / f'text_{part}.npz')
        assert X.shape == (len(ids), len(NUMERIC_COLUMNS))
        assert values.shape == (len(ids), len(FIELDS))
        assert targets.shape == (len(ids), len(CLASSES))
        assert np.array_equal(targets, target_onehot(y))
        assert np.all(targets.sum(axis=1) == 1)
        assert set(np.unique(y)) == set(range(len(CLASSES)))
        assert categorical.shape == (len(ids), len(cat['features']))
        assert (categorical != encoder.transform(values)).nnz == 0
        assert matrix.shape == (len(ids), text['dimensions'])
        assert np.isfinite(X).all() and np.isfinite(matrix.data).all()
        assert set(np.unique(categorical.data)) <= {1.0}
        assert sha(data / f'categorical_{part}.npz') == cat['matrix_sha256'][part]
        assert sha(data / f'text_{part}.npz') == text['matrix_sha256'][part]
        ids_by_part[part] = set(map(int, ids))
        assert len(ids_by_part[part]) == len(ids) == info['sizes'][part]
        counts = {name: int((y == j).sum()) for j, name in enumerate(CLASSES)}
        assert counts == info['counts'][part]
        for rid, label in zip(ids, y):
            if rid < 0:
                row = mapped[int(rid)]
                assert row['part'] == part and row['label'] == int(label)
                assert row['source_label'] != 2
        result[part] = {'rows': len(ids), 'class_counts': counts,
                        'excluded_other_attacks': info['excluded_counts'][part],
                        'unseen_categories': cat['unseen_by_partition'][part]}
        print('Verified', part, len(ids), flush=True)
    for i, part in enumerate(PARTS):
        for other in PARTS[i + 1:]:
            assert not ids_by_part[part] & ids_by_part[other]
    assert set(mapped) == {rid for part in PARTS for rid in ids_by_part[part] if rid < 0}
    for prefix, metadata in [('vocabulary', text), ('categorical', cat)]:
        fit_path = data / f'{prefix}_fit_ids.npy'
        fit = np.load(fit_path)
        assert len(set(map(int, fit))) == len(fit) == metadata['fit_rows']
        assert set(map(int, fit)) <= ids_by_part['train']
        assert sha(fit_path) == metadata['fit_ids_sha256']
        if prefix == 'categorical':
            assert set(map(int, fit)) == ids_by_part['train']
    report = {'status': 'passed', 'mode': 'portable', 'classes': CLASSES,
              'partitions': result, 'numeric_dimensions': len(NUMERIC_COLUMNS),
              'categorical_dimensions': len(cat['features']), 'text_dimensions': text['dimensions'],
              'hybrid_dimensions': info['hybrid_dimensions'],
              'checks': ['Other excluded and labels contiguous', 'one-hot targets match labels',
                         'categorical columns match train-fitted encoder', 'no split ID overlap',
                         'fit IDs are unique train members', 'metadata and matrix hashes match']}
    (data / 'verification_portable.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--data-dir', type=Path, default=BASE / DATASET_NAME)
    print(json.dumps(verify(ap.parse_args().data_dir), indent=2))
