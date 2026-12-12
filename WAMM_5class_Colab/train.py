"""Unified training & evaluation script for Google Colab and Local.

Train (default: five-class one-hot cache and new five-class model output):
  python train.py --models both

Evaluate on held-out test set after validation selection:
  python train.py --stage test
"""
from __future__ import annotations

import argparse
import csv
import gc
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    fbeta_score,
    recall_score,
)
from xgboost import XGBClassifier

from features import FEATURE_COLUMNS, FEATURE_VERSION, helper_hashes
from class_policy import CLASSES, DATASET_NAME, MODEL_NAME
from categorical_pipeline import NUMERIC_COLUMNS, load_encoder

LABEL_TO_INT = {label: i for i, label in enumerate(CLASSES)}


def say(msg):
    print(time.strftime('[%H:%M:%S]'), msg, flush=True)


def save_json(path, data):
    pending = path.with_name(path.name + '.tmp')
    pending.write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False), encoding='utf-8')
    pending.replace(path)


def env_versions():
    info = {'python': platform.python_version()}
    for pkg in ('numpy', 'scikit-learn', 'joblib', 'xgboost', 'matplotlib'):
        try:
            info[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            info[pkg] = 'not-installed'
    return info


def resolve_device(requested):
    if requested == 'cpu':
        return 'cpu'
    import xgboost as xgb
    cuda_build = bool(xgb.build_info().get('USE_CUDA', False))
    nvidia = shutil.which('nvidia-smi')
    available = False
    if cuda_build and nvidia:
        try:
            res = subprocess.run([nvidia, '--query-gpu=name', '--format=csv,noheader'],
                                 capture_output=True, text=True, timeout=10)
            available = res.returncode == 0 and bool(res.stdout.strip())
        except (OSError, subprocess.TimeoutExpired):
            pass
    if requested == 'cuda' and not available:
        raise RuntimeError('CUDA GPU not available; pass --device cpu or select a GPU runtime in Colab.')
    return 'cuda' if available else 'cpu'


def load_split(data_dir, part, include_aug=False, representation="numeric"):
    X = np.load(data_dir / f'X_{part}.npy', mmap_mode='r', allow_pickle=False)
    y = np.load(data_dir / f'y_{part}.npy', allow_pickle=False)
    if include_aug:
        raise ValueError('Augmentation is disabled in controlled text/numeric ablations')
    X = sparse.csr_matrix(X, dtype=np.float32)
    if (data_dir / 'categorical_info.json').is_file() and representation != 'text':
        categorical = sparse.load_npz(data_dir / f'categorical_{part}.npz')
        if categorical.shape[0] != len(y):
            raise ValueError('Categorical/label alignment mismatch')
        X = sparse.hstack([X, categorical], format='csr', dtype=np.float32)
    if representation != 'numeric':
        text = sparse.load_npz(data_dir / f'text_{part}.npz').astype(np.float32)
        if text.shape[0] != len(y):
            raise ValueError('Text/label alignment mismatch')
        X = text if representation == 'text' else sparse.hstack([sparse.csr_matrix(X), text], format='csr', dtype=np.float32)
        return X, y
    # Keep numeric zero/missing handling consistent with the numeric block of
    # hybrid input, especially for XGBoost's sparse-matrix semantics.
    return sparse.csr_matrix(X, dtype=np.float32), y


def evaluate(model, name, X, y, part, out, ids=None):
    if name == 'xgb':
        model.set_params(device='cpu')
    t0 = time.perf_counter()
    pred = model.predict(X).astype(np.int32)
    elapsed = time.perf_counter() - t0
    labels = list(range(len(CLASSES)))
    normal = LABEL_TO_INT['Normal']
    malicious = y != normal
    cm = confusion_matrix(y, pred, labels=labels)
    metrics = {
        'model': name,
        'partition': part,
        'rows': int(len(y)),
        'accuracy': float(accuracy_score(y, pred)),
        'macro_f1': float(f1_score(y, pred, labels=labels, average='macro', zero_division=0)),
        'weighted_f1': float(f1_score(y, pred, labels=labels, average='weighted', zero_division=0)),
        'normal_fpr': float(np.mean(pred[~malicious] != normal)),
        'attack_recall_binary': float(np.mean(pred[malicious] != normal)),
        'attack_type_macro_recall': float(recall_score(y, pred, labels=labels[1:], average='macro', zero_division=0)),
        'attack_type_macro_f2': float(fbeta_score(y, pred, beta=2, labels=labels[1:], average='macro', zero_division=0)),
        'batch_predict_seconds_cpu': elapsed,
        'class_order': CLASSES,
        'confusion_matrix': cm.tolist(),
        'classification_report': classification_report(
            y, pred, labels=labels, target_names=CLASSES, output_dict=True, zero_division=0
        ),
    }
    stem = f'{name}_{part}'
    save_json(out / f'{stem}_metrics.json', metrics)
    with (out / f'{stem}_predictions.csv').open('w', encoding='utf-8', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerow(['source_rowid' if ids is not None else 'partition_row_index', 'true_label', 'predicted_label', 'correct'])
        writer.writerows((int(ids[i]) if ids is not None else i, CLASSES[int(a)], CLASSES[int(b)], int(a==b))
                         for i,(a,b) in enumerate(zip(y,pred)))
    with (out / f'{stem}_confusion_matrix.csv').open('w', encoding='utf-8', newline='') as f:
        w = csv.writer(f)
        w.writerow(['true/predicted', *CLASSES])
        w.writerows([lbl, *row] for lbl, row in zip(CLASSES, cm.tolist()))
    fig, ax = plt.subplots(figsize=(9, 8))
    ConfusionMatrixDisplay(cm, display_labels=CLASSES).plot(ax=ax, xticks_rotation=45, colorbar=False)
    ax.set_title(f'{name.upper()} / {part}')
    fig.tight_layout()
    fig.savefig(out / f'{stem}_confusion.png', dpi=140)
    plt.close(fig)
    say(f'{name.upper()} {part}: accuracy={metrics["accuracy"]:.4f} macroF1={metrics["macro_f1"]:.4f} normalFPR={metrics["normal_fpr"]:.4f}')
    return metrics


def load_saved_model(out, name, jobs):
    if name == 'rf':
        m = joblib.load(out / 'rf.joblib')
        m.set_params(n_jobs=jobs)
        return m
    m = XGBClassifier()
    m.load_model(out / 'xgb.ubj')
    m.set_params(device='cpu', n_jobs=jobs)
    return m


def objective(metrics, args):
    report = metrics['classification_report']
    min_recall = min(report[c]['recall'] for c in CLASSES[1:])
    min_precision = min(report[c]['precision'] for c in CLASSES[1:])
    feasible = (metrics['normal_fpr'] <= args.max_normal_fpr and
                min_precision >= args.min_precision and min_recall >= args.min_recall)
    return (feasible, metrics['attack_type_macro_f2'], min_recall, metrics['macro_f1'])


def training_weights(base_y, aug_y, power, cap, multipliers):
    counts = np.bincount(base_y, minlength=len(CLASSES))
    if np.any(counts == 0):
        raise ValueError('Every class must be present in train')
    cw = np.minimum((len(base_y) / (len(CLASSES) * counts)) ** power, cap)
    cw *= np.asarray(multipliers)
    weights = cw[base_y]
    if len(aug_y):
        ac = np.bincount(aug_y, minlength=len(CLASSES))
        # Synthetic rows contribute at most 20% of the real class weight mass.
        aw = cw[aug_y] * np.minimum(1.0, 0.2 * counts[aug_y] / ac[aug_y])
        weights = np.r_[weights, aw]
    return (weights / weights.mean()).astype(np.float32), cw.tolist()


def dataset_identity(data_dir):
    identity = {}
    paths = [*data_dir.glob('*.npy'), *data_dir.glob('text_*.npz'), data_dir/'text_preprocessor.joblib']
    if (data_dir / 'categorical_info.json').is_file():
        paths.extend([*data_dir.glob('categorical_*.npz'), data_dir/'categorical_preprocessor.joblib',
                      data_dir/'categorical_info.json', data_dir/'cache_info.json', data_dir/'text_info.json'])
    for path in sorted(paths):
        with path.open('rb') as handle:
            identity[path.name] = hashlib.file_digest(handle, 'sha256').hexdigest()
    return identity


def main():
    from sklearn.model_selection import train_test_split
    base = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description='Recall-focused multiclass search; frozen 60/20/20 data; no test tuning.')
    ap.add_argument('--data-dir', type=Path, default=base / DATASET_NAME)
    ap.add_argument('--output', type=Path, default=base / MODEL_NAME)
    ap.add_argument('--stage', choices=('train', 'test'), default='train')
    ap.add_argument('--models', choices=('both', 'xgb', 'rf'), default='both')
    ap.add_argument('--device', choices=('auto', 'cpu', 'cuda'), default='auto')
    ap.add_argument('--jobs', type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--xgb-rounds', type=int, default=1800)
    ap.add_argument('--xgb-depth', type=int, default=6)
    ap.add_argument('--max-bin', type=int, default=256)
    ap.add_argument('--learning-rate', type=float, default=0.03)
    ap.add_argument('--early-stopping', type=int, default=100)
    ap.add_argument('--rf-trees', type=int, default=500)
    ap.add_argument('--rf-depth', type=int, default=28)
    ap.add_argument('--weight-powers', type=float, nargs='+', default=[0.0, 0.5, 0.75])
    ap.add_argument('--weight-cap', type=float, default=8.0)
    ap.add_argument('--class-multipliers', type=float, nargs='+', default=None,
                    help='One positive value per class, in cache_info.json class order (five in the current scope)')
    ap.add_argument('--max-normal-fpr', type=float, default=0.02)
    ap.add_argument('--min-precision', type=float, default=0.60)
    ap.add_argument('--min-recall', type=float, default=0.80)
    ap.add_argument('--representation', choices=('numeric','text','hybrid'), default='hybrid')
    ap.add_argument('--resume', action='store_true', help='Reuse completed trials with exactly matching data/config/environment')
    args = ap.parse_args()
    data_dir, out = args.data_dir.resolve(), args.output.resolve()
    info = json.loads((data_dir / 'cache_info.json').read_text(encoding='utf-8'))
    if info.get('classes') != CLASSES:
        raise ValueError('Unsupported class order')
    if args.class_multipliers is None:
        args.class_multipliers = [1.0] * len(CLASSES)
    if len(args.class_multipliers) != len(CLASSES):
        ap.error(f'Expected {len(CLASSES)} --class-multipliers, in cache class order')
    if (min(args.jobs, args.xgb_rounds, args.rf_trees, args.rf_depth, args.xgb_depth, args.early_stopping) < 1
            or args.max_bin < 2 or not 0 < args.learning_rate <= 1 or args.weight_cap <= 0
            or any(x <= 0 for x in args.class_multipliers) or any(not 0 <= p <= 1 for p in args.weight_powers)
            or any(not 0 <= x <= 1 for x in (args.max_normal_fpr, args.min_precision, args.min_recall))):
        ap.error('Invalid resource, weight or quality parameters')
    categorical_info = None
    expected_columns = FEATURE_COLUMNS
    if (data_dir / 'categorical_info.json').is_file():
        categorical_info = json.loads((data_dir / 'categorical_info.json').read_text(encoding='utf-8'))
        load_encoder(data_dir, categorical_info)
        expected_columns = NUMERIC_COLUMNS
    else:
        raise ValueError('The five-class cache requires the categorical one-hot preprocessor')
    if (info.get('status') != 'complete' or info['version'] != FEATURE_VERSION
            or info['features'] != expected_columns
            or info.get('helper_sha256') != helper_hashes()
            or not np.allclose(info.get('split_ratios', [0,0,0]), [0.6,0.2,0.2])):
        raise ValueError('Rebuild dataset with this folder: feature policy/hash or 60/20/20 split mismatch')
    text_info = json.loads((data_dir / 'text_info.json').read_text())
    from prepare_text import sha
    if text_info['helper_sha256'] != sha(Path(__file__).with_name('text_pipeline.py')):
        raise ValueError('Text policy changed; rebuild cache')
    if text_info['preprocessor_sha256'] != sha(data_dir/'text_preprocessor.joblib'):
        raise ValueError('Text preprocessor hash mismatch')
    if text_info['environment']['sklearn'] != env_versions()['scikit-learn']:
        raise ValueError('Install the scikit-learn version used for text preparation: '+text_info['environment']['sklearn'])
    identity = dataset_identity(data_dir)
    if args.stage == 'test':
        schema = json.loads((out / 'model_schema.json').read_text())
        selection = json.loads((out / 'selection.json').read_text())
        if (schema['data_files_sha256'] != identity or schema['helper_sha256'] != helper_hashes()
                or schema['classes'] != CLASSES or schema.get('categorical_info') != categorical_info):
            raise ValueError('Test data/code differs from training')
        if selection['test_used_for_selection'] is not False:
            raise ValueError('Invalid selection provenance')
        name = selection['selected_model']
        if (out / f'{name}_test_metrics.json').exists():
            say('Test report already exists; no repeated evaluation'); return
        X, y = load_split(data_dir, 'test', representation=schema['representation'])
        id_path = data_dir / 'ids_test.npy'
        ids = np.load(id_path, allow_pickle=False) if id_path.exists() else None
        evaluate(load_saved_model(out, name, args.jobs), name, X, y, 'test', out, ids)
        return
    run_config = {k: str(v) if isinstance(v, Path) else v for k,v in vars(args).items() if k != 'resume'}
    with Path(__file__).open('rb') as handle:
        trainer_sha = hashlib.file_digest(handle, 'sha256').hexdigest()
    run_identity = {'data_files_sha256':identity, 'helper_sha256':helper_hashes(), 'environment':env_versions(),
                    'text_policy_sha256':text_info['helper_sha256'],
                    'trainer_sha256':trainer_sha,
                    'training_device':resolve_device(args.device) if args.models != 'rf' else 'cpu'}
    if args.resume:
        if (json.loads((out / 'run_config.json').read_text()) != run_config
                or json.loads((out / 'run_identity.json').read_text()) != run_identity):
            raise ValueError('Resume requires exactly matching config, data, helper code and environment')
    elif out.exists() and any(out.iterdir()):
        raise FileExistsError('Use a NEW --output directory; existing checkpoints are preserved')
    out.mkdir(parents=True, exist_ok=True)
    save_json(out / 'run_config.json', run_config)
    save_json(out / 'run_identity.json', run_identity)
    shutil.copy2(data_dir/'text_preprocessor.joblib', out/'text_preprocessor.joblib')
    if categorical_info:
        shutil.copy2(data_dir/'categorical_preprocessor.joblib', out/'categorical_preprocessor.joblib')
    X_base, y_base = load_split(data_dir, 'train', representation=args.representation)
    aug_y = np.empty(0, dtype=np.int32)
    X_train = X_base
    y_train = np.r_[y_base, aug_y]
    X_val, y_val = load_split(data_dir, 'validation', representation=args.representation)
    say(f'{args.representation}: train={X_train.shape}, validation={X_val.shape}; classes={len(CLASSES)}; data loaded from prepared cache')
    id_path = data_dir / 'ids_validation.npy'
    val_source_ids = np.load(id_path, allow_pickle=False) if id_path.exists() else None
    for X,y in ((X_train,y_train),(X_val,y_val)):
        if not np.isfinite(X.data if sparse.issparse(X) else X).all() or set(np.unique(y)) != set(range(len(CLASSES))):
            raise ValueError('Invalid features/classes')
    # Early stopping and candidate selection use disjoint halves of validation.
    stop_ids, select_ids = train_test_split(np.arange(len(y_val)), test_size=0.5,
                                           stratify=y_val, random_state=args.seed)
    np.savez(out / 'validation_subsets.npz', early_stop=stop_ids, selection=select_ids)
    device = run_identity['training_device']
    names = ['xgb','rf'] if args.models == 'both' else [args.models]
    best, trials = {}, []
    for name in names:
        for i,power in enumerate(args.weight_powers):
            trial = out / f'{name}_trial_{i}'; trial.mkdir(exist_ok=True)
            filename = 'rf.joblib' if name == 'rf' else 'xgb.ubj'
            metrics_path = trial / f'{name}_validation_selection_metrics.json'
            if args.resume and (trial/'trial.json').is_file() and metrics_path.is_file() and (trial/filename).is_file():
                say(f'Resume completed trial: {trial.name}')
                metrics = json.loads(metrics_path.read_text())
                score = objective(metrics, args)
                trials.append({'model':name,'trial':i,'score':list(score),'metrics':metrics})
                if name not in best or score > best[name]['score']:
                    best[name] = {'score':score,'trial':trial,'metrics':metrics}
                    shutil.copy2(trial/filename, out/filename)
                continue
            w,cw = training_weights(y_base, aug_y, power, args.weight_cap, args.class_multipliers)
            say(f'Start {name}_trial_{i}; weight power={power}; device={device if name == "xgb" else "cpu"}')
            start = time.perf_counter()
            if name == 'xgb':
                model = XGBClassifier(objective='multi:softprob', num_class=len(CLASSES),
                    n_estimators=args.xgb_rounds, max_depth=args.xgb_depth + i % 3,
                    learning_rate=args.learning_rate, min_child_weight=2+i,
                    subsample=0.9, colsample_bytree=0.9, reg_lambda=3+i, reg_alpha=0.1,
                    max_bin=args.max_bin, tree_method='hist', device=device,
                    eval_metric='mlogloss', early_stopping_rounds=args.early_stopping,
                    n_jobs=args.jobs, random_state=args.seed)
                model.fit(X_train, y_train, sample_weight=w,
                          eval_set=[(X_val[stop_ids], y_val[stop_ids])],
                          sample_weight_eval_set=[np.asarray(cw, dtype=np.float32)[y_val[stop_ids]]], verbose=50)
                model.save_model(trial / 'xgb.ubj')
                save_json(trial / 'learning_curve.json', model.evals_result())
            else:
                model = RandomForestClassifier(n_estimators=args.rf_trees, max_depth=args.rf_depth,
                    min_samples_leaf=(2,3,5)[i%3], max_features='sqrt',
                    n_jobs=args.jobs, random_state=args.seed, verbose=1)
                model.fit(X_train, y_train, sample_weight=w)
                joblib.dump(model, trial / 'rf.joblib', compress=3)
            metrics = evaluate(model, name, X_val[select_ids], y_val[select_ids], 'validation_selection', trial,
                               val_source_ids[select_ids] if val_source_ids is not None else None)
            score = objective(metrics, args)
            save_json(trial / 'trial.json', {'weight_power':power, 'class_weights':cw,
                'fit_and_evaluate_seconds':time.perf_counter()-start, 'quality_targets_met':bool(score[0]),
                'model_parameters':{k:(str(v) if isinstance(v,float) and not np.isfinite(v) else v)
                                    for k,v in model.get_params().items()},
                'best_iteration':int(model.best_iteration) if name=='xgb' else None})
            trials.append({'model':name,'trial':i,'score':list(score),'metrics':metrics})
            if name not in best or score > best[name]['score']:
                best[name] = {'score':score,'trial':trial,'metrics':metrics}
                filename = 'rf.joblib' if name=='rf' else 'xgb.ubj'
                shutil.copy2(trial / filename, out / filename)
            del model,w; gc.collect()
    winner = max(best, key=lambda n: best[n]['score'])
    save_json(out / 'search_results.json', trials)
    save_json(out / 'selection.json', {'selected_model':winner,
        'criterion':'quality_constraints_then_attack_type_macro_f2',
        'quality_targets_met':bool(best[winner]['score'][0]),
        'targets':{'max_normal_fpr':args.max_normal_fpr,'min_attack_precision':args.min_precision,'min_attack_recall':args.min_recall},
        'test_used_for_selection':False,'validation_subset':'selection half only',
        'best_trial_by_model':{n:str(b['trial'].name) for n,b in best.items()}})
    save_json(out / 'model_schema.json', {'feature_version':FEATURE_VERSION,'feature_columns':info['features'],
        'classes':CLASSES,'helper_sha256':helper_hashes(),'environment':env_versions(),
        'representation':args.representation,'text_info':text_info,'categorical_info':categorical_info,
        'input_blocks':(['text_tfidf'] if args.representation == 'text' else
                        ['numeric'] + (['categorical_onehot'] if categorical_info else []) +
                        (['text_tfidf'] if args.representation == 'hybrid' else [])),
        'target_encoding':'integer multiclass; one-hot target arrays are not input features',
        'input_features':int(X_train.shape[1]),
        'models_trained':names,'data_files_sha256':identity})
    say(f'Selected {winner}; quality targets met={best[winner]["score"][0]}. Test remains unopened.')
    if not best[winner]['score'][0]:
        say('WARNING: no candidate met all quality targets; saved for review, not declared deployment-ready.')


if __name__ == '__main__':
    main()


