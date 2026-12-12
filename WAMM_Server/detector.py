"""Load the five-class hybrid pipeline once and reuse it for HTTP scoring."""
import json
import threading
from pathlib import Path
from importlib.metadata import version

import joblib
import numpy as np
from scipy import sparse
from xgboost import XGBClassifier

from class_policy import CLASSES
from features import FEATURE_VERSION, extract_features, helper_hashes
from categorical_pipeline import NUMERIC_COLUMNS, categorical_values, load_encoder
from prepare_text import sha
from text_pipeline import text_document


class WammDetector:
    def __init__(self, run_dir, model_name='selected'):
        run_dir = Path(run_dir)
        schema = json.loads((run_dir/'model_schema.json').read_text(encoding='utf8'))
        selection = json.loads((run_dir/'selection.json').read_text(encoding='utf8'))
        if (schema['classes'] != CLASSES or schema['feature_version'] != FEATURE_VERSION
                or schema['helper_sha256'] != helper_hashes()
                or schema['feature_columns'] != NUMERIC_COLUMNS
                or schema['representation'] != 'hybrid'):
            raise ValueError('Expected a compatible five-class hybrid model and original helper files')
        self.classes = schema['classes']
        self.mode = schema['representation']
        self.quality_targets_met = selection['quality_targets_met']
        self.encoder = load_encoder(run_dir, schema['categorical_info'])
        text = schema['text_info']
        if (text['helper_sha256'] != sha(Path(__file__).with_name('text_pipeline.py'))
                or text['preprocessor_sha256'] != sha(run_dir/'text_preprocessor.joblib')
                or text['environment']['sklearn'] != version('scikit-learn')):
            raise ValueError('Text preprocessor, policy or sklearn version mismatch')
        self.vectorizer = joblib.load(run_dir/'text_preprocessor.joblib')
        self.model_name = selection['selected_model'] if model_name == 'selected' else model_name
        if self.model_name == 'rf':
            if schema['environment']['scikit-learn'] != version('scikit-learn'):
                raise ValueError('RF sklearn version mismatch')
            self.model = joblib.load(run_dir/'rf.joblib')
            self.model.set_params(n_jobs=2)
        elif self.model_name == 'xgb':
            self.model = XGBClassifier()
            self.model.load_model(run_dir/'xgb.ubj')
            self.model.set_params(device='cpu', n_jobs=2)
        else:
            raise ValueError('Unsupported model')
        self.input_features = schema['input_features']
        if self.model.n_features_in_ != self.input_features or not np.array_equal(self.model.classes_, np.arange(5)):
            raise ValueError('Model dimensions or class order mismatch')
        self.lock = threading.Lock()
        if not self.quality_targets_met:
            print('Validation quality targets were not all met. Review results before blocking traffic.', flush=True)

    def transform(self, raw):
        values, _ = extract_features(raw)
        numeric = sparse.csr_matrix([[values[c] for c in NUMERIC_COLUMNS]], dtype=np.float32)
        X = sparse.hstack([numeric, self.encoder.transform([categorical_values(raw)]),
                           self.vectorizer.transform([text_document(raw)])], format='csr', dtype=np.float32)
        if X.shape != (1, self.input_features) or not np.isfinite(X.data).all():
            raise ValueError('Invalid inference features')
        return X

    def score(self, raw):
        with self.lock:
            probs = self.model.predict_proba(self.transform(raw))[0]
        index = int(np.argmax(probs))
        return {'predicted_class': self.classes[index], 'confidence': float(probs[index]),
                'probabilities': dict(zip(self.classes, map(float, probs)))}
