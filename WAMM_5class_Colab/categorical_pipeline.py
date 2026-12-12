"""Train-only HTTP one-hot encoding, shared by preparation and inference."""
from pathlib import Path
import importlib.metadata
import json

import joblib
import numpy as np
from sklearn.preprocessing import OneHotEncoder

from features import FEATURE_COLUMNS, METHODS
from http_tabular_features import parse_request
from prepare_text import sha

VERSION = 'http_categorical_onehot_v1'
FIELDS = ['method', 'media_group', 'protocol']
# These 14 legacy indicator columns are replaced, not duplicated, by the encoder.
REPLACED_FEATURES = ['method_' + m.lower() for m in METHODS] + [
    'method_other', 'is_form_body', 'is_json_body', 'is_multipart_body', 'is_xml_body']
NUMERIC_COLUMNS = [c for c in FEATURE_COLUMNS if c not in REPLACED_FEATURES]


def categorical_values(raw):
    parsed = parse_request(raw)
    return [parsed['method'] if parsed['method'] in METHODS else 'OTHER',
            parsed['media_group'], parsed['protocol'].upper()]


def fit_encoder(train_values):
    return OneHotEncoder(handle_unknown='ignore', sparse_output=True,
                         dtype=np.float32).fit(train_values)


def load_encoder(directory, info=None):
    if info is None:
        info = json.loads((directory / 'categorical_info.json').read_text(encoding='utf-8'))
    if (info['version'] != VERSION or info['fields'] != FIELDS
            or info['helper_sha256'] != sha(Path(__file__))):
        raise ValueError('Categorical policy changed; rebuild cache')
    if info['environment']['sklearn'] != importlib.metadata.version('scikit-learn'):
        raise ValueError('Install the sklearn version used to prepare the categorical encoder')
    if info['preprocessor_sha256'] != sha(directory / 'categorical_preprocessor.joblib'):
        raise ValueError('Categorical preprocessor hash mismatch')
    encoder = joblib.load(directory / 'categorical_preprocessor.joblib')
    if encoder.get_feature_names_out(FIELDS).tolist() != info['features']:
        raise ValueError('Categorical feature order mismatch')
    return encoder
