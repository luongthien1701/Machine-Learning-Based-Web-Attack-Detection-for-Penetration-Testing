"""Predict a pasted HTTP request using the selected numeric/text/hybrid run."""
import argparse
import json
from pathlib import Path
import importlib.metadata

import joblib
import numpy as np
from scipy import sparse
from xgboost import XGBClassifier

from features import FEATURE_COLUMNS, extract_features, helper_hashes
from text_pipeline import text_document
from prepare_text import sha
from categorical_pipeline import categorical_values, load_encoder
from class_policy import MODEL_NAME


def predict(raw,run,jobs=2):
    schema=json.loads((run/'model_schema.json').read_text())
    selection=json.loads((run/'selection.json').read_text())
    assert schema['helper_sha256']==helper_hashes(),'Numeric helper mismatch'
    mode=schema['representation']
    features,_=extract_features(raw)
    numeric=np.asarray([[features[c] for c in schema['feature_columns']]],dtype=np.float32)
    X=sparse.csr_matrix(numeric)
    if schema.get('categorical_info') and mode != 'text':
        encoder=load_encoder(run,schema['categorical_info'])
        categorical=encoder.transform([categorical_values(raw)])
        X=sparse.hstack([X,categorical],format='csr',dtype=np.float32)
    if mode!='numeric':
        info=schema['text_info']
        assert info['helper_sha256']==sha(Path(__file__).with_name('text_pipeline.py')),'Text helper mismatch'
        assert info['environment']['sklearn']==importlib.metadata.version('scikit-learn'),'Install preparation sklearn version'
        assert info['preprocessor_sha256']==sha(run/'text_preprocessor.joblib'),'Wrong text vectorizer'
        vectorizer=joblib.load(run/'text_preprocessor.joblib')
        text=vectorizer.transform([text_document(raw)])
        X=text if mode=='text' else sparse.hstack([X,text],format='csr',dtype=np.float32)
    name=selection['selected_model']
    if name=='rf':
        assert schema['environment']['scikit-learn']==importlib.metadata.version('scikit-learn'),'RF sklearn version mismatch'
        model=joblib.load(run/'rf.joblib');model.set_params(n_jobs=jobs)
    else:
        model=XGBClassifier();model.load_model(run/'xgb.ubj');model.set_params(device='cpu',n_jobs=jobs)
    assert model.n_features_in_==X.shape[1]==schema['input_features']
    scores=model.predict_proba(X)[0];order=np.argsort(-scores)
    if not selection['quality_targets_met']:print('WARNING: validation quality targets were not met.')
    print(mode,name,'->',schema['classes'][int(order[0])])
    for i in order: print(f"{schema['classes'][int(i)]:24s} {float(scores[i]):.2%}")
    return dict(zip(schema['classes'],map(float,scores)))


def main():
    base=Path(__file__).resolve().parent
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir',type=Path)
    group=ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--request-file',type=Path)
    group.add_argument('--paste',action='store_true')
    args=ap.parse_args()
    run=args.run_dir
    if run is None:
        run=base/MODEL_NAME
    if args.request_file:raw=args.request_file.read_text(encoding='utf-8-sig')
    else:
        print('Paste HTTP request; finish with END_REQUEST on its own line.')
        lines=[]
        while True:
            try: line=input()
            except EOFError:break
            if line=='END_REQUEST':break
            lines.append(line)
        raw='\n'.join(lines)+'\n'
    predict(raw,run)
    print('Model probabilities are not calibrated accuracy; no request was sent.')


if __name__=='__main__':main()
