"""Offline model parity and local HTTP integration checks, using temporary fixtures."""
import json
from pathlib import Path
import tempfile
import threading
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import shutil
import joblib
import numpy as np
from scipy import sparse
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from detector import WammDetector
from waf_monitor import AlertStore, make_proxy_handler, make_dashboard_handler
from features import extract_features, helper_hashes, FEATURE_VERSION
from categorical_pipeline import NUMERIC_COLUMNS
from class_policy import CLASSES


def main():
    base = Path(__file__).resolve().parent
    data = base.parent/'WAMM_5class_Colab/dataset_five_class_onehot_20261212'
    with tempfile.TemporaryDirectory() as tmp:
        run = Path(tmp)
        for f in ('text_preprocessor.joblib', 'categorical_preprocessor.joblib'):
            shutil.copy2(data/f, run/f)
        y0 = np.load(data/'y_train.npy')
        indices = np.concatenate([np.flatnonzero(y0 == c)[:5] for c in range(5)])
        X = sparse.hstack([sparse.csr_matrix(np.load(data/'X_train.npy', mmap_mode='r')[indices]),
                           sparse.load_npz(data/'categorical_train.npz')[indices],
                           sparse.load_npz(data/'text_train.npz')[indices]], format='csr')
        schema = dict(classes=CLASSES, feature_version=FEATURE_VERSION, helper_sha256=helper_hashes(),
                      feature_columns=NUMERIC_COLUMNS, representation='hybrid', input_features=X.shape[1],
                      categorical_info=json.loads((data/'categorical_info.json').read_text()),
                      text_info=json.loads((data/'text_info.json').read_text()),
                      environment={'scikit-learn': __import__('sklearn').__version__})
        (run/'model_schema.json').write_text(json.dumps(schema))
        (run/'selection.json').write_text(json.dumps(dict(selected_model='rf', quality_targets_met=False)))
        rf = RandomForestClassifier(n_estimators=3, random_state=42).fit(X, y0[indices])
        joblib.dump(rf, run/'rf.joblib')
        xgb = XGBClassifier(n_estimators=3, max_depth=2, n_jobs=1).fit(X, y0[indices])
        xgb.save_model(run/'xgb.ubj')
        raw = 'GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n'
        for name, model in [('rf', rf), ('xgb', xgb)]:
            detector = WammDetector(run, name)
            scores = detector.score(raw)
            np.testing.assert_allclose(list(scores['probabilities'].values()), model.predict_proba(detector.transform(raw))[0])
            assert detector.transform(raw).shape == (1, 12281)
        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')
        class Stub:
            classes = CLASSES
            def score(self, raw):
                if 'error' in raw: raise ValueError('test parser review')
                return dict(predicted_class='SQL Injection', confidence=.4 if 'low' in raw else .99,
                            probabilities={c: .99 if c == 'SQL Injection' else .0025 for c in CLASSES})
        store = AlertStore(run/'events.db', run/'events.jsonl')
        upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        target = f'http://127.0.0.1:{upstream.server_port}'
        proxy = ThreadingHTTPServer(('127.0.0.1', 0), make_proxy_handler(Stub(), store, target, 'block', .8, False))
        dash = ThreadingHTTPServer(('127.0.0.1', 0), make_dashboard_handler(store, b'hello', {}))
        servers = [upstream, proxy, dash]
        for server in servers: threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for path, status, action, label in [('/attack',403,'BLOCKED','SQL Injection'),
                                               ('/low',200,'REVIEW','SQL Injection'),
                                               ('/error',200,'REVIEW','REVIEW')]:
                conn = http.client.HTTPConnection('127.0.0.1', proxy.server_port, timeout=5)
                conn.request('GET',path)
                res = conn.getresponse()
                assert res.status == status
                res.read(); conn.close()
                event = store.snapshot()['events'][0]
                assert (event['action'],event['predicted_class']) == (action,label)
            conn = http.client.HTTPConnection('127.0.0.1',dash.server_port,timeout=5)
            conn.request('GET','/api/dashboard')
            assert json.loads(conn.getresponse().read())['stats']['total'] == 3
            conn.close()
        finally:
            for server in servers: server.shutdown(); server.server_close()
        print('PASS: RF/XGB saved pipeline parity, five classes, local proxy forwarding/block/review and dashboard API')


if __name__ == '__main__': main()
