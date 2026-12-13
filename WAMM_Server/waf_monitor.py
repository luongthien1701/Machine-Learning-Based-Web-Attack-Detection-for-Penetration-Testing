"""WAMM Real-Time Reverse Proxy + Attack Alert Dashboard (port 8081).

Forwards HTTP traffic to a target web app (WAMM Web Lab on 8080),
scores each request with the trained WAMM model, logs alerts to SQLite/JSONL,
and serves a live monitoring dashboard on port 8081.

Example:
  python waf_monitor.py --target http://127.0.0.1:8080 --proxy-port 8088 --dashboard-port 8081
"""
from __future__ import annotations

from contextlib import contextmanager
import argparse
import http.client
import html
import json
import sqlite3
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from xgboost import XGBClassifier

from features import FEATURE_COLUMNS, FEATURE_VERSION, extract_features, helper_hashes

STATIC_EXTENSIONS = (
    '.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
    '.woff', '.woff2', '.ttf', '.map', '.webp',
)


@contextmanager
def database(path):
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


class AlertStore:
    def __init__(self, db_path: Path, jsonl_path: Path):
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        with database(self.db_path) as conn:
            conn.execute(
                '''CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    client_ip TEXT,
                    method TEXT,
                    target TEXT,
                    predicted_class TEXT,
                    confidence REAL,
                    action TEXT,
                    probabilities TEXT,
                    raw_request TEXT
                )'''
            )

    def add(self, event: dict):
        with self.lock:
            with database(self.db_path) as conn:
                conn.execute(
                    '''INSERT INTO events
                    (timestamp, client_ip, method, target, predicted_class, confidence, action, probabilities, raw_request)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        event['timestamp'], event['client_ip'], event['method'],
                        event['target'], event['predicted_class'], event['confidence'],
                        event['action'], json.dumps(event['probabilities']),
                        event['raw_request'],
                    ),
                )
            with self.jsonl_path.open('a', encoding='utf-8') as f:
                f.write(json.dumps(event, ensure_ascii=False) + '\n')

    def snapshot(self, limit=150):
        with self.lock:
            with database(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM events WHERE action IN ('ALLOW','ALERT','BLOCKED') ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
                attack_rows = conn.execute(
                    "SELECT * FROM events WHERE action IN ('ALERT','BLOCKED') ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
                counts = dict(
                    conn.execute("SELECT predicted_class, COUNT(*) FROM events WHERE action IN ('ALERT','BLOCKED') GROUP BY predicted_class").fetchall()
                )
                total = conn.execute("SELECT COUNT(*) FROM events WHERE action IN ('ALLOW','ALERT','BLOCKED')").fetchone()[0]
        attacks = sum(counts.values())
        normal = total - attacks

        def to_dict(r):
            return {
                'id': r['id'],
                'timestamp': r['timestamp'],
                'client_ip': r['client_ip'],
                'method': r['method'],
                'target': r['target'],
                'predicted_class': r['predicted_class'],
                'confidence': r['confidence'],
                'action': r['action'],
                'probabilities': json.loads(r['probabilities']),
                'raw_request': r['raw_request'],
            }

        return {
            'stats': {
                'total': total,
                'normal': normal,
                'attacks': attacks,
                'by_class': counts,
            },
            'events': [to_dict(r) for r in rows],
            'attack_events': [to_dict(r) for r in attack_rows],
        }

    def clear(self):
        with self.lock:
            with database(self.db_path) as conn:
                conn.execute('DELETE FROM events')
                conn.execute("DELETE FROM sqlite_sequence WHERE name='events'")
            if self.jsonl_path.exists():
                self.jsonl_path.write_text('', encoding='utf-8')


from detector import WammDetector


def make_proxy_handler(detector: WammDetector, store: AlertStore, target_url: str, mode: str, threshold: float, skip_static: bool):
    parsed_target = urlsplit(target_url)
    target_host = parsed_target.hostname or '127.0.0.1'
    target_port = parsed_target.port or (443 if parsed_target.scheme == 'https' else 80)

    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, format, *args):
            pass  # Suppress default noisy stderr HTTP access logs

        def _prediction_headers(self, event):
            if event is not None:
                self.send_header('X-WAMM-Class', event['predicted_class'])
                self.send_header('X-WAMM-Confidence', str(event['confidence']))
                self.send_header('X-WAMM-Action', event['action'])
                self.send_header('X-WAMM-Probabilities', json.dumps(event['probabilities']))
            self.send_header('X-WAMM-Mode', mode)
            self.send_header('X-WAMM-Threshold', str(threshold))

        def _handle(self):
            if self.command == 'GET' and urlsplit(self.path).path == '/__wamm/demo':
                payload = Path(__file__).with_name('demo.html').read_bytes()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(payload)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Connection', 'close')
                self.close_connection = True
                self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'")
                self.end_headers()
                self.wfile.write(payload)
                return
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get('Transfer-Encoding') or len(lengths) > 1:
                self.close_connection = True
                self.send_error(400, 'Unsupported or ambiguous request framing')
                return
            try:
                length = int(lengths[0]) if lengths else 0
                if not 0 <= length <= 2 * 1024 * 1024:
                    raise ValueError()
            except ValueError:
                self.close_connection = True
                self.send_error(400, 'Invalid Content-Length or body exceeds 2 MiB')
                return
            body_bytes = self.rfile.read(length) if length > 0 else b''
            body_text = body_bytes.decode('utf-8', errors='replace')
            header_lines = '\r\n'.join(f'{k}: {v}' for k, v in self.headers.items())
            raw_http = f'{self.command} {self.path} {self.request_version}\r\n{header_lines}\r\n\r\n{body_text}'

            path_only = self.path.split('?', 1)[0].lower()
            is_static = skip_static and (
                path_only.startswith('/socket.io/')
                or (self.command == 'GET' and '?' not in self.path and path_only.endswith(STATIC_EXTENSIONS))
            )

            blocked = False
            event = None
            if not is_static:
                try:
                    res = detector.score(raw_http)
                except Exception as exc:
                    res = {'predicted_class': 'Unknown', 'confidence': 0.0, 'probabilities': {}}
                    print(f'Prediction error; request allowed: {exc}', flush=True)
                is_attack = res['predicted_class'] in detector.classes and res['predicted_class'] != 'Normal'
                confident = res['confidence'] > threshold
                alert = is_attack and confident
                action = 'BLOCKED' if alert and mode == 'block' else 'ALERT' if alert else 'ALLOW'
                event = {
                    'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'client_ip': self.client_address[0],
                    'method': self.command,
                    'target': self.path,
                    'predicted_class': res['predicted_class'],
                    'confidence': res['confidence'],
                    'action': action,
                    'probabilities': res['probabilities'],
                    'raw_request': raw_http[:4000],
                }
                store.add(event)
                if alert:
                    print(
                        f"[{event['timestamp']}] [{action}] {event['predicted_class']} "
                        f"({event['confidence']:.1%}) | {self.client_address[0]} -> {self.command} {self.path}",
                        flush=True,
                    )
                if action == 'BLOCKED':
                    blocked = True

            if blocked:
                browser = 'text/html' in self.headers.get('Accept', '')
                if browser:
                    payload = (f'<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
                               f'<title>WAMM đã chặn request</title><body style="font:17px/1.7 system-ui;background:#f6f8fa;color:#172c27;padding:35px">'
                               f'<main style="max-width:740px;margin:40px auto;padding:35px;background:white;border:1px solid #c5d2cd;border-radius:10px">'
                               f'<p>WAMM · BLOCK</p><h1>Request đã bị chặn</h1><p>Nhãn dự đoán: <strong>{html.escape(event["predicted_class"])}</strong></p>'
                               f'<p>Điểm: <strong>{event["confidence"]:.2%}</strong> · Ngưỡng: trên {threshold:.0%}</p>'
                               f'<p>HTTP 403. Request này không được chuyển tiếp tới ứng dụng.</p>'
                               f'<p><a href="/">Về trang tổng quan</a> · <a href="javascript:history.back()">Quay lại form</a></p></main></body></html>').encode('utf8')
                else:
                    payload = json.dumps({
                        'error': 'Blocked by WAMM AI WAF',
                        'predicted_class': event['predicted_class'],
                        'confidence': round(event['confidence'], 4),
                    }).encode('utf-8')
                self.send_response(403)
                self.send_header('Content-Type', 'text/html; charset=utf-8' if browser else 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(payload)))
                self.send_header('Connection', 'close')
                self._prediction_headers(event)
                self.end_headers()
                self.wfile.write(payload)
                return

            try:
                conn_cls = http.client.HTTPSConnection if parsed_target.scheme == 'https' else http.client.HTTPConnection
                conn = conn_cls(target_host, target_port, timeout=15)
                fwd_headers = {
                    k: v for k, v in self.headers.items()
                    if k.lower() not in ('proxy-connection', 'connection', 'keep-alive')
                }
                fwd_headers['Host'] = f'{target_host}:{target_port}'
                fwd_headers['Connection'] = 'close'
                conn.request(self.command, self.path, body=body_bytes if body_bytes else None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                if (event is not None and resp.getheader('X-WAMM-Lab') == '1'
                        and 'text/html' in (resp.getheader('Content-Type') or '')
                        and not resp.getheader('Content-Encoding')):
                    banner=(f'<aside id="wamm-verdict" style="padding:12px 22px;background:#edf6f1;color:#174b3c;border-bottom:1px solid #becfc7;font:14px/1.6 system-ui">'
                            f'<strong>WAMM {html.escape(mode.upper())}</strong> · {html.escape(event["predicted_class"])} · '
                            f'{event["confidence"]:.2%} · <strong>{event["action"]}</strong> · Ngưỡng trên {threshold:.0%}</aside>').encode('utf8')
                    if b'<body>' in resp_body:resp_body=resp_body.replace(b'<body>',b'<body>'+banner,1)
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() in ('transfer-encoding', 'connection', 'content-length') or k.lower().startswith('x-wamm-'):
                        continue
                    self.send_header(k, v)
                self.send_header('Content-Length', str(len(resp_body)))
                self.send_header('Connection', 'close')
                self._prediction_headers(event)
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(resp_body)
                conn.close()
            except Exception as exc:
                msg = f'Upstream target ({target_url}) unreachable: {exc}'.encode('utf-8')
                self.send_response(502)
                self.send_header('Content-Type', 'text/plain; charset=utf-8')
                self.send_header('Content-Length', str(len(msg)))
                self._prediction_headers(event)
                self.end_headers()
                self.wfile.write(msg)

        def do_GET(self): self._handle()
        def do_POST(self): self._handle()
        def do_PUT(self): self._handle()
        def do_PATCH(self): self._handle()
        def do_DELETE(self): self._handle()
        def do_OPTIONS(self): self._handle()
        def do_HEAD(self): self._handle()

    return ProxyHandler


def make_dashboard_handler(store: AlertStore, html_bytes: bytes, config_info: dict):
    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path == '/' or self.path.startswith('/index.html'):
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if self.path == '/api/dashboard':
                payload = store.snapshot()
                payload['config'] = config_info
                data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(404)

        def do_POST(self):
            if self.path == '/api/clear':
                store.clear()
                data = b'{"status":"cleared"}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(404)

    return DashboardHandler


def main():
    base = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run-dir', type=Path, default=base / 'model_output')
    ap.add_argument('--model', choices=('selected', 'xgb', 'rf'), default='selected')
    ap.add_argument('--target', default='http://127.0.0.1:8080', help='Upstream web app URL (WAMM Web Lab)')
    ap.add_argument('--proxy-port', type=int, default=8088, help='Port where users access the protected web app')
    ap.add_argument('--dashboard-port', type=int, default=8081, help='Port for the real-time attack monitor UI')
    ap.add_argument('--mode', choices=('monitor', 'block'), default='monitor', help='monitor=alert only, block=HTTP 403')
    ap.add_argument('--threshold', type=float, default=0.80, help='Minimum attack probability to alert/block')
    ap.add_argument('--log-all-static', action='store_true', help='Also score static assets (.js/.css/.png)')
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--log-dir', type=Path, default=base / 'logs', help='Separate log directory for this experiment')
    args = ap.parse_args()
    if not 0 <= args.threshold <= 1:
        ap.error('threshold must be between 0 and 1')
    target = urlsplit(args.target)
    if target.scheme not in ('http', 'https') or not target.hostname or target.path not in ('', '/') or target.query:
        ap.error('target must be an HTTP(S) origin without path or query')

    detector = WammDetector(args.run_dir.resolve(), args.model)
    store = AlertStore(args.log_dir / 'alerts.db', args.log_dir / 'alerts.jsonl')
    html_bytes = (base / 'dashboard.html').read_bytes()

    config_info = {
        'proxy_url': f'http://127.0.0.1:{args.proxy_port}',
        'demo_url': f'http://127.0.0.1:{args.proxy_port}/__wamm/demo',
        'target_url': args.target,
        'dashboard_url': f'http://127.0.0.1:{args.dashboard_port}',
        'mode': args.mode,
        'model': detector.model_name,
        'classes': detector.classes,
        'representation': detector.mode,
        'quality_targets_met': detector.quality_targets_met,
    }

    proxy_srv = ThreadingHTTPServer(
        (args.host, args.proxy_port),
        make_proxy_handler(detector, store, args.target, args.mode, args.threshold, not args.log_all_static),
    )
    dash_srv = ThreadingHTTPServer(
        (args.host, args.dashboard_port),
        make_dashboard_handler(store, html_bytes, config_info),
    )

    print('=' * 64)
    print(f'WAMM Proxy (Protected Web): http://127.0.0.1:{args.proxy_port}  -->  {args.target}')
    print(f'WAMM Monitor Dashboard    : http://127.0.0.1:{args.dashboard_port}')
    print(f'Mode: {args.mode.upper()} | Model: {detector.model_name.upper()} | Threshold: {args.threshold:.0%}')
    print(f'Logs: {args.log_dir / "alerts.db"} & alerts.jsonl')
    print('=' * 64, flush=True)

    t = threading.Thread(target=dash_srv.serve_forever, daemon=True)
    t.start()
    try:
        proxy_srv.serve_forever()
    except KeyboardInterrupt:
        print('\nStopping servers...')
        pass
    finally:
        proxy_srv.server_close()
        dash_srv.shutdown()
        dash_srv.server_close()


if __name__ == '__main__':
    main()
