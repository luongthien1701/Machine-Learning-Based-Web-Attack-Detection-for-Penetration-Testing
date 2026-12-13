"""Exercise the demo in a real headless browser against the saved model."""
import json
import tempfile
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from playwright.sync_api import sync_playwright

from detector import WammDetector
from waf_monitor import AlertStore, make_proxy_handler


def main():
    detector = WammDetector(Path(__file__).with_name('model_output'))
    forwarded = []

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            forwarded.append(self.path)
            payload = json.dumps({'upstream': True, 'path': self.path}).encode()
            self.send_response(200)
            self.send_header('X-WAMM-Class', 'Spoofed')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=r'C:\Program Files\Google\Chrome\Application\chrome.exe', headless=True)
            try:
                for mode in ('monitor', 'block'):
                    store = AlertStore(Path(tmp)/(mode+'.db'), Path(tmp)/(mode+'.jsonl'))
                    proxy = ThreadingHTTPServer(('127.0.0.1', 0), make_proxy_handler(
                        detector, store, f'http://127.0.0.1:{upstream.server_port}', mode, .8, False))
                    threading.Thread(target=proxy.serve_forever, daemon=True).start()
                    page = browser.new_page()
                    alerts = []
                    page.on('dialog', lambda dialog: (alerts.append(dialog.message), dialog.dismiss()))
                    try:
                        page.goto(f'http://127.0.0.1:{proxy.server_port}/__wamm/demo')
                        assert store.snapshot()['stats']['total'] == 0
                        page.get_by_role('button', name='XSS', exact=True).click()
                        before = sum(path.startswith('/support?') for path in forwarded)
                        page.locator('#send').click()
                        page.locator('#result').wait_for(state='visible')
                        assert page.locator('#label').inner_text() == 'XSS'
                        score = float(page.locator('#score').inner_text().rstrip('%'))
                        assert score > 80
                        assert page.locator('#action').inner_text() == ('ALERT' if mode == 'monitor' else 'BLOCKED')
                        assert page.locator('#http').inner_text().startswith('200' if mode == 'monitor' else '403')
                        assert sum(path.startswith('/support?') for path in forwarded) == before + (mode == 'monitor')
                        assert not alerts, 'Payload must never execute in the demo'
                        assert 'iframe' in page.locator('#payload').input_value()
                        assert len(page.locator('#probabilities tr').all()) == 5
                        page.get_by_role('button', name='Normal', exact=True).click()
                        page.locator('#send').click()
                        page.locator('#result').wait_for(state='visible')
                        assert page.locator('#label').inner_text() == 'Normal'
                        assert page.locator('#action').inner_text() == 'ALLOW'
                        assert page.locator('#http').inner_text().startswith('200')
                        print(mode, 'PASS: browser form, genuine HTTP request, model, threshold, status, safe display')
                    finally:
                        page.close()
                        proxy.shutdown()
                        proxy.server_close()
            finally:
                browser.close()
    finally:
        upstream.shutdown()
        upstream.server_close()


if __name__ == '__main__': main()
