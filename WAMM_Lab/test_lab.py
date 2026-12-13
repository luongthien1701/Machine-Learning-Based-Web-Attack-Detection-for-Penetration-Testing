"""Verify real effects of the four exercises with disposable local data."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode
from urllib.request import urlopen, Request
from urllib.error import HTTPError

from server import LabState, make_handler


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.state = LabState(Path(cls.tmp.name))
        cls.http = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(cls.state))
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.http.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        cls.thread.join()
        cls.tmp.cleanup()

    def get(self, path, **params):
        with urlopen(self.base + path + '?' + urlencode(params), timeout=15) as response:
            return response.read().decode('utf-8')

    def test_sql_search_and_login(self):
        self.assertNotIn('BẢN NHÁP NỘI BỘ', self.get('/products'))
        self.assertIn('BẢN NHÁP NỘI BỘ', self.get('/products', search="' OR 1=1-- "))
        request = Request(self.base + '/login', data=urlencode(dict(username="' OR 1=1-- ", password='wrong')).encode())
        with urlopen(request) as response:
            self.assertIn('LabSession=', response.headers['Set-Cookie'])
            self.assertIn('admin', response.read().decode())

    def test_xss_reflection(self):
        payload = "<script>alert('WAMM_XSS')</script>"
        self.assertIn('class="preview">' + payload, self.get('/support', message=payload))

    def test_traversal_and_boundary(self):
        self.assertIn('WAMM_LAB_PRIVATE_DOCUMENT', self.get('/documents/view', file='../private/internal-note.txt'))
        with self.assertRaises(HTTPError) as error:
            self.get('/documents/view', file='../../../outside.txt')
        self.assertEqual(error.exception.code, 403)
        error.exception.close()

    def test_command_execution_and_boundary(self):
        page = self.get('/tools', host='127.0.0.1; echo WAMM_LAB')
        self.assertRegex(page, r'id="command-output">[^<]*WAMM_LAB')
        self.assertNotIn('id="command-output"', self.get('/tools', host='127.0.0.1; invalid-command'))


if __name__ == '__main__':
    unittest.main()
