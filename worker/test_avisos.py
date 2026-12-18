import json
import sqlite3
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
from pathlib import Path
from avisos import run, history, validate_url
from whatsapp import WhatsApp


class Demo(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/api/internal/questions':
            if self.headers.get('Authorization') != 'Bearer ' + 'x'*40:
                return self.send_error(401)
            result = {'questions': self.server.questions, 'failed': []}
        elif self.path == '/send':
            self.server.calls.append((data, self.headers.get('Idempotency-Key'), self.headers.get('Authorization')))
            result = {'success': self.server.success}
        else:
            return self.send_error(404)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())


class TestWorker(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/'test.db'
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Demo)
        self.server.calls = []
        self.server.success = True
        self.server.questions = [
            dict(sellerId=i, questionId=1, itemId='MLA123', telefono='54111111111'+str(i), text='¿Stock?')
            for i in (1, 1, 2)]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        base = 'http://127.0.0.1:' + str(self.server.server_port)
        self.cfg = dict(APP_URL=base, WORKER_API_KEY='x'*40, WHATSAPP_URL=base+'/send')

    def execute(self, mode):
        db = history(self.path)
        try:
            with patch("meli_directo.questions", return_value={"questions": self.server.questions, "failed": []}):
                return run(self.cfg, db, mode)
        finally:
            db.close()

    def test_send_once(self):
        self.assertEqual(self.execute('probar'), 0)
        self.assertFalse(self.server.calls)
        for i in range(2):
            self.assertEqual(self.execute('enviar'), 0)
        self.assertEqual(len(self.server.calls), 2)
        for i, (body, event, auth) in enumerate(self.server.calls, 1):
            self.assertEqual(body['numero'], '54111111111'+str(i))
            self.assertIn('¿Stock?', body['mensaje'])
            self.assertEqual(set(body), {'numero', 'mensaje'})
            self.assertEqual(event, 'mt-'+str(i)+':1')
            self.assertIsNone(auth)

    def test_skip_old(self):
        self.assertEqual(self.execute('inicializar'), 0)
        self.assertEqual(self.execute('enviar'), 0)
        self.assertFalse(self.server.calls)

    def test_uncertain_result(self):
        self.server.success = False
        self.assertEqual(self.execute('enviar'), 1)
        self.assertEqual(self.execute('enviar'), 1)
        self.assertEqual(len(self.server.calls), 2)

    def test_external_destination(self):
        self.assertEqual(WhatsApp({}, None).url, '')
        with self.assertRaises(ValueError):
            run(dict(self.cfg, WHATSAPP_URL=''), None, 'enviar', lambda *a: self.fail('HTTP'))
        url = 'https://sender.example.org/send'
        validate_url(url)
        for token in ('', 'private'):
            sender = WhatsApp(dict(WHATSAPP_URL=url, WHATSAPP_TOKEN=token), lambda *a: a)
            body = dict(numero='541111111111', mensaje='Prueba')
            self.assertEqual(sender.send('1:2', body), (url, body, token, 15, '1:2'))
        for url in ('http://example.org/send', 'https://example.org/send'):
            with self.assertRaises(ValueError):
                validate_url(url, '')


if __name__ == '__main__':
    unittest.main()

class TestEncryption(unittest.TestCase):
    def test_compatible_roundtrip(self):
        from meli_directo import encryption_key, encrypt, decrypt
        key = encryption_key({"DB_ENCRYPTION_KEY": "a" * 64})
        self.assertEqual(key, bytes.fromhex("a" * 64))
        self.assertEqual(decrypt(encrypt("test-token", key), key), "test-token")
        with self.assertRaises(Exception):
            decrypt(encrypt("test-token", key), bytes(32))
