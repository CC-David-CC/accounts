"""Run against a disposable identity registry explicitly bound to the loopback test issuer."""
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric import ec
from webos_accounts import jose
from webos_accounts.service import CERT_TYPE, PROOF_TYPE


@unittest.skipUnless(os.getenv('WEBOS_TEST_PG_SERVICE'), 'requires a disposable PostgreSQL issuer')
class PostgresHTTPTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        self.service = os.environ['WEBOS_TEST_PG_SERVICE']
        self.state = Path(os.environ['WEBOS_TEST_ISSUER_DIR'])
        self.public = Path(os.environ['WEBOS_TEST_PUBLIC_DIR'])
        self.port = int(os.getenv('WEBOS_TEST_ISSUER_PORT', '18143'))
        self.origin = f'http://127.0.0.1:{self.port}'
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = 'qa' + secrets.token_hex(8)
        self.password = secrets.token_urlsafe(18)
        self.db = psycopg.connect(service=self.service, autocommit=True)
        self.addCleanup(self.db.close)
        self.process = None
        self.addCleanup(self.stop)
        self.start()

    def start(self):
        self.process = subprocess.Popen([
            sys.executable, '-m', 'webos_accounts.dev', '--web-root', str(self.public),
            '--state-dir', str(self.state), '--port', str(self.port), '--postgres-service', self.service
        ], stdout=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                with urlopen(self.origin + '/healthz', timeout=1) as response:
                    self.assertEqual(response.status, 200)
                    return
            except URLError:
                time.sleep(.1)
        self.fail('Test issuer failed to start')

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)
            self.process = None

    def post(self, path, data, token=None):
        headers = {'Origin': self.origin, 'Content-Type': 'application/json'}
        if token is not None:
            headers['Authorization'] = 'Codi ' + token
        req = Request(self.origin + path, data=jose.dumps(data).encode(), headers=headers)
        try:
            response = urlopen(req, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def signed(self, path, data, session=None):
        code, challenge = self.post('/api/v1/challenge', {'key': jose.public_jwk(self.key), 'path': path})
        self.assertEqual(code, 200)
        raw = jose.dumps(data)
        now = int(time.time())
        claims = {'v': 1, 'nonce': challenge['nonce'], 'iss': session['identity']['sid'] if session else 'local-test',
                  'aud': self.origin, 'method': 'POST', 'path': path, 'iat': now,
                  'exp': now + 60, 'request_sha256': jose.digest(raw)}
        return self.post(path, {'request': raw, 'proof': jose.sign(claims, self.key, PROOF_TYPE)},
                         session['session_token'] if session else None)

    def auth(self, operation, password):
        return self.signed('/api/v1/auth', {'operation': operation, 'username': self.name, 'password': password})

    def test_registered_account_restart_guest_lifetime_and_logout(self):
        self.assertEqual(self.auth('signin', self.password)[0], 401)
        code, registered = self.auth('register', self.password)
        self.assertEqual(code, 200)
        self.assertEqual(self.auth('register', self.password)[0], 400)
        self.assertEqual(self.auth('signin', self.password + 'x')[0], 401)
        code, guest = self.signed('/api/v1/anonymous', {})
        self.assertEqual(code, 200)
        self.assertEqual(self.signed('/api/v1/renew', {}, guest)[0], 200)

        subject = registered['identity']['sub']
        stored, = self.db.execute('SELECT password_hash FROM webos_identity.account WHERE subject=%s',
                                  (subject,)).fetchone()
        self.assertTrue(stored.startswith('$argon2id$'))
        digest, = self.db.execute('SELECT token_digest FROM webos_identity.registered_session WHERE subject=%s',
                                  (subject,)).fetchone()
        self.assertEqual(digest, jose.digest(registered['session_token']))
        self.assertFalse((self.state / 'accounts.sqlite3').exists())
        self.assertIsNone(self.db.execute('SELECT subject FROM webos_identity.account WHERE subject=%s',
                                          (guest['identity']['sub'],)).fetchone())

        self.stop()
        self.start()
        self.assertEqual(self.signed('/api/v1/renew', {}, guest)[0], 401)
        code, renewed = self.signed('/api/v1/renew', {}, registered)
        self.assertEqual(code, 200)
        with urlopen(self.origin + '/config.json', timeout=3) as response:
            discovery = json.load(response)['identity']
        verified = jose.verify(renewed['identity']['certificate'], discovery['authorityKeys'][0]['jwk'], CERT_TYPE)
        self.assertEqual(verified['sub'], subject)
        code, fresh = self.auth('signin', self.password)
        self.assertEqual(code, 200)
        self.assertEqual(fresh['identity']['sub'], subject)
        self.assertNotEqual(fresh['identity']['sid'], registered['identity']['sid'])
        self.assertEqual(self.signed('/api/v1/logout', {}, registered)[0], 200)
        self.stop()
        self.start()
        self.assertEqual(self.signed('/api/v1/renew', {}, registered)[0], 401)
        self.assertEqual(self.signed('/api/v1/renew', {}, fresh)[0], 200)
        self.assertEqual(self.signed('/api/v1/logout', {}, fresh)[0], 200)

    def test_startup_requires_the_bound_origin_and_runtime_role_is_scoped(self):
        from webos_accounts import Config
        from webos_accounts.postgres import PostgresAccountsService
        with self.assertRaisesRegex(ValueError, 'not bound'):
            PostgresAccountsService(Config(self.state, self.public, origin='http://localhost:8098'),
                                    pg_service=self.service)
        result = self.db.execute("""
            SELECT has_schema_privilege('webos_identity','CREATE'),
                   has_table_privilege('webos_identity.authority','UPDATE'),
                   has_column_privilege('webos_identity.account','generation','UPDATE'),
                   has_table_privilege('webos_identity.account','DELETE')
        """).fetchone()
        self.assertEqual(result, (False, False, False, False))
