"""Run against a disposable identity registry explicitly bound to the loopback test issuer."""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric import ec
from webos_accounts import jose
from webos_accounts.service import CERT_TYPE, PROOF_TYPE


class IssuerHTTPClient:
    def start(self):
        command = [
            sys.executable, '-m', 'webos_accounts.dev', '--web-root', str(self.public),
            '--state-dir', str(self.state), '--port', str(self.port)
        ]
        if self.service:
            command.extend(['--postgres-service', self.service])
        self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL)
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


@unittest.skipUnless(os.getenv('WEBOS_TEST_PG_SERVICE'), 'requires a disposable PostgreSQL issuer')
class PostgresHTTPTests(IssuerHTTPClient, unittest.TestCase):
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

    def test_signin_while_the_existing_session_reads_the_same_account(self):
        code, first = self.auth('register', self.password)
        self.assertEqual(code, 200)
        subject = first['identity']['sub']
        with self.db.transaction():
            self.db.execute('SELECT subject FROM webos_identity.account WHERE subject=%s FOR SHARE', (subject,)).fetchone()
            code, second = self.auth('signin', self.password)
            self.assertEqual(code, 200)
            self.assertEqual(second['identity']['sub'], subject)
            self.assertNotEqual(second['identity']['sid'], first['identity']['sid'])
            self.assertEqual(self.auth('signin', self.password + 'x')[0], 401)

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

    @unittest.skipUnless(os.getenv('WEBOS_TEST_MANAGEMENT_SERVICE'), 'requires a scoped management fixture')
    def test_subject_permissions_reset_revocation_and_suspension(self):
        import psycopg
        from webos_accounts import Config
        from webos_accounts.management import ManagementError
        from webos_accounts.postgres import PostgresAccountsService
        from webos_accounts.postgres_management import PostgresAccountManagement

        fixture = json.loads(Path(os.environ['WEBOS_TEST_ADMIN_FIXTURE']).read_text())
        service = os.environ['WEBOS_TEST_MANAGEMENT_SERVICE']
        issuer = PostgresAccountsService(Config(self.state, self.public, origin=self.origin), pg_service=self.service)
        management = PostgresAccountManagement(issuer, service)

        def login(username, password, operation):
            code, result = self.signed('/api/v1/auth', dict(username=username, password=password, operation=operation))
            self.assertEqual(code, 200)
            identity = result['identity']
            return result, SimpleNamespace(sub=identity['sub'], sid=identity['sid'], kind=identity['kind'],
                                           deadline=result['expires_at'])

        def call(actor, operation, **parameters):
            return management.dispatch(actor, dict(resource='account-management', operation=operation, **parameters))

        admin_session, admin = login(fixture['username'], fixture['password'], 'signin')
        entry, member = login(self.name, self.password, 'register')
        with psycopg.connect(service=service) as db:
            scoped = db.execute("""
                SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole,
                       NOT has_table_privilege('webos_management.am_membership','INSERT'),
                       NOT has_schema_privilege('webos_management','CREATE'),
                       NOT has_table_privilege('webos_identity.account','DELETE')
                FROM pg_roles WHERE rolname=current_user
            """).fetchone()
            self.assertEqual(scoped, (True, True, True, True))
        self.assertIn('users.suspend', call(admin, 'self')['permissions'])
        self.assertEqual(call(member, 'self')['permissions'], [])
        self.assertEqual(call(admin, 'search', query=self.name)['users'], [{'username': self.name, 'subject': member.sub}])
        self.assertEqual(call(admin, 'search', query='%')['users'], [])
        self.assertEqual(call(admin, 'inspect', target=member.sub)['requestedMail'], ['mailbox','receive_external'])
        with self.assertRaisesRegex(ManagementError, 'Permission denied'):
            call(member, 'suspend', target=admin.sub, enabled=True)
        self.assertTrue(call(admin, 'suspend', target=member.sub, enabled=True)['suspended'])
        self.assertEqual(self.signed('/api/v1/renew', {}, entry)[0], 401)
        self.assertEqual(self.auth('signin', self.password)[0], 401)
        with self.assertRaisesRegex(ManagementError, 'Session ended'):
            call(member, 'self')
        self.assertFalse(call(admin, 'suspend', target=member.sub, enabled=False)['suspended'])
        self.assertEqual(self.signed('/api/v1/renew', {}, entry)[0], 401)
        fresh, relogged = login(self.name, self.password, 'signin')
        self.assertEqual(relogged.sub, member.sub)
        self.assertEqual(call(relogged, 'self')['username'], self.name)
        code = call(admin, 'issue-reset', target=member.sub)['code']
        new_password = secrets.token_urlsafe(18)
        self.assertEqual(management.redeem(code, new_password), {'signInAgain': True})
        with self.assertRaisesRegex(ManagementError, 'Invalid or expired'):
            management.redeem(code, self.password)
        self.assertEqual(self.auth('signin', self.password)[0], 401)
        self.stop()
        self.start()
        self.assertEqual(self.signed('/api/v1/renew', {}, fresh)[0], 401)
        new, principal = login(self.name, new_password, 'signin')
        self.assertEqual(principal.sub, member.sub)
        self.assertEqual(self.signed('/api/v1/logout', {}, new)[0], 200)
        self.assertEqual(self.signed('/api/v1/logout', {}, admin_session)[0], 200)
        self.assertEqual(self.signed('/api/v1/auth', dict(username='support', password=self.password,
                                                         operation='register'))[0], 400)


@unittest.skipUnless(os.getenv('WEBOS_TEST_REGISTRY_IMPORTER'), 'requires a virgin disposable issuer database')
class RegistryTransitionTests(IssuerHTTPClient, unittest.TestCase):
    def test_existing_client_crosses_registry_transition(self):
        from webos_accounts import management
        from webos_accounts.credit_lifetime import CreditLifetime

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.port = int(os.environ['WEBOS_TEST_ISSUER_PORT'])
            self.origin = f'http://127.0.0.1:{self.port}'
            self.key = ec.generate_private_key(ec.SECP256R1())
            self.public = root / 'public'
            self.public.mkdir()
            (self.public / 'index.html').write_text('Synthetic issuer test')
            self.state = root / 'legacy'
            self.service = None
            self.process = None
            self.addCleanup(self.stop)
            self.start()
            self.password = secrets.token_urlsafe(24)
            self.name = 'qacutover'
            code, registered = self.auth('register', self.password)
            self.assertEqual(code, 200)
            subject = registered['identity']['sub']
            code, ended = self.auth('signin', self.password)
            self.assertEqual(code, 200)
            self.assertEqual(self.signed('/api/v1/logout', {}, ended)[0], 200)
            code, guest = self.signed('/api/v1/anonymous', {})
            self.assertEqual(code, 200)
            self.name = 'qapaused'
            code, suspended = self.auth('register', self.password)
            self.assertEqual(code, 200)
            with urlopen(self.origin + '/config.json', timeout=3) as response:
                authority = json.load(response)['identity']['authorityKeys'][0]['jwk']
            self.stop()

            source = self.state / 'accounts.sqlite3'
            management.migrate(source, subject)
            CreditLifetime(source, None).install()
            with management.transaction(source) as db:
                management.migrate_mail_projection(db)
                db.execute(management.MAIL_CREATION_SCHEMA)
                db.execute('INSERT INTO am_mail_binding VALUES(?,?)', (subject, 'synthetic-mailbox'))
                db.execute('INSERT INTO am_mail_projected VALUES(?)', (subject,))
                db.execute('INSERT INTO am_reserved VALUES(?)', ('qacutover',))
                db.execute('UPDATE account_policy SET disabled=1,generation=generation+1 WHERE subject=?',
                           (suspended['identity']['sub'],))
            # The adapter installs into a pristine test database already scoped to
            # its own service credentials. Keep the issuer and device keys here.
            subprocess.run([os.environ['WEBOS_TEST_REGISTRY_IMPORTER'], str(source), self.origin,
                            jose.thumbprint(authority)], check=True)
            pg_state = root / 'migrated'
            pg_state.mkdir(mode=0o700)
            shutil.copy2(self.state / 'issuer.pem', pg_state / 'issuer.pem')
            self.state = pg_state
            self.service = os.environ['WEBOS_TEST_CUTOVER_SERVICE']
            self.start()

            code, renewed = self.signed('/api/v1/renew', {}, registered)
            self.assertEqual(code, 200)
            claims = jose.verify(renewed['identity']['certificate'], authority, CERT_TYPE)
            self.assertEqual((claims['sub'], claims['sid']), (subject, registered['identity']['sid']))
            self.assertEqual(self.signed('/api/v1/renew', {}, guest)[0], 401)
            self.assertEqual(self.signed('/api/v1/renew', {}, ended)[0], 401)
            self.assertEqual(self.signed('/api/v1/renew', {}, suspended)[0], 401)
            self.assertEqual(self.auth('signin', self.password)[0], 401)
            self.name = 'qacutover'
            self.assertEqual(self.auth('signin', self.password + 'x')[0], 401)
            code, fresh = self.auth('signin', self.password)
            self.assertEqual(code, 200)
            self.assertEqual(fresh['identity']['sub'], subject)
            self.assertNotEqual(fresh['identity']['sid'], claims['sid'])
            self.assertEqual(self.signed('/api/v1/logout', {}, registered)[0], 200)
            self.stop()
            self.start()
            self.assertEqual(self.signed('/api/v1/renew', {}, registered)[0], 401)
            self.assertEqual(self.signed('/api/v1/renew', {}, fresh)[0], 200)
            self.name = 'support'
            self.assertEqual(self.auth('register', self.password)[0], 400)
            self.name = 'qanewsignup'
            self.assertEqual(self.auth('register', self.password)[0], 200)
            self.assertFalse((self.state / 'accounts.sqlite3').exists())
            self.stop()
