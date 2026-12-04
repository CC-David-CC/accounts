"""PostgreSQL registry for the existing WebOS account and session proof protocol."""
import os
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.errors import CheckViolation, LockNotAvailable, QueryCanceled, UniqueViolation

from . import jose
from .policy_service import Service
from .service import Failure


class PostgresAccountsService(Service):
    """The libpq service selects the database and TLS policy. Credentials stay server-side."""
    supports_signup_offer = True

    def __init__(self, config, *, pg_service, **options):
        self.pg_service = pg_service
        super().__init__(config, **options)

    @contextmanager
    def transaction(self):
        try:
            with psycopg.connect(service=self.pg_service, connect_timeout=4,
                                 options='-c search_path=pg_catalog -c lock_timeout=2000 -c statement_timeout=8000') as db:
                yield db
        except (LockNotAvailable, QueryCanceled) as error:
            raise Failure(429, 'Account registry busy; try again shortly') from error
        except psycopg.OperationalError as error:
            raise Failure(503, 'Account registry unavailable') from error

    def validate_identity_state(self, config):
        state = Path(config.state_dir)
        for path, kind, mode in [(state, stat.S_ISDIR, 0o700), (state / 'issuer.pem', stat.S_ISREG, 0o600)]:
            info = path.lstat()
            if (not kind(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != mode or (mode == 0o600 and info.st_nlink != 1)):
                raise ValueError('Owned private issuer directory and key required')

    def initialize_registry(self):
        with self.transaction() as db:
            binding = db.execute('SELECT version, origin, key_thumbprint FROM webos_identity.authority').fetchall()
            if binding != [(1, self.c.origin, jose.thumbprint(self.jwk))]:
                raise ValueError('Database is not bound to this issuer key and origin')

    def restore_sessions(self):
        with self.transaction() as db:
            self.prune_sessions(db)
            rows = db.execute("""
                SELECT s.token_digest, s.subject, s.sid, a.username, s.deadline,
                       s.account_generation, s.key_x, s.key_y
                  FROM webos_identity.registered_session s
                  JOIN webos_identity.account a USING (subject)
                 WHERE a.generation = s.account_generation AND NOT a.disabled
                 LIMIT %s
            """, (self.c.max_sessions + 1,)).fetchall()
            if len(rows) > self.c.max_sessions:
                raise ValueError('Persisted session capacity exceeded')
            for digest, subject, sid, name, deadline, generation, x, y in rows:
                key = {'kty': 'EC', 'crv': 'P-256', 'x': x, 'y': y}
                jose.load_public(key)
                self.sessions[digest] = {'sub': subject, 'sid': str(sid), 'name': name,
                                         'deadline': deadline, 'kind': 'registered',
                                         '_account_generation': generation, 'key': key}

    def authenticate_registered(self, operation, username, password, *, signup_offer=None):
        with self.transaction() as db:
            # Serialize attempts for the same name, including a name that does not yet exist.
            db.execute('SELECT pg_advisory_xact_lock(4817, hashtext(%s))', (username,))
            # Password verification can share the account row with an active Files reader.
            # Policy and password changes still conflict with this lock until verification finishes.
            row = db.execute("""
                SELECT subject, password_hash, disabled, generation
                  FROM webos_identity.account WHERE username=%s FOR SHARE
            """, (username,)).fetchone()
            if row:
                subject, encoded, disabled, generation = row
                self.verify_existing(operation, password, encoded, disabled)
                if self.passwords.check_needs_rehash(encoded):
                    db.execute('UPDATE webos_identity.account SET password_hash=%s WHERE subject=%s',
                               (self.passwords.hash(password), subject))
                return subject, username, generation
            self.require_registration(operation, password)
            if signup_offer is not None:
                try:
                    offer, = db.execute("SELECT webos_credit.public_offer()").fetchone()
                except (psycopg.errors.UndefinedFunction, psycopg.errors.InvalidSchemaName, psycopg.errors.InsufficientPrivilege):
                    raise Failure(409, 'The signup terms changed. Refresh to review them.') from None
                if not offer or offer['id'] != signup_offer:
                    raise Failure(409, 'The signup terms changed. Refresh to review them.')
                db.execute("SELECT set_config('webos_credit.quoted_offer',%s,true)", (signup_offer,))
            subject = 'user:' + str(uuid.uuid4())
            try:
                db.execute("""
                    INSERT INTO webos_identity.account(subject, username, password_hash, created)
                    VALUES (%s,%s,%s,%s)
                """, (subject, username, self.passwords.hash(password), self.now()))
            except CheckViolation as error:
                if error.diag.constraint_name != 'webos_reserved_username':
                    raise
                raise Failure(400, 'Username unavailable') from None
            except UniqueViolation:
                raise Failure(400, 'Username unavailable') from None
            except psycopg.Error as error:
                if error.sqlstate == 'WC412':
                    raise Failure(409, 'The signup terms changed. Refresh to review them.') from None
                raise
            return subject, username, 0

    @staticmethod
    def check_account(db, session):
        row = db.execute("""
            SELECT username, disabled, generation FROM webos_identity.account
             WHERE subject=%s FOR SHARE
        """, (session['sub'],)).fetchone()
        if row != (session['name'], False, session['_account_generation']):
            raise Failure(401, 'Session revoked or account unavailable')

    def verify_binding(self, session, digest):
        with self.transaction() as db:
            self.check_account(db, session)
            self.check_token(db, digest, session)

    def check_token(self, db, digest, session):
        db.execute('SELECT pg_advisory_xact_lock(4819, hashtext(%s))', (digest,))
        row = db.execute("""
            SELECT 1 FROM webos_identity.registered_session
             WHERE token_digest=%s AND sid=%s AND subject=%s AND deadline>%s
        """, (digest, session['sid'], session['sub'], self.now())).fetchone()
        if row is None:
            raise Failure(401, 'Session revoked')

    def issue(self, session):
        if session['kind'] == 'anonymous':
            return self._signed_issue(session)
        with self.transaction() as db:
            self.check_account(db, session)
            return self._signed_issue(session)

    def persist_session(self, digest, session):
        with self.transaction() as db:
            self.check_account(db, session)
            db.execute('SELECT pg_advisory_xact_lock(4818, 0)')
            self.prune_sessions(db)
            count, = db.execute('SELECT count(*) FROM webos_identity.registered_session').fetchone()
            if count >= self.c.max_sessions:
                raise Failure(429, 'Session capacity reached')
            db.execute("""
                INSERT INTO webos_identity.registered_session
                    (token_digest,sid,subject,account_generation,deadline,key_x,key_y)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
            """, (digest, session['sid'], session['sub'], session['_account_generation'],
                  session['deadline'], session['key']['x'], session['key']['y']))

    def prune_sessions(self, db):
        db.execute("""
            DELETE FROM webos_identity.registered_session s USING webos_identity.account a
             WHERE s.subject=a.subject
               AND (s.deadline<=%s OR a.disabled OR s.account_generation<>a.generation)
        """, (self.now(),))

    def renew_registered(self, digest, session):
        with self.transaction() as db:
            self.check_account(db, session)
            self.check_token(db, digest, session)
            return self._signed_issue(session)

    def remove_registered(self, digest):
        with self.transaction() as db:
            db.execute('SELECT pg_advisory_xact_lock(4819, hashtext(%s))', (digest,))
            if db.execute('DELETE FROM webos_identity.registered_session WHERE token_digest=%s',
                          (digest,)).rowcount != 1:
                raise Failure(401, 'Session revoked')
