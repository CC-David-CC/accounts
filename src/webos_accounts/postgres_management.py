"""Registered Account Management using the gateway's verified principal and a scoped SQL role."""
from contextlib import contextmanager
import secrets
import uuid

import psycopg

from . import businesses, jose
from .management import AccountManagement, ManagementError, permissions


class ManagementQueries:
    """Bind the shared management module's static SQL parameters with libpq."""
    def __init__(self, db):
        self.db = db

    def execute(self, statement, parameters=()):
        return self.db.execute(statement.replace('?', '%s'), parameters)


class PostgresAccountManagement(AccountManagement):
    def __init__(self, issuer, service, chat=None, mail=None, *, renewal_status=None):
        super().__init__(issuer, chat, mail)
        self.service = service
        self.renewal_status = renewal_status
        with issuer.transaction() as issuer_db, self.transaction() as db:
            # Matching keys and origins can also occur in a restored database. A pair of
            # simultaneous transactions verifies that both roles use the same active database.
            lock = secrets.randbits(62)
            issuer_db.execute('SELECT pg_advisory_xact_lock(%s::bigint)', (lock,))
            if db.execute('SELECT pg_try_advisory_xact_lock(?::bigint)', (lock,)).fetchone()[0]:
                raise ValueError('Management and issuer services must share the same database')
            binding = db.execute('SELECT version,origin,key_thumbprint FROM webos_identity.authority').fetchall()
            if binding != [(1, issuer.c.origin, jose.thumbprint(issuer.jwk))]:
                raise ValueError('Management database belongs to a different issuer')
            db.execute('SELECT subject FROM am_membership LIMIT 0')
            self.business_workspaces, = db.execute("""
                SELECT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname='webos_business' AND p.proname='catalog' AND p.pronargs=2
                    AND has_function_privilege(p.oid,'EXECUTE'))
            """).fetchone()
            self.service_sponsorships, = db.execute("""
                SELECT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname='webos_business' AND p.proname='sponsorships' AND p.pronargs=2
                    AND has_function_privilege(p.oid,'EXECUTE'))
            """).fetchone()

    def dispatch(self, principal, req):
        operation = req.get('operation')
        if isinstance(operation, str) and operation.startswith('business-'):
            if not self.business_workspaces:
                raise ManagementError('Business workspaces are unavailable.')
            with self.transaction() as db:
                self.authorize(db, principal)
                return businesses.dispatch(db, principal, req)
        if operation in ('sponsorship-list', 'sponsorship-change'):
            if not self.service_sponsorships:
                raise ManagementError('Service sponsorships are unavailable.')
            with self.transaction() as db:
                self.authorize(db, principal)
                return businesses.dispatch_sponsorship(db, principal, req)
        if operation != 'renewal-status' or self.renewal_status is None:
            result = super().dispatch(principal, req)
            if operation == 'self' and self.business_workspaces:
                result['businessWorkspaces'] = True
                if self.service_sponsorships:
                    result['serviceSponsorships'] = True
            return result
        if set(req) != {'resource', 'operation'}:
            raise ManagementError('Unknown account operation')
        with self.transaction(False) as db:
            self.authorize(db, principal)
            if 'retention.manage' not in permissions(db, principal.sub):
                raise ManagementError('Permission denied')
            retained, = db.execute(
                'SELECT EXISTS(SELECT FROM am_retained WHERE subject=?)', (principal.sub,)
            ).fetchone()
        return dict(self.renewal_status(), retained=retained)

    @contextmanager
    def transaction(self, write=True):
        try:
            with psycopg.connect(service=self.service, connect_timeout=4, options=(
                '-c search_path=pg_catalog,webos_management -c lock_timeout=3000 -c statement_timeout=8000'
            )) as db:
                # Role and reset decisions, including operator role changes, are ordered.
                db.execute('SELECT pg_advisory_xact_lock(4820,0)')
                yield ManagementQueries(db)
        except (psycopg.OperationalError, psycopg.errors.QueryCanceled) as error:
            raise ManagementError('Account management temporarily unavailable') from error

    def authorize(self, db, principal):
        if principal.kind != 'registered' or principal.deadline <= self.issuer.now():
            raise ManagementError('Sign in to use Account Management')
        try:
            sid = uuid.UUID(principal.sid)
        except (TypeError, ValueError, AttributeError):
            raise ManagementError('Session ended. Sign in again.') from None
        row = db.execute("""
            SELECT s.token_digest FROM webos_identity.account a
              JOIN webos_identity.registered_session s USING(subject)
             WHERE a.subject=? AND s.sid=? AND NOT a.disabled
               AND s.deadline>? AND s.account_generation=a.generation FOR SHARE OF a
        """, (principal.sub, sid, self.issuer.now())).fetchone()
        if row:
            # Logout serializes on this digest. Recheck after taking the lock.
            db.execute('SELECT pg_advisory_xact_lock(4819,hashtext(?))', (row[0],))
            if db.execute("""
                SELECT 1 FROM webos_identity.registered_session WHERE token_digest=? AND deadline>?
            """, (row[0], self.issuer.now())).fetchone():
                return
        raise ManagementError('Session ended. Sign in again.')

    @staticmethod
    def revoke_sessions(db, subject):
        db.execute('UPDATE account_policy SET generation=generation+1 WHERE subject=?', (subject,))
        db.execute('DELETE FROM webos_identity.registered_session WHERE subject=?', (subject,))
        db.execute('DELETE FROM am_reset_code WHERE subject=?', (subject,))
