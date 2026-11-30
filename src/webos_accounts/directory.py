"""Transaction-scoped account lookups for a trusted service handling a signed request."""
from contextlib import closing, contextmanager
from uuid import UUID

from .policy_service import connection
from .service import Failure


class SQLiteDirectory:
    def __init__(self, db, issuer):
        self.db = db
        self.issuer = issuer

    def _enabled(self, column, value):
        row = self.db.execute(
            f"SELECT subject FROM accounts JOIN account_policy USING(subject) WHERE {column}=? AND disabled=0",
            (value,),
        ).fetchone()
        return row[0] if row else None

    def has_subject(self, subject):
        return self._enabled("subject", subject) is not None

    def subject_for_username(self, username):
        return self._enabled("username", username)

    def active_session(self, subject, sid):
        return self.db.execute("""
            SELECT 1 FROM registered_sessions s
            JOIN accounts a ON a.subject=json_extract(s.record,'$.sub')
            JOIN account_policy p USING(subject)
            WHERE a.subject=? AND NOT p.disabled AND s.deadline>?
                AND json_extract(s.record,'$.sid')=? AND json_extract(s.record,'$.kind')='registered'
                AND json_extract(s.record,'$.name')=a.username
                AND json_extract(s.record,'$._account_generation')=p.generation
        """, (subject, self.issuer.now(), sid)).fetchone() is not None


class PostgresDirectory:
    def __init__(self, db, issuer):
        self.db = db
        self.issuer = issuer

    def _enabled(self, column, value):
        row = self.db.execute(
            f"SELECT subject FROM webos_identity.account WHERE {column}=%s AND NOT disabled FOR SHARE",
            (value,),
        ).fetchone()
        return row[0] if row else None

    def has_subject(self, subject):
        return self._enabled("subject", subject) is not None

    def subject_for_username(self, username):
        return self._enabled("username", username)

    def active_session(self, subject, sid):
        if not isinstance(sid, str):
            return False
        try:
            session_id = UUID(sid)
        except ValueError:
            return False
        if str(session_id) != sid:
            return False
        row = self.db.execute("""
            SELECT s.token_digest FROM webos_identity.registered_session s
            JOIN webos_identity.account a USING(subject)
            WHERE s.sid=%s AND s.subject=%s AND NOT a.disabled
              AND s.account_generation=a.generation AND s.deadline>%s
            FOR SHARE OF a
        """, (session_id, subject, self.issuer.now())).fetchone()
        if row is None:
            return False
        try:
            # Logout takes the same digest lock. Recheck after acquiring it.
            self.issuer.check_token(self.db, row[0], {"sub": subject, "sid": sid})
        except Failure as error:
            if error.status == 401:
                return False
            raise
        return True


@contextmanager
def registered_directory(issuer):
    """Hold authorization through the service action so logout and policy writes have a definite order."""
    if getattr(issuer, "pg_service", None):
        with issuer.transaction() as db:
            yield PostgresDirectory(db, issuer)
    else:
        with closing(connection(issuer.db)) as db:
            db.execute("BEGIN IMMEDIATE")
            yield SQLiteDirectory(db, issuer)
