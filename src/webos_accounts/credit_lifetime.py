"""Accounts-owned paid time and the durable handoff to the credit ledger."""

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import time
from webos_ledger.ledger import RENEWAL_PRICE

PERIOD = 4 * 60 * 60
LAST_ESTIMATE = 253402300799  # 9999-12-31T23:59:59Z
TABLE = "account_credit_lifetime"
TRIGGER = "account_credit_on_insert"
RETENTION_GUARD = "account_credit_retention_guard"
SCHEMA = f"""CREATE TABLE {TABLE} (
    subject TEXT PRIMARY KEY NOT NULL REFERENCES accounts(subject) ON DELETE CASCADE,
    paid_through INTEGER NOT NULL,
    signup_pending INTEGER NOT NULL CHECK(signup_pending IN (0,1)),
    decision_at INTEGER,
    CHECK(decision_at IS NULL OR decision_at>=paid_through)
) STRICT"""
INSERT_TRIGGER = f"""CREATE TRIGGER {TRIGGER} AFTER INSERT ON accounts
BEGIN
    INSERT INTO {TABLE}(subject,paid_through,signup_pending)
    VALUES(NEW.subject,NEW.created+{PERIOD},1);
END"""
GUARD_TRIGGER = f"""CREATE TRIGGER {RETENTION_GUARD} BEFORE INSERT ON am_retained
WHEN EXISTS(SELECT 1 FROM {TABLE} WHERE subject=NEW.subject AND decision_at IS NOT NULL)
BEGIN
    SELECT raise(ABORT,'Account renewal decision is pending');
END"""


def timing_projection(paid_through, retained, available, schedule_state, now):
    result = {"paidThrough": paid_through, "retained": bool(retained), "nextCleanup": None,
              "nextRenewal": None, "renewalPrice": RENEWAL_PRICE, "scheduleState": schedule_state}
    if schedule_state != "scheduled":
        return result
    next_cleanup = (now // PERIOD + 1) * PERIOD
    next_renewal = max(next_cleanup, ((paid_through + PERIOD - 1) // PERIOD) * PERIOD)
    result.update(nextCleanup=next_cleanup, nextRenewal=None if retained else next_renewal)
    if available is not None and not retained:
        renewals = available // RENEWAL_PRICE
        paid_estimate = next_renewal + renewals * PERIOD if renewals else paid_through
        result["estimatedPaidThrough"] = paid_estimate if paid_estimate <= LAST_ESTIMATE else None
    return result


class CreditLifetime:
    def __init__(self, database, ledger, clock=time.time):
        self.database = Path(database).absolute()
        self.ledger = ledger
        self.clock = clock

    @contextmanager
    def transaction(self, *, write=False):
        mode = "rw" if write else "ro"
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=" + mode, uri=True, timeout=8)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db

    def install(self):
        with self.transaction(write=True) as db:
            if db.execute("SELECT version FROM am_version").fetchall() != [(1,)]:
                raise ValueError("Account Management must be initialized before credit renewal.")
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name=?", (TABLE,)).fetchone() is None:
                db.execute(SCHEMA)
                db.execute(INSERT_TRIGGER)
                db.execute(GUARD_TRIGGER)
                db.execute(
                    f"""INSERT INTO {TABLE}(subject,paid_through,signup_pending)
                        SELECT subject,created+?,0 FROM accounts""", (PERIOD,),
                )
            self.validate(db)

    @staticmethod
    def validate(db):
        table = db.execute("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (TABLE,)).fetchone()
        trigger = db.execute("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", (TRIGGER,)).fetchone()
        guard = db.execute("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", (RETENTION_GUARD,)).fetchone()
        if table != (SCHEMA,) or trigger != (INSERT_TRIGGER,) or guard != (GUARD_TRIGGER,):
            raise ValueError("Unexpected credit lifetime schema.")
        if db.execute(f"SELECT 1 FROM accounts LEFT JOIN {TABLE} USING(subject) WHERE {TABLE}.subject IS NULL").fetchone():
            raise ValueError("Account credit lifetime data is missing.")

    def finish_signup(self, subject):
        with self.transaction(write=True) as db:
            self._finish_signup(db, subject)

    def _finish_signup(self, db, subject):
        row = db.execute(f"SELECT signup_pending FROM {TABLE} WHERE subject=?", (subject,)).fetchone()
        if row is None:
            raise ValueError("Account credit lifetime is unavailable.")
        if row[0]:
            self.ledger.signup(subject)
            db.execute(f"UPDATE {TABLE} SET signup_pending=0 WHERE subject=?", (subject,))

    def timing(self, subject, *, available=None, schedule_state="scheduled"):
        with self.transaction() as db:
            row = db.execute(
                f"""SELECT lifetime.paid_through,
                           EXISTS(SELECT 1 FROM am_retained r WHERE r.subject=lifetime.subject)
                    FROM {TABLE} lifetime WHERE lifetime.subject=?""", (subject,),
            ).fetchone()
        if row is None:
            raise ValueError("Account credit lifetime is unavailable.")
        return timing_projection(*row, available, schedule_state, int(self.clock()))

    @staticmethod
    def due(db, now):
        return [row[0] for row in db.execute(
            f"""SELECT lifetime.subject FROM {TABLE} lifetime
                WHERE paid_through<=?
                  AND NOT EXISTS (SELECT 1 FROM am_retained r WHERE r.subject=lifetime.subject)
                  AND NOT EXISTS (SELECT 1 FROM am_retiring r WHERE r.subject=lifetime.subject)
                ORDER BY paid_through, lifetime.subject""", (now,),
        )]

    def process_due(self, subject, now, start_retirement):
        """Claim the due period before touching the ledger, then apply its replayable outcome."""
        with self.transaction(write=True) as db:
            claimed = db.execute(
                f"""UPDATE {TABLE} SET decision_at=coalesce(decision_at,?)
                    WHERE subject=? AND paid_through<=?
                      AND NOT EXISTS (SELECT 1 FROM am_retained WHERE subject=?)
                      AND NOT EXISTS (SELECT 1 FROM am_retiring WHERE subject=?)
                    RETURNING paid_through,decision_at""", (now, subject, now, subject, subject),
            ).fetchone()
        if claimed is None:
            return None
        paid_through, decision_at = claimed
        with self.transaction(write=True) as db:
            pending = db.execute(
                f"SELECT 1 FROM {TABLE} WHERE subject=? AND paid_through=? AND decision_at=?",
                (subject, paid_through, decision_at),
            ).fetchone()
            if pending is None:
                return None
            self._finish_signup(db, subject)
            result = self.ledger.renew_or_retire(subject, paid_through)
            if result["kind"] == "retire":
                start_retirement(db, subject)
                db.execute(f"UPDATE {TABLE} SET decision_at=NULL WHERE subject=?", (subject,))
                return "retiring"
            if result["kind"] != "hold" or result["status"] != "posted":
                raise ValueError("Unconfirmed renewal outcome.")
            next_paid_through = max(decision_at, result["finishedAt"]) + PERIOD
            db.execute(f"UPDATE {TABLE} SET paid_through=?,decision_at=NULL WHERE subject=?",
                       (next_paid_through, subject))
            return "renewed"
