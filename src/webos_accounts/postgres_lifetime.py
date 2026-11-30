"""Account credit policy at the existing server-side PostgreSQL issuer boundary."""

from .credit_lifetime import timing_projection


class PostgresCreditLifetime:
    def __init__(self, issuer, ledger):
        self.issuer = issuer
        with issuer.transaction() as db:
            row = db.execute("""
                SELECT current_database(),inet_server_addr(),inet_server_port(),webos_credit.ready()
            """).fetchone()
        if row[:3] != ledger.database or not row[3]:
            raise ValueError("Activate the accepted credit policy on the issuer and ledger database")

    def finish_signup(self, subject):
        import psycopg
        from .service import Failure

        try:
            with self.issuer.transaction() as db:
                db.execute("SELECT webos_credit.finish_signup(%s)", (subject,))
        except psycopg.Error as error:
            raise Failure(503, "Credits are temporarily unavailable. Try signing in again.") from error

    def timing(self, subject, *, available=None, schedule_state="scheduled"):
        with self.issuer.transaction() as db:
            row = db.execute("SELECT * FROM webos_credit.timing(%s)", (subject,)).fetchone()
        if row is None:
            raise ValueError("Account credit lifetime is unavailable.")
        return timing_projection(*row, available, schedule_state, int(self.issuer.now()))


def run_maintenance(service, marker, operation):
    """Apply independently retryable due periods under the backend-only timer role."""
    import psycopg

    if operation not in ("preview", "reset"):
        raise ValueError("Use the subject-based operator to seed a PostgreSQL registry")
    if (marker.get("status"), marker.get("accountRegistry"), marker.get("creditLedger"),
            marker.get("accountCreditRenewal")) != ("ready", "postgresql", "postgresql", "postgresql"):
        raise ValueError("The gateway has not accepted PostgreSQL credit renewal")
    with psycopg.connect(service=service, autocommit=True, connect_timeout=4,
                         options="-c search_path=pg_catalog -c lock_timeout=4000 -c statement_timeout=15000") as db:
        binding = db.execute("""
            SELECT origin,key_thumbprint,current_database(),webos_credit.ready(),
                   has_function_privilege('webos_credit.process_due(text,bigint)','EXECUTE'),
                   has_function_privilege('webos_credit.finish_signup(text)','EXECUTE'),
                   has_table_privilege('webos_ledger.operations','INSERT')
            FROM webos_ledger.bound_authority()
        """).fetchall()
        expected = (marker["origin"], marker["issuerThumbprint"], marker["creditPolicyDatabase"], True, True, False, False)
        if binding != [expected]:
            raise ValueError("Use the scoped renewal profile for this gateway volume")
        due = db.execute("SELECT subject,paid_through FROM webos_credit.due_accounts()").fetchall()
        counts = dict(action=operation, due=len(due), renewed=0, retiring=0, deferred=0, skipped=0, failed=0)
        if operation == "reset":
            for subject, paid_through in due:
                try:
                    result, = db.execute("SELECT webos_credit.process_due(%s,%s)", (subject, paid_through)).fetchone()
                except psycopg.DatabaseError:
                    counts["failed"] += 1
                    continue
                counts[result] += 1
        if marker.get("registeredChat") == "postgresql":
            chat_queue = db.execute("SELECT subject FROM webos_chat.pending_retirements()").fetchall()
            counts["chat_pending"] = len(chat_queue)
            if operation == "reset":
                for (subject,) in chat_queue:
                    try:
                        db.execute("SELECT webos_chat.retire_account(%s)", (subject,))
                    except psycopg.DatabaseError:
                        counts["failed"] += 1
                counts["chat_pending"], = db.execute("SELECT count(*) FROM webos_chat.pending_retirements()").fetchone()
        counts["pending_service_cleanup"], = db.execute("SELECT webos_credit.pending_cleanup()").fetchone()
        return counts
