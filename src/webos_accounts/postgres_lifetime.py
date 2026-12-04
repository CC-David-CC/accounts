"""Account credit policy at the existing server-side PostgreSQL issuer boundary."""

from .credit_lifetime import timing_projection


class PostgresCreditLifetime:
    def __init__(self, issuer, ledger):
        self.issuer = issuer
        with issuer.transaction() as db:
            row = db.execute("""
                SELECT current_database(),inet_server_addr(),inet_server_port(),webos_credit.ready(),
                    coalesce(has_function_privilege(to_regprocedure('webos_credit.intro_state(text)'), 'EXECUTE'), false)
            """).fetchone()
        self.intro_offers = row[4]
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
            intro = db.execute("SELECT webos_credit.intro_state(%s)", (subject,)).fetchone()[0] if self.intro_offers else None
        if row is None:
            raise ValueError("Account credit lifetime is unavailable.")
        result = timing_projection(*row, available, schedule_state, int(self.issuer.now()))
        if intro:
            result["introTerms"] = intro
        return result

    def public_offer(self):
        if self.intro_offers:
            with self.issuer.transaction() as db:
                return db.execute("SELECT webos_credit.public_offer()").fetchone()[0]


def run_maintenance(service, marker, operation):
    """Apply independently retryable due periods under the backend-only timer role."""
    import psycopg

    if operation not in ("preview", "reset"):
        raise ValueError("Use the subject-based operator to seed a PostgreSQL registry")
    if (marker.get("status"), marker.get("accountRegistry"), marker.get("creditLedger"),
            marker.get("accountCreditRenewal"), marker.get("registeredChat")) != (
                "ready", "postgresql", "postgresql", "postgresql", "postgresql"):
        raise ValueError("The gateway has not accepted PostgreSQL credit renewal")
    with psycopg.connect(service=service, autocommit=True, connect_timeout=4,
                         options="-c search_path=pg_catalog -c lock_timeout=4000 -c statement_timeout=15000") as db:
        binding = db.execute("""
            SELECT origin,key_thumbprint,current_database(),webos_credit.ready(),
                   has_function_privilege('webos_credit.process_due(text,bigint)','EXECUTE'),
                   has_function_privilege('webos_credit.finish_signup(text)','EXECUTE'),
                   has_table_privilege('webos_ledger.operations','INSERT'),
                   has_table_privilege((SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                       WHERE (n.nspname,c.relname)=('webos_identity','account')),'DELETE'),
                   has_function_privilege((SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                       WHERE (n.nspname,p.proname,p.pronargs,p.proargtypes[0])=
                           ('webos_mail','finish_retirement',1,'text'::regtype)),'EXECUTE'),
                   has_function_privilege(to_regprocedure('webos_credit.retirement_work()'),'EXECUTE'),
                   has_function_privilege(to_regprocedure('webos_credit.purge_retired_files(text)'),'EXECUTE'),
                   has_function_privilege(to_regprocedure('webos_credit.finalize_retirement(text)'),'EXECUTE')
            FROM webos_ledger.bound_authority()
        """).fetchall()
        expected = (marker["origin"], marker["issuerThumbprint"], marker["creditPolicyDatabase"],
                    True, True, False, False, False, False, True, True, True)
        if binding != [expected]:
            raise ValueError("Use the scoped renewal profile for this gateway volume")
        work = "SELECT subject,files_done,chat_done,mail_done FROM webos_credit.retirement_work()"
        queue = db.execute(work).fetchall()
        due = db.execute("SELECT subject,paid_through FROM webos_credit.due_accounts()").fetchall()
        counts = dict(action=operation, due=len(due), renewed=0, retiring=0, recovering=0, deferred=0, skipped=0, failed=0,
                      finalized=0)
        if operation == "reset":
            for subject, paid_through in due:
                try:
                    result, = db.execute("SELECT webos_credit.process_due(%s,%s)", (subject, paid_through)).fetchone()
                except psycopg.DatabaseError:
                    counts["failed"] += 1
                    continue
                counts[result] += 1
            for subject, files_done, chat_done, _ in db.execute(work).fetchall():
                try:
                    # Each acknowledgment commits independently. The next run
                    # resumes after the last successful service call.
                    if not chat_done:
                        db.execute("SELECT webos_chat.retire_account(%s)", (subject,))
                    if not files_done:
                        db.execute("SELECT webos_credit.purge_retired_files(%s)", (subject,))
                    state, = db.execute("SELECT webos_credit.finalize_retirement(%s)", (subject,)).fetchone()
                    counts["finalized"] += state == "finalized"
                except psycopg.DatabaseError as error:
                    # A competing worker can finish an account selected above.
                    if error.sqlstate != "42501" or db.execute(work+" WHERE subject=%s", (subject,)).fetchone():
                        counts["failed"] += 1
            queue = db.execute(work).fetchall()
        counts["files_pending"] = sum(not files_done for _, files_done, _, _ in queue)
        counts["chat_pending"] = sum(not chat_done for _, _, chat_done, _ in queue)
        counts["mail_pending"] = sum(not mail_done for _, _, _, mail_done in queue)
        counts["pending_service_cleanup"], = db.execute("SELECT webos_credit.pending_cleanup()").fetchone()
        return counts
