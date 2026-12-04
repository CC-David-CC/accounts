"""Registered-account signup delivery and privilege separation on the synthetic TLS services."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import threading
from types import SimpleNamespace
import unittest


@unittest.skipUnless(os.getenv("WEBOS_TEST_RENEWAL_SERVICE"), "requires the synthetic credit policy")
class PostgresLifetimeTest(unittest.TestCase):
    def test_signup_retries_bind_one_grant_to_the_registered_subject(self):
        import psycopg
        from cryptography.hazmat.primitives.asymmetric import ec
        from webos_accounts import Config, Failure, jose
        from webos_accounts.postgres import PostgresAccountsService
        from webos_accounts.postgres_lifetime import PostgresCreditLifetime
        from webos_ledger.postgres import PostgresLedgerGateway

        origin = os.environ["WEBOS_TEST_ORIGIN"]
        self.assertTrue(origin.startswith("http://127.0.0.1:"))
        issuer = PostgresAccountsService(
            Config(Path(os.environ["WEBOS_TEST_ISSUER_DIR"]), Path(os.environ["WEBOS_TEST_PUBLIC_DIR"]), origin=origin),
            pg_service=os.environ["WEBOS_TEST_DIRECTORY_SERVICE"],
        )
        ledger = PostgresLedgerGateway(os.environ["WEBOS_TEST_LEDGER_SERVICE"], origin, jose.thumbprint(issuer.jwk))
        policy = PostgresCreditLifetime(issuer, ledger)
        key = jose.public_jwk(ec.generate_private_key(ec.SECP256R1()))
        registration = dict(operation="register", username="qalife" + secrets.token_hex(6),
                            password=secrets.token_urlsafe(18))
        offer = policy.public_offer()
        if offer:
            for previous in ({}, {"signupOffer": "00000000-0000-4000-a000-000000000000"}):
                with self.assertRaises(Failure) as changed:
                    issuer.enter({**registration, **previous}, key, "/api/v1/auth")
                self.assertEqual(changed.exception.status, 409)
            registration["signupOffer"] = offer["id"]
        account = issuer.enter(registration, key, "/api/v1/auth")["identity"]
        subject = account["sub"]
        barrier = threading.Barrier(2)

        def finish(_):
            barrier.wait(timeout=5)
            policy.finish_signup(subject)

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(finish, range(2)))
        policy.finish_signup(subject)
        principal = SimpleNamespace(**account)
        statement = ledger.dispatch(principal, {"operation": "statement", "resource": "ledger"})
        protected = int(offer["protected"]) if offer else 0
        self.assertEqual([statement[k] for k in ("available", "trial", "transferable", "held")],
                         [str(10000-protected), "10000", "0", str(protected)])
        if offer:
            self.assertEqual(statement["protectedForRenewal"], str(protected))
            self.assertEqual(statement["coveredRenewals"], offer["periods"]-1)
        self.assertEqual([row["reference"] for row in statement["entries"]], ["signup:" + subject])
        timing = policy.timing(subject, available=10000)
        self.assertEqual(timing["renewalPrice"], 200)
        self.assertFalse(timing["retained"])
        self.assertGreater(timing["estimatedPaidThrough"], timing["paidThrough"])
        self.assertIsNone(policy.timing(subject, schedule_state="paused")["nextCleanup"])
        for name, function in (("WEBOS_TEST_DIRECTORY_SERVICE", "webos_credit.process_due(text,bigint)"),
                               ("WEBOS_TEST_RENEWAL_SERVICE", "webos_credit.finish_signup(text)"),
                               ("WEBOS_TEST_RENEWAL_SERVICE", "webos_ledger.signup_credit(text)")):
            with psycopg.connect(service=os.environ[name]) as db:
                self.assertFalse(db.execute("SELECT has_function_privilege(%s,'execute')", (function,)).fetchone()[0])
