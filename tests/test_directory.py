import os
import secrets
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from webos_accounts import AccountsService, Config, jose
from webos_accounts.directory import registered_directory


class DirectoryTests(unittest.TestCase):
    def exercise(self, service):
        username = "qadir" + secrets.token_hex(5)
        jwk = jose.public_jwk(ec.generate_private_key(ec.SECP256R1()))
        session = service.enter(dict(operation="register", username=username, password=secrets.token_urlsafe(16)),
                                jwk, "/api/v1/auth")
        subject, sid = (session["identity"][key] for key in ("sub", "sid"))
        digest = jose.digest(session["session_token"])
        entered = threading.Event()

        def logout():
            entered.set()
            service.remove_registered(digest)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with registered_directory(service) as users:
                self.assertEqual(users.subject_for_username(username), subject)
                self.assertTrue(users.has_subject(subject))
                self.assertFalse(users.active_session(subject, "invalid"))
                self.assertFalse(users.active_session("anon:unrelated", sid))
                self.assertTrue(users.active_session(subject, sid))
                future = pool.submit(logout)
                self.assertTrue(entered.wait(2))
                with self.assertRaises(TimeoutError):
                    future.result(timeout=0.15)
            future.result(timeout=3)
        with registered_directory(service) as users:
            self.assertFalse(users.active_session(subject, sid))

    def test_sqlite_lookup_and_logout_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            public = root / "public"
            public.mkdir()
            (public / "index.html").write_text("Fictional test gateway")
            self.exercise(AccountsService(Config(root / "state", public)))

    @unittest.skipUnless(os.getenv("WEBOS_TEST_DIRECTORY_SERVICE"), "requires the disposable PostgreSQL issuer")
    def test_postgres_lookup_and_logout_order(self):
        from webos_accounts.postgres import PostgresAccountsService

        config = Config(Path(os.environ["WEBOS_TEST_ISSUER_DIR"]), Path(os.environ["WEBOS_TEST_PUBLIC_DIR"]),
                        origin="http://127.0.0.1:" + os.environ["WEBOS_TEST_ISSUER_PORT"])
        self.exercise(PostgresAccountsService(config, pg_service=os.environ["WEBOS_TEST_DIRECTORY_SERVICE"]))
