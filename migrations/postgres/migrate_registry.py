"""Rehearse or commit a stopped gateway's managed account registry on its own server."""

import argparse
import fcntl
import json
import os
from contextlib import closing
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import serialization
from import_registry import apply, capture, source_connection
from webos_accounts import jose


def migrate(root, service, action):
    marker = json.loads((root / "development.json").read_text())
    if (marker.get("schema"), marker.get("status"), marker.get("accountRegistry", "sqlite")) != (
        "webos-development-state/2",
        "ready",
        "sqlite",
    ):
        raise ValueError("Expected a ready SQLite gateway state")
    identity = root / "identity"
    key = serialization.load_pem_private_key((identity / "issuer.pem").read_bytes(), password=None)
    if key.curve.name != "secp256r1":
        raise ValueError("Expected a P-256 gateway issuer")
    fingerprint = jose.thumbprint(jose.public_jwk(key))
    with closing(source_connection(identity / "accounts.sqlite3", frozen=True)) as sqlite:
        contents = capture(sqlite)
        with psycopg.connect(service=service, connect_timeout=5) as db:
            db.execute("SET LOCAL lock_timeout='5s'")
            result = apply(db, contents, origin=marker["origin"], thumbprint=fingerprint)
            if action == "rehearse":
                db.rollback()
            else:
                db.commit()
    return dict(result, action=action, issuerBindingVerified=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("rehearse", "commit"))
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--migration-service", required=True)
    args = parser.parse_args()
    with os.fdopen(os.open(args.state_root / ".development.lock", os.O_RDWR | os.O_NOFOLLOW), "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = migrate(args.state_root, args.migration_service, args.action)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        raise SystemExit("The gateway still owns this state root") from None
    except psycopg.Error as exc:
        raise SystemExit("Registry import failed with SQLSTATE " + str(exc.sqlstate)) from None
