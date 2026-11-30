"""Transfer a managed WebOS SQLite registry into a virgin issuer-bound PostgreSQL registry."""

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from uuid import UUID

# Collection order also gives the foreign-key insertion order.
COLUMNS = {
    "am_role": "name",
    "am_permission": "name",
    "am_role_permission": "role permission",
    "am_mail_setting": "name",
    "am_reserved": "name",
    "accounts": "subject username password_hash created",
    "account_policy": "subject disabled generation",
    "registered_sessions": "token_digest record deadline",
    "am_membership": "subject role",
    "am_retained": "subject",
    "am_retiring": "subject",
    "am_avatar": "subject rgba",
    "am_reset_code": "subject digest expires generation",
    "am_requested_mail": "subject setting",
    "am_audit": "id at actor target operation outcome",
    "am_mail_binding": "subject account_id",
    "am_mail_creating": "subject",
    "am_mail_projected": "subject",
    "am_applied_mail": "subject setting",
    "account_credit_lifetime": "subject paid_through signup_pending decision_at",
}
OPTIONAL = {"am_mail_creating", "am_mail_projected", "am_applied_mail", "account_credit_lifetime"}
CATALOGS = {"am_role", "am_permission", "am_role_permission", "am_mail_setting", "am_reserved"}
METADATA = {"am_version", "account_policy_metadata"}
BLOBS = {"rgba", "digest"}


def checked(value, message):
    if not value:
        raise ValueError(message)


def rows_of(records):
    return sorted(
        (list(row) for row in records), key=lambda row: json.dumps(row, sort_keys=True, separators=(",", ":"))
    )


def normalize(name, row):
    values = list(row)
    for index, column in enumerate(COLUMNS[name].split()):
        if values[index] is None:
            continue
        if column in BLOBS:
            values[index] = base64.b64encode(bytes(values[index])).decode("ascii")
        elif column in ("disabled", "signup_pending"):
            checked(values[index] in (0, 1), "Invalid account switch in " + name)
            values[index] = bool(values[index])
        elif column == "record":
            values[index] = json.loads(values[index]) if isinstance(values[index], str) else values[index]
    return values


def capture(source):
    """Read one SQLite transaction. Returned material must stay on the database host."""
    checked(source.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed")
    checked(not source.execute("PRAGMA foreign_key_check").fetchall(), "SQLite has unresolved references")
    names = {
        r[0]
        for r in source.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'"
        )
    }
    checked(((set(COLUMNS) - OPTIONAL) | METADATA) <= names, "Required source tables are missing")
    checked(
        names <= set(COLUMNS) | METADATA,
        "Unmapped source table; finish the previous operation or migrate its facts",
    )
    checked(("am_mail_projected" in names) == ("am_applied_mail" in names), "Incomplete mail projection")
    for name in METADATA:
        checked(
            [r[1] for r in source.execute("PRAGMA table_info(" + name + ")")] == ["version"],
            "Unmapped source metadata column in " + name,
        )
        checked(
            source.execute("SELECT version FROM " + name).fetchall() == [(1,)],
            "Unknown source version in " + name,
        )
    contents = {}
    for name, columns in COLUMNS.items():
        if name not in names:
            continue
        checked(
            {row[1] for row in source.execute("PRAGMA table_info(" + name + ")")} == set(columns.split()),
            "Unmapped source column in " + name,
        )
        contents[name] = rows_of(
            normalize(name, row)
            for row in source.execute("SELECT " + ",".join(columns.split()) + " FROM " + name)
        )
    from cryptography.hazmat.primitives.asymmetric import ec

    for _, record, _ in contents["registered_sessions"]:
        key = record.get("key") if isinstance(record, dict) else None
        checked(
            isinstance(key, dict)
            and set(key) == {"crv", "kty", "x", "y"}
            and (key["kty"], key["crv"]) == ("EC", "P-256"),
            "Invalid session public key",
        )
        coordinates = []
        for field in ("x", "y"):
            value = key[field]
            checked(isinstance(value, str) and len(value) == 43, "Invalid session key coordinate")
            raw = base64.b64decode(value + "=", altchars=b"-_", validate=True)
            checked(
                len(raw) == 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == value,
                "Invalid session key coordinate",
            )
            coordinates.append(int.from_bytes(raw, "big"))
        ec.EllipticCurvePublicNumbers(*coordinates, ec.SECP256R1()).public_key()
    return contents


def source_connection(path, *, frozen=False):
    mode = "rw" if frozen else "ro"
    db = sqlite3.connect(Path(path).resolve(strict=True).as_uri() + "?mode=" + mode, uri=True, timeout=5)
    if not frozen:
        db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN IMMEDIATE" if frozen else "BEGIN")
    return db


def insert(db, table, columns, values, *, identity=False):
    from psycopg import sql

    if not values:
        return
    statement = sql.SQL("INSERT INTO {} ({}) {} VALUES ({})").format(
        sql.Identifier(*table.split(".")),
        sql.SQL(",").join(map(sql.Identifier, columns.split())),
        sql.SQL("OVERRIDING SYSTEM VALUE" if identity else ""),
        sql.SQL(",").join(sql.Placeholder() for c in columns.split()),
    )
    with db.cursor() as cursor:
        cursor.executemany(statement, values)


def unpack(name, rows):
    fields = COLUMNS[name].split()
    return [
        [base64.b64decode(v, validate=True) if fields[i] in BLOBS else v for i, v in enumerate(row)]
        for row in rows
    ]


def session_values(contents, accounts):
    result = []
    for digest, record, deadline in contents["registered_sessions"]:
        checked(
            set(record) == {"sub", "name", "sid", "kind", "key", "deadline", "_account_generation"},
            "Unknown retained session fields",
        )
        key = record["key"]
        checked(
            set(key) == {"crv", "kty", "x", "y"} and (key["crv"], key["kty"]) == ("P-256", "EC"),
            "Unknown session key",
        )
        checked(
            record["kind"] == "registered"
            and deadline == record["deadline"]
            and accounts.get(record["sub"]) == record["name"],
            "Retained session differs from account or deadline",
        )
        checked(str(UUID(record["sid"])) == record["sid"], "Invalid session identifier")
        result.append(
            [
                digest,
                record["sid"],
                record["sub"],
                record["_account_generation"],
                deadline,
                key["x"],
                key["y"],
            ]
        )
    return result


def snapshot_target(db, source):
    result = {}
    for name, cols in COLUMNS.items():
        if name == "accounts":
            stmt = "SELECT subject,username,password_hash,created FROM webos_identity.account"
        elif name == "account_policy":
            stmt = "SELECT subject,disabled,generation FROM webos_identity.account"
        elif name == "registered_sessions":
            stmt = """SELECT token_digest,jsonb_build_object('name',a.username,'kind','registered','sub',s.subject,'sid',s.sid,
              '_account_generation',s.account_generation,'deadline',s.deadline,
              'key',jsonb_build_object('crv','P-256','kty','EC','x',s.key_x,'y',s.key_y)), s.deadline
              FROM webos_identity.registered_session s JOIN webos_identity.account a USING(subject)"""
        else:
            table = (
                "webos_credit.account_lifetime"
                if name == "account_credit_lifetime"
                else "webos_management." + name
            )
            stmt = "SELECT " + ",".join(cols.split()) + " FROM " + table
        projected = rows_of(normalize(name, row) for row in db.execute(stmt))
        if name in source:
            result[name] = projected
        else:
            checked(not projected, "Unexpected destination data in " + name)
    return result


def apply(db, contents, *, origin, thumbprint):
    """Caller owns the transaction. A failed or rehearsed import rolls back all DDL and rows."""
    from psycopg import sql

    db.execute("SELECT pg_advisory_xact_lock(4831,713)")
    checked(
        db.execute("SELECT origin,key_thumbprint FROM webos_identity.authority").fetchall()
        == [(origin, thumbprint)],
        "Source issuer differs from the bound destination",
    )
    encoded = json.dumps(contents, sort_keys=True, separators=(",", ":")).encode()
    signature = hashlib.sha256(encoded).digest()
    existing = db.execute("SELECT source_digest FROM webos_identity.legacy_import").fetchone()
    counts = {name: len(rows) for name, rows in contents.items()}
    if existing:
        checked(existing[0] == signature, "Destination already accepted a different source")
        return {"status": "already-imported", "rows": counts}
    db.execute("LOCK TABLE webos_identity.account,webos_identity.registered_session IN ACCESS EXCLUSIVE MODE")
    checked(
        not db.execute("SELECT FROM webos_identity.subject LIMIT 1").fetchone(),
        "Destination already contains identity history",
    )
    for table in [
        "webos_credit.renewal_policy",
        "webos_management.am_bootstrap",
        "webos_management.am_audit",
    ]:
        checked(
            not db.execute("SELECT FROM " + table + " LIMIT 1").fetchone(),
            "Destination already has lifecycle state",
        )
    # Legacy installations can have an established username later added to am_reserved.
    # Exact imported mail requests also take precedence over today's signup defaults.
    db.execute("ALTER TABLE webos_identity.account DISABLE TRIGGER webos_registration_policy")
    policies = {
        subject: [disabled, generation] for subject, disabled, generation in contents["account_policy"]
    }
    names = {subject: name for subject, name, *_ in contents["accounts"]}
    checked(names.keys() == policies.keys(), "Each registered subject must have exactly one policy")
    insert(
        db,
        "webos_identity.account",
        "subject username password_hash created disabled generation",
        [row + policies[row[0]] for row in contents["accounts"]],
    )
    db.execute("ALTER TABLE webos_identity.account ENABLE TRIGGER webos_registration_policy")
    historical = set()
    for _, _, actor, target, _, _ in contents["am_audit"]:
        for value in (actor, target):
            if value and value.startswith("user:") and value not in names:
                checked(str(UUID(value[5:])) == value[5:], "Invalid historical account subject")
                historical.add(value)
    insert(db, "webos_identity.subject", "subject", [[value] for value in sorted(historical)])
    insert(
        db,
        "webos_identity.registered_session",
        "token_digest sid subject account_generation deadline key_x key_y",
        session_values(contents, names),
    )
    for name in contents:
        if not name.startswith("am_"):
            continue
        if name in CATALOGS:
            # The source may contain an operator-added reserved name. Verify the
            # complete catalog below, including extra or missing role permissions.
            if name == "am_reserved":
                defaults = {v for (v,) in db.execute("SELECT name FROM webos_management.am_reserved")}
                insert(
                    db,
                    "webos_management.am_reserved",
                    "name",
                    [r for r in contents[name] if r[0] not in defaults],
                )
            continue
        insert(
            db,
            "webos_management." + name,
            COLUMNS[name],
            unpack(name, contents[name]),
            identity=name == "am_audit",
        )
    bootstrap = [
        target
        for _, _, actor, target, op, outcome in contents["am_audit"]
        if actor == "operator" and op == "bootstrap" and outcome == "ok"
    ]
    checked(
        len(bootstrap) == 1 and bootstrap[0] is not None, "Expected one recorded management bootstrap subject"
    )
    insert(db, "webos_management.am_bootstrap", "singleton initial_subject", [[True, bootstrap[0]]])
    next_id = max(row[0] for row in contents["am_audit"]) + 1
    db.execute(
        sql.SQL("ALTER TABLE webos_management.am_audit ALTER COLUMN id RESTART WITH {}").format(
            sql.Literal(next_id)
        )
    )
    if "account_credit_lifetime" in contents:
        checked(
            {r[0] for r in contents["account_credit_lifetime"]} == set(names),
            "Credit lifetime missing for an account",
        )
        insert(
            db,
            "webos_credit.account_lifetime",
            COLUMNS["account_credit_lifetime"],
            contents["account_credit_lifetime"],
        )
        db.execute("INSERT INTO webos_credit.renewal_policy VALUES(true)")
    db.execute("SET CONSTRAINTS ALL IMMEDIATE")
    restored = snapshot_target(db, contents)
    for table in contents:
        checked(restored[table] == contents[table], "Destination differs from source in " + table)
    insert(db, "webos_identity.legacy_import", "singleton source_digest", [[True, signature]])
    return {
        "status": "verified",
        "rows": counts,
        "historicalSubjects": len(historical),
        "exactSourceReconstruction": True,
        "bootstrapPreserved": True,
        "nextAuditId": next_id,
    }
