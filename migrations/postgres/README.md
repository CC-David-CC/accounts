# Registered WebOS identity

The Accounts HTTP issuer can use PostgreSQL for registered users and their retained sessions. Passwords follow the existing Argon2id policy. The client holds the private half of its proof key. Guest sessions and one-use challenges expire in the issuer process. The HTTP certificate, challenge and renewal formats are shared with the existing issuer.

| Relation | Candidate keys | Dependency |
| --- | --- | --- |
| authority | singleton | The single issuer determines origin, key thumbprint and schema version. |
| account | subject, username | Each identifies one current password hash, creation time, policy generation and disabled flag. |
| registered_session | token digest, session UUID | Each identifies one subject, generation at issue, expiry and proof public key. One account can have multiple sessions. |

The account has a single current policy. Each session has one key and one expiration. Independent collections such as team memberships and permissions belong in separate relations. A session references the immutable subject, including when a username later becomes available again. Generation is captured at issuance so a later policy change invalidates existing sessions.

## Qualification setup

Use a disposable database with a schema owner and a separate runtime login. Apply `001_registered_identity.sql` once under the owner and run `002_bind_authority.psql` with psql variables `runtime_role`, `origin` and `thumbprint`. Use the existing public-key thumbprint from the private issuer. Supply a libpq service profile using TLS verification and a private password file. Give the runtime role only its database and schema privileges. Keep the private ES256 issuer key at mode 0600 in a private directory at mode 0700.

Install the package with its `postgres` extra. Start the loopback qualification server with `webos-accounts-dev --postgres-service SERVICE --web-root PUBLIC --state-dir PRIVATE --port PORT`. To exercise registration, restart, logout, guest lifetime and issuer binding through actual HTTP, run the Accounts unittest suite with `WEBOS_TEST_PG_SERVICE`, `WEBOS_TEST_ISSUER_DIR`, `WEBOS_TEST_PUBLIC_DIR` and `WEBOS_TEST_ISSUER_PORT`. Tests create uniquely named synthetic accounts in the disposable registry. The PostgreSQL qualification entry point currently covers registered identity. The WebOS gateway also supports the management schema below. Credit renewal, registered chat and managed mail still require their SQLite consumers to migrate.

## Account Management and immutable subjects

Apply the numbered migrations through 007. Use the schema owner for DDL. In 004 supply a backend-only `management_role` distinct from the issuer role. In 005 supply the independently verified immutable `owner_subject`. Running bootstrap again for that subject preserves subsequent role decisions. Use the owner-only `webos_management.change_role(subject, role_name, grant_role)` to grant or revoke a moderator or administrator. An active administrator must remain. The issuing login cannot grant roles. The management login can record requested mail policy. Mail delivery and reconciliation have separate service owners.

Enable `WEBOS_ACCOUNT_MANAGEMENT=1` on the gateway and pass `--postgres-management-service SERVICE` together with its PostgreSQL issuer options. Both services must point to the same database. The existing signed gateway carries personal and admin requests, and the existing reset form redeems a single-use code. To include the PostgreSQL management integration test, set `WEBOS_TEST_MANAGEMENT_SERVICE` and `WEBOS_TEST_ADMIN_FIXTURE` with a private synthetic JSON object containing `username` and `password`.

| Relation or relationship | Candidate keys and dependencies |
| --- | --- |
| subject | The immutable subject is the key. Retirement preserves the identifier. Registration reserves a new subject even when a human-readable name is reused. |
| am_role, am_permission, am_mail_setting, am_reserved | Each is an independent, single-column set keyed by its name. |
| am_membership, am_role_permission | The subject–role pair determines membership. The role–permission pair determines a role's grants. A permission follows the specific role to which it was granted. |
| am_requested_mail | The subject–setting pair determines a requested capability. Roles and mail settings vary independently for the same subject. |
| am_retained, am_retiring, am_avatar | Each relation is keyed by subject. The first two record independent lifecycle decisions. Each avatar has one byte string. |
| am_reset_code | Subject and digest are both candidate keys. Each code has one expiration and one policy generation. |
| am_bootstrap, am_audit | The singleton bootstrap row records its original subject. The audit event ID determines actor, target, time, action and outcome, including repeated decisions. |

To reconstruct a user's permissions, join membership to role permissions on role and project distinct permissions. Read requested mail settings by subject independently. A Cartesian product of those two result sets would invent per-permission mail decisions. Repeated mail or role rows violate their respective pair keys. The two management SQL views project the single authoritative account relation. The password, suspension and generation writes go to that same account row.
