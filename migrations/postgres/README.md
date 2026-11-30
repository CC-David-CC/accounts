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

Install the package with its `postgres` extra. Start the loopback qualification server with `webos-accounts-dev --postgres-service SERVICE --web-root PUBLIC --state-dir PRIVATE --port PORT`. To exercise registration, restart, logout, guest lifetime and issuer binding through actual HTTP, run the Accounts unittest suite with `WEBOS_TEST_PG_SERVICE`, `WEBOS_TEST_ISSUER_DIR`, `WEBOS_TEST_PUBLIC_DIR` and `WEBOS_TEST_ISSUER_PORT`. Tests create uniquely named synthetic accounts in the disposable registry. The PostgreSQL qualification entry point currently covers registered identity. Deployments with account administration, credit renewal, chat or mail require those consumers to migrate as well.
