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

## Transition from a managed SQLite gateway

Apply 008 to the dedicated issuer database with the migration owner. It adds the following relations.

| Facts | Candidate keys and dependencies |
| --- | --- |
| Mailbox binding | Subject and provider account ID each identify the binding. Creation in progress and projection confirmed are separate subject-keyed facts. A confirmed empty mailbox policy has a projection row and zero applied settings. |
| Requested and applied settings | Each set is keyed by (subject, setting). A requested change can be awaiting application. Read the two sets independently. |
| Credit lifetime | Subject determines the current paid-through time, signup delivery state and pending renewal decision. The singleton enrollment policy applies the existing four-hour initial period to new signups. Retention and outstanding renewal decisions have a shared transaction lock. |
| Source receipt | One issuer database accepts one source snapshot. The owner-only digest includes the registered account hashes, session records, management and lifecycle facts. |

Stop the gateway and its account maintenance writers and take the paired rollback checkpoint before committing. Run this on the source server with the Accounts PostgreSQL dependencies installed. The migration role must own the target relations. The command holds the gateway file lock and a SQLite write reservation through the PostgreSQL transaction. It verifies the gateway origin and signing key against the destination and compares the source with the reconstructed records. Unknown source schemas and conflicting catalog grants require a review.

```sh
python3 migrate_registry.py rehearse --state-root "$STATE_ROOT" --migration-service "$MIGRATION_SERVICE"
python3 migrate_registry.py commit --state-root "$STATE_ROOT" --migration-service "$MIGRATION_SERVICE"
```

An identical source retry returns the original acceptance status. A different source fails after acceptance. Keep the previous gateway stopped until its replacement and dependent services are ready. The import command leaves gateway configuration, file storage and protected issuer keys with their existing owners.

The HTTP transition regression runs against two consecutive issuers on one loopback origin. Set `WEBOS_TEST_ISSUER_PORT`, `WEBOS_TEST_CUTOVER_SERVICE` and `WEBOS_TEST_REGISTRY_IMPORTER`. The last variable names the fixture operator executable. It receives the stopped synthetic SQLite path, origin and public key thumbprint and returns after committing to the empty test database. The test keeps the client key and session tokens in memory while replacing the issuer process.

## Paid account time

After Accounts 008 and Ledger 007, apply Accounts 009 and 010 under the migration owner.
Supply separate issuer and maintenance roles to 010. For a new enrollment, the
operator runs `enable_credit_renewal.psql` after the issuer and treasury are bound.
That operation backfills existing subjects once. A migrated enrollment preserves
its accepted paid-through times and signup markers.

The subject determines its current paid-through time, pending signup and claimed
decision time. Retention, service cleanup, and credit movements have independent
keys. A successful signup creates one trial-wallet movement. A renewal uses the
subject and the due period as its business key. Concurrent workers recheck that
exact period inside the transaction. A retirement returns only unused trial
credits, revokes the registered sessions and generation, and enters the existing
subject-specific cleanup queue. An unresolved hold defers retirement. Keep final
mail, Chat and Files cleanup attached to the same immutable subject before
releasing a username.

Configure the gateway with `WEBOS_CREDIT_RENEWAL=1` and its accepted PostgreSQL
issuer and Ledger services. The timer has a separate `WEBOS_POSTGRES_RENEWAL_SERVICE`.
Its preview is read-only. Reset processes each due period independently and
reports any deferred decision or outstanding service cleanup for retry.

Migrations 014 and 015 record published signup offers, the offer accepted by each person and the recovery deadline for an unfunded period. Apply Ledger migration 011 before them and Storage migration 052 before publishing an offer. A signed Treasury operator reviews and publishes the number of four-hour periods and recovery days. Registration checks the displayed offer at commit. Each additional promised renewal reserves 200 trial CC. Earlier accounts retain their paid-through dates. An account in recovery can export its files and can confirm a funded renewal in Ledger. The renewal timer and the browser use the same person-and-period reference.
# Mail policy projection

The WebOS subject and the provider account ID are both candidate keys of a
mailbox binding. Requested settings and applied settings each use the pair of
subject and setting as their key. The two sets can change independently.
A projection marker distinguishes an applied empty set from an unacknowledged
projection. A creation journal tracks a provider allocation before the binding
commits. Mail retirement is a separate acknowledgement keyed by immutable subject.
Joining the binding to each set separately reconstructs it without pairing every
request with every applied setting. Provider credential material stays in the
existing operator credential store.

Migrations 011 and 012 expose this projection to the mail worker without
granting login or password access. Account Management can inspect applied
settings. The worker serializes with management and retirement. The separate
mail receipt is committed after the provider acknowledges withdrawal.
Run `tests/postgres_mail_control.psql` with the scoped mail and management roles.

### New signup grant

Install Ledger 012 before 018. Existing offers keep their 10,000 CC grant. The next replacement offer requires the signed Treasury workflow and a review of 100,000 trial CC. The offer published at registration determines the enrollment amount, even if grant completion is delayed. A stale registration must refresh its offer. No additional credit is granted to existing accounts.

Deploy the offer-aware Ledger client and gateway before changing the offer. Keep the current period and recovery settings unless a separate policy change was approved. Confirm the public signup amount and welcome grant agree after publication. Preserve the enrollment table and historical offers across rollbacks.

### Raise the grant for future accounts

After 018, install Ledger 013 and the matching Ledger gateway, then apply 019. The current offer stays in force. The next proposal is 10,000,000 trial CC. In Ledger, the signed-in Treasury operator reviews the proposed amount, period count, renewal reserve and recovery days before publishing. An old registration form must refresh to accept the new offer. A pending signup that already accepted the earlier offer keeps its original amount, as does a retry of a posted grant. Do not update previous offers or balances. Keep both expanded constraints for historical enrollments.
