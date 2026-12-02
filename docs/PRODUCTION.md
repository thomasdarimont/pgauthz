# Production Hardening

A checklist and role-recipe guide for running pgauthz outside the demo. The
demo defaults favor convenience; this page is what to change before exposing
the engine to real traffic. Deeper background is in
[ARCHITECTURE.md](ARCHITECTURE.md) (security model, deployment topologies),
[DEVELOPMENT.md](DEVELOPMENT.md) (JWT/operations), and
[DESIGN.md](DESIGN.md) (rationale).

## Deployments

Two deployments ship in [`deploy/`](../deploy): the **Helm chart**
([`deploy/helm/pgauthz`](../deploy/helm/pgauthz/README.md)) on CloudNativePG —
replicas, synchronous replication, failover, managed roles, NetworkPolicies,
the migration Job, the optional OPA sidecar and the derived-relations worker —
and a **Docker Compose deployment** for one host
([`deploy/compose`](../deploy/compose/README.md)): PostgreSQL behind a
read-only and a writer `pgauthzd`, an idempotent `migrate` service that also
sets the service-role passwords, and the `derived` / `opa` profiles. Both are
built from the same two images (`pgauthz-migrations`, `pgauthz-pgauthzd`) and
both default to the production profile. The compose files in the repository
root are the development stack this page's `.env` section refers to.

## Configuration

Customize the deployment through a `.env` file rather than editing the compose
files or SQL — copy the template and edit:

```bash
cp .env.example .env
# edit .env: passwords, JWT, condition timeout, ...
docker compose down -v && ./init.sh   # fresh DB so initdb applies the passwords
```

`docker compose` reads `.env` automatically, and the helper scripts (`env.sh`,
`init.sh`) source it too. The real `.env` is **gitignored** — keep secrets out
of version control, and prefer a secret manager in real production. Every knob
defaults to the demo value, so an unset variable is never a surprise. Each
setting and its default is documented in
[`.env.example`](../.env.example); the relevant ones are called out in the
sections below.

Two things flow at *different* times: service-role **passwords** are applied
when the database is first initialized (so set them before the first
`./init.sh`; to rotate, recreate with `down -v`), while the condition
`statement_timeout` and an optional `authz_contextual_reader` grant are applied
by `init.sh` on every run.

## Before-production checklist

- [ ] **Configure via `.env`** (copy `.env.example` → `.env`) rather than
      editing files. `docker compose` and the helper scripts read it; the real
      `.env` is gitignored. See [Configuration](#configuration).
- [ ] **Change every default password** in `.env`: `PG_PASSWORD` (superuser),
      `AUTHZEN_DIRECT_PASSWORD`, `PGAUTHZD_RW_PASSWORD`. The service-role
      passwords are applied at first DB init, so set them before the first
      `./init.sh` (to change them later: `docker compose down -v && ./init.sh`).
- [ ] **Never host-expose pgauthzd's internal callback listeners.** pgauthzd is
      the external front door; the read callback runs a full reader role and the
      write callback runs as `authz_writer`, and both are reached **only** by
      OPA's callback (service token + optional mTLS, no host port). See
      [Network exposure](#network-exposure).
- [ ] **Decide the AuthZEN subject policy.** Keep `ALLOW_SUBJECT_OVERRIDE=false`
      (token-only) unless the caller is a trusted PEP. See [AuthZEN subject policy](#authzen-subject-policy).
- [ ] **Keep OPA reads token-only.** Leave `REQUIRE_TOKEN_FOR_READS=true`
      (default) unless OPA sits behind a trusted PEP; otherwise any caller could
      ask for an arbitrary subject. See [OPA read subject policy](#opa-read-subject-policy-require_token_for_reads).
- [ ] **Grant `authz_contextual_reader` only to trusted callers** (it lets a
      caller inject ephemeral tuples into a decision). It is granted to no one
      by default. See [Role recipes](#role-recipes). On pgauthzd, keep
      `CONTEXTUAL_TUPLES=trusted-peps` (default) or set `off`; see
      [Contextual tuples policy](#contextual-tuples-policy).
- [ ] **Set a real JWKS / JWT issuer / audience** (`JWKS_URL`, `JWT_ISSUER`,
      `JWT_AUDIENCE`) for OPA and the AuthZEN services. The AuthZEN services can
      trust several issuers at once via `JWT_ISSUERS` (JSON array of
      `{issuer, audience, jwks_url|jwks_file}`; the token's `iss` selects the
      validator — legacy single-issuer envs still work). pgauthzd **refuses to
      start** when an issuer has no audience (a token minted for another API
      would otherwise pass); `ALLOW_MISSING_AUDIENCE=true` is the alarming
      override for development. Under `DEPLOYMENT_ENVIRONMENT=production` it
      is **refused**: pgauthzd does not start and the Helm chart does not
      render with it set, even when every issuer pins an audience, so the
      override cannot lie dormant in a production manifest.
- [ ] **Decide on sender-constrained tokens (DPoP).** The default
      (`DPOP=optional`) keeps bearer tokens valid. Where the identity
      provider can bind tokens to a client key, set `DPOP=required` (or
      `"dpop":"required"` on the issuer), narrow `JWT_SIGNING_ALGS`, name
      the public URLs in `DPOP_BASE_URLS`. With several instances give
      pgauthzd its state store (`STATE_DATABASE_URL`: a small writable
      database of its own) so a used proof is refused by all of them, and
      set `DPOP_ENABLED=true` on the console. See
      [pgauthzd → Authentication](../pgauthzd/README.md#authentication).
- [ ] **Bind every issuer to its stores and roles** (multi-tenant AuthZEN).
      An issuer without a `stores` binding can reach **every** store; without a
      `db_roles`/`client_db_roles` binding it can claim any reader role. Set
      the bindings per issuer in `JWT_ISSUERS` and enforce completeness with
      `REQUIRE_STORE_BINDING=true` and `REQUIRE_DB_ROLE_BINDING=true` — the
      service then refuses to start with an unbound issuer instead of running
      unrestricted. With several issuers an unbound one already fails startup;
      under `DEPLOYMENT_ENVIRONMENT=production` the `ALLOW_UNBOUND_MULTI_ISSUER`
      override is refused outright, and `doctor --profile production` warns
      about a single unbound issuer. See [authzen/README.md → Multi-Store](../pgauthzd/README.md).
- [ ] **Configure per-app DB roles on both AuthZEN services** (multi-tenant).
      Both services enforce database-level per-application namespace isolation
      on reads: `pgauthzd-decision` assumes the derived role itself
      (`DB_ROLE_CLAIM` / `CLIENT_DB_ROLES` → `SET LOCAL ROLE`), and
      `pgauthzd-opa` forwards it to OPA (`input.db_role`), which passes it to
      the pgauthzd read callback as `X-PGAuthz-Role`; pgauthzd validates it and
      `SET LOCAL ROLE`s to it for the request. For the OPA path, also set
      `DB_ROLE_CLAIM` on the **OPA**
      service so token-mode requests derive the role from verified claims.
      With no role configured, reads run as the fixed full-reader role.
- [ ] **Keep `authz_sharer` (and `p_performed_by`) behind a trusted tier.**
      `authz.grant` / `authz.revoke` take the acting user as a parameter and
      check that *that* user may share; they cannot verify who is calling.
      Grant `authz_sharer` only to a backend that authenticates its users
      (pgauthzd derives the actor from the token), never to end-user
      database sessions — see the trust-boundary note in
      [API.md](API.md#grant--revoke--share-on-behalf-of-an-actor).
- [ ] **Run the production profile: gate search, explain and watch.**
      `search/subject|resource|action` enumerate the access graph ("who can
      access X?" — strictly more than "can *I* access X?"), native explain
      reveals model structure and resolution traces, and watch streams every
      grant/revoke. All three are open to any authenticated caller by default
      (development ergonomics, back-compat). Set
      `DEPLOYMENT_ENVIRONMENT=production` plus `SEARCH_REQUIRED_ROLE` and
      `EXPLAIN_REQUIRED_ROLE`, and `WATCH_REQUIRED_ROLE` if watch is enabled
      (an unset watch role disables the changefeed on the public listener,
      which is a valid production mode; `"*"` never is). Roles are
      auditor-grade, e.g. `authz_auditor`, matched through `JWT_ROLES_CLAIM`.
      With the production label pgauthzd **refuses to start** with an open
      search/explain surface or a `"*"` watch, and the Helm chart refuses to render it
      (`deploymentEnvironment` + `diagnostics.*`; `values-production.yaml`).
      `ALLOW_OPEN_DIAGNOSTICS=true` / `diagnostics.allowOpenInProduction` is
      the deliberately alarming override.
- [ ] **Schedule audit-partition maintenance and retention.** See
      [Audit retention](#audit-retention).
- [ ] **Treat `authz_recorder` (and the `RECORDER_ROLE` JWT claim) as a
      PEP-only credential.** Events are what a recorder claims happened and
      temporal gates decide on them, so whoever can record can satisfy a
      prior-approval gate, lock a principal out, or spend a quota. Issue the
      role/claim to your enforcement points and ingestion services — never
      to end-user-facing clients or tokens end users can obtain (the same
      rule as `authz_writer`, which inherits it). Narrow each recorder with
      `grant_recorder_actions` to the actions it owns and pin sensitive gate
      clauses to a `recorded_by` allowlist. See
      [ADR 0012 → trust model](adr/0012-action-log.md#3-trust-model-for-recorded-events).
- [ ] **Feed gate-relevant events through an outbox + consumer, not fire-and-
      forget.** A lost `response` under-counts a cap; a premature one
      over-counts. Publish from an outbox row written in the business
      transaction, consume with at-least-once delivery and idempotency keys,
      dead-letter content rejections (never drop them — an undeclared action
      means "publish the model first"), and alert on dead letters and on
      ingestion lag. Reference: [`examples/events/`](../examples/events/README.md).
- [ ] **If you feed the action log, schedule its partitions and set the
      backdate bound.** `SELECT authz.ensure_event_partitions()` next to the
      audit partitions; `authz.event_max_backdate` (default 24 h) to your
      queue's worst-case delivery lag; retention via
      `drop_event_partitions_before` — keep it ≥ the longest gate window once
      gates exist. See [Action log retention](#action-log-retention).
- [ ] **Schedule `cleanup_expired_tuples` if you use tuple expiry.** Expired
      grants stop granting instantly (RLS-enforced) but occupy storage until
      garbage-collected; the cleanup is audited and time-travel stays exact.
      A daily run with a small grace (e.g. `SELECT
      authz.cleanup_expired_tuples(NULL, '1 day')`) keeps recent expiries
      inspectable in the live table.
- [ ] **Tune the condition `statement_timeout`** for your slowest legitimate
      operation. See [Condition (ABAC) policy](#condition-abac-policy).
- [ ] **Decide your replica-consistency policy** (which checks must hit the
      primary). See [Replica consistency](#replica-consistency).
- [ ] **Run >= 2 database instances and pick a failover RPO.** Automatic
      failover needs a standby; synchronous replication avoids losing an acked
      grant/revoke. Ensure clients retry writes during promotion. See
      [High availability & failover](#high-availability--failover-the-write-path).
- [ ] **Review namespace grants.** If you use namespaces, grant
      `namespace_access` per type so reads/writes are scoped. For per-app
      isolation over the pgauthzd write path, issue per-app DB roles and set
      `DB_ROLE_CLAIM` (pgauthzd validates the role and `SET LOCAL ROLE`s to it
      per request) — see [DEVELOPMENT.md → Per-app namespace isolation](DEVELOPMENT.md#per-app-namespace-isolation-over-the-pgauthzd-write-path).

## Adoption path: the minimal profile

External reviews keep reconstructing the same rollout advice from the
checklist above, so here it is in one place. pgauthz is a security-critical
component with a wide feature surface; the safe first deployment uses almost
none of it.

1. **One domain, one store, one model.** Start with a single, non-critical
   authorization domain — project or document membership, say — in its own
   store, with the existing authorization code kept as the fallback. Call
   both for a while and log disagreements (the pgauthzd
   [decision log](#decision-log) is the record on this side) before pgauthz
   becomes the authority for that domain. Add domains one at a time.
2. **The default stack, nothing optional.** Application → pgauthzd →
   PostgreSQL. No OPA overlay (`OPA_URL` unset), `ALLOW_SUBJECT_OVERRIDE=false`
   (the token subject is the subject), no contextual tuples
   (`AUTHZ_CONTEXTUAL_READER_GRANTEE` unset), no temporal gates or action log
   until a use case asks for history, search and explain either role-gated
   or unused, no replica freshness tokens until you run replicas. Each of
   these is a trust-boundary decision; defer the decision rather than
   defaulting it.
3. **The production profile from day one.** `DEPLOYMENT_ENVIRONMENT=production`
   makes the documented "never in production" rules enforceable: startup
   refuses open search/explain, a `"*"` watch role, `ALLOW_MISSING_AUDIENCE`
   and `ALLOW_UNBOUND_MULTI_ISSUER`; the Helm chart refuses to render the same
   states. Add `REQUIRE_STORE_BINDING=true` and `REQUIRE_DB_ROLE_BINDING=true`
   so bindings are required rather than warned about, and run
   `pgauthzd doctor --profile production` in the pipeline that promotes a
   config.
4. **Review every database role.** Application roles must not read the base
   tables, inherit an administrative role, hold a privileged connection
   string, or reach the database except through the intended tier. The
   [role recipes](#role-recipes) are the reference; `tests/sql/test_users.sql`
   creates one login per application role so the boundaries can be probed
   from `psql` in your own environment.
5. **Run the adversarial cases against your deployment.** Most of what a
   reviewer asks for already exists as a suite; the point is to run them
   against the configuration you will ship, not only in this repository's CI.

   | Adversarial case | Covered by |
   |---|---|
   | Cross-store and cross-namespace reads and writes | `tests/sql/tests_namespace.sql`; Go `TestIssuerStoreBinding` (`pgauthzd/internal/api/store_test.go`) |
   | Cross-issuer tokens, unbound issuers, store and role bindings | Go `pgauthzd/internal/config/config_test.go` (binding, audience, production-profile tests), `TestIssuerDBRoleBinding` (`dbrole_test.go`) |
   | Caller-supplied subject or audit attribution | Go `subject_test.go`, `native_write_test.go` |
   | Role-header forwarding on the OPA callback | `tests/test-opa.sh` (with the OPA overlay only) |
   | Expired tuples, including revival through session state | `tests/sql/tests_expiry.sql` (migration 0006, finding F11) |
   | Cycles, depth limits, diamond and converging graphs | `tests/sql/tests_recursion.sql`, `tests_resolver_shapes.sql`, `tests_memo_property.sql`, `tests_readonly.sql` (on a standby) |
   | Unknown or erroring conditions, missing context, exclusions | `tests/sql/tests_contextual.sql`, `tests_decision_tristate.sql`, `tests_intersection.sql`, `tests_condition_lang.sql` |
   | Decision-cache bypass and per-role partitioning | `tests/test-opa.sh` (`no_cache` checks; OPA overlay only) |
   | Cursor tampering on paginated search | Go `pgauthzd/internal/api/cursorseal_test.go` |
   | Replica lag, failover, lossy promotion | `tests/test-replication.sh`, `tests/test-scaling.sh`, `deploy/helm/pgauthz/failover-test.sh`, `tests/sql/tests_freshness.sql` |

   What is **not** covered yet: failure drills and scale on real hardware
   (see [Scale & supported limits](#scale--supported-limits)).
6. **Get an independent review.** The self-audit is preparation for one,
   not a substitute. Hand the reviewer the exact migrations, `roles.sql`,
   the rendered manifests and `.env` you will run, and the
   [standing ask for an external auditor](SECURITY-AUDIT.md#for-an-external-auditor).

## Role recipes

All application access goes through `SECURITY DEFINER` functions owned by the
non-superuser `authz_owner`; app roles never touch tables directly. Roles are
created and granted in `db/security/roles.sql`.

**Application roles (NOLOGIN — used via `SET ROLE` or inheritance):**

| Role | Grants | Inherits |
|---|---|---|
| `authz_reader` | `check_access`, `check_access_with_context`, `list_objects/subjects/actions`, batch checks, `validate_condition`, `explain_access` | — |
| `authz_contextual_reader` | `check_access_with_contextual_tuples*` (inject ephemeral tuples) | — |
| `authz_auditor` | `audit_check_access`, `audit_list_*`, `watch_changes`, `list_events` | `authz_reader` |
| `authz_recorder` | `record_event` / `record_events_jsonb` / `reserve_event` — feed the action log ([ADR 0012](adr/0012-action-log.md)) and nothing else. **Security-sensitive PEP role:** recorded events drive temporal gates, so a recorder can move a gate; grant it to enforcement points and ingestion services only, never to end-user-facing clients (see the checklist) | — |
| `authz_writer` | `write_tuple`/`delete_tuple` + batch ops | `authz_reader`, `authz_recorder` |
| `authz_admin` | store/model/namespace management, recorder allowlists (`grant_recorder_actions`), `ensure_audit_partitions` / `ensure_event_partitions` / `drop_event_partitions_before`, `find_redundant_tuples` | `authz_writer`, `authz_auditor` |
| `authz_owner` | owns the schema + objects (definer context) | — |
| `authz_eval` | **zero grants** — the condition-evaluation sandbox | — |

**Connection (LOGIN) roles** — what each component authenticates as:

| Component | Connects as | Effective role(s) | Notes |
|---|---|---|---|
| pgauthzd-decision (Go, :8090, `decision-only`) | `authzen_direct` | inherits `authz_reader` (optional `SET LOCAL ROLE` to a per-app role) | Read-only front door; direct pgx, no OPA. Dedicated non-superuser login. |
| pgauthzd-opa (Go, :8091, OPA-fronted — `OPA_URL` set) | `authzen_direct` | `authz_reader` default (`SET LOCAL ROLE` per-app) | Front door that consults its OPA sidecar; also hosts the internal read callback OPA calls back into for the graph. |
| pgauthzd-full write callback (internal, `full`) | `pgauthzd_rw` | inherits `authz_writer` (per-app `SET LOCAL ROLE`) | Writer instance; applies writes natively via pgx (no authenticator / `SET ROLE` dance — it connects directly as its writer role). The **callback listener** does no JWT verification of its own — it trusts OPA (its upstream policy sidecar) over the shared service token + `X-PGAuthz-Role`. Internal-only, no host port. (pgauthzd is the external front door; its `/pgauthz/v1/write` API validates the JWT + writer role.) |
| Backend writers (your app) | a login role granted `authz_writer` (or the writer API with a `role=authz_writer` JWT) | `authz_writer` | |
| Admin tooling | a login role granted `authz_admin` | `authz_admin` | Store/model/namespace changes. |

**When to grant `authz_contextual_reader`.** Contextual-tuple checks let the
caller inject the very grant being tested, so the privilege is separate. Grant
it **only** to a trusted PDP/backend role that constructs contextual tuples
from legitimate request context — e.g. a backend that already authenticates
its callers. **Never** grant it to `authz_reader`, `authzen_direct`, or any role
reachable by untrusted clients. Set `AUTHZ_CONTEXTUAL_READER_GRANTEE` in `.env`
and `init.sh` applies the grant, or do it manually:

```sql
GRANT authz_contextual_reader TO <your_trusted_backend_role>;
```

## Network exposure

- **pgauthzd is the external front door** — for reads *and* writes; it validates
  the JWT. OPA is an **internal policy sidecar** reachable only by pgauthzd (and
  pgauthzd's own callback listeners, which OPA calls back into, have no host
  port). Expose pgauthzd's front-door ports; keep OPA and the callback listeners
  on an internal network. An external Nginx/LB may front pgauthzd itself.
- **Read and write callbacks are isolated by DB role.** The read callback runs a
  read-only role (`authz_reader`; no write grants — structurally cannot mutate);
  the write callback runs as `authz_writer` and is reachable only by OPA's
  callback. A bug in the read policy therefore cannot escalate to a write.
- **Read-only deployments:** omit the `full`/writer instance and leave
  `NATIVE_WRITE_URL` unset — OPA's write rule returns
  `{"allowed": false, "error": "writes_disabled"}`.
- See [ARCHITECTURE.md → Deployment View](ARCHITECTURE.md#7-deployment-view).

### Edge TLS / mTLS

**pgauthzd is the front door** and OPA is an internal sidecar — clients never
reach OPA directly, so **never publish OPA's port** (the compose overlays and
the Helm chart already keep it internal; a `NetworkPolicy` restricts it to
pgauthzd). Transport security splits across the hops:

- **Edge (client → pgauthzd):** terminate TLS in any ordinary reverse proxy /
  load balancer / ingress in front of pgauthzd (the Helm chart ships an ingress
  template). Nothing pgauthz-specific is needed at the edge — pgauthzd
  authenticates end users itself via the JWT. This is also the place for rate
  limiting and IP allow-lists.
- **Internal hops (pgauthzd → OPA → native callback):** prefer mesh-provided
  mTLS where available; without a mesh, the callback listener has built-in
  mTLS — set `INTERNAL_TLS_CERT` / `INTERNAL_TLS_KEY` / `INTERNAL_CLIENT_CA`
  and it serves HTTPS and **requires + verifies** a client certificate chained
  to the pinned CA, layered under the `INTERNAL_SERVICE_TOKEN` gate.
- **OPA's management surface** (`/v1/policies`, `/v1/config`, raw `/v1/data`,
  `/v1/data/system`) is gated in-policy by `system_authz.rego` and by network
  isolation — with no external callers there is no OPA edge to protect.

> A standalone nginx "OPA edge proxy" template used to live in `gateway/` for
> the legacy expose-OPA-directly topology; it was removed with that topology
> (git history: `gateway/nginx.conf`).

## Secrets, passwords, and JWT

- Replace all `authz` dev passwords via `.env` (`PG_PASSWORD`,
  `AUTHZEN_DIRECT_PASSWORD`, `PGAUTHZD_RW_PASSWORD`) — see
  [Configuration](#configuration). Store secrets in your platform's secret
  manager, not in committed files.
- Configure JWT verification on OPA and the AuthZEN services: `JWKS_URL` (or
  `JWKS_FILE`), `JWT_ISSUER`, `JWT_AUDIENCE`, and optionally `REQUIRED_SCOPE`.
  See [DEVELOPMENT.md → JWT](#jwt-signature-verification-asymmetric--jwks).

### JWT signature verification (asymmetric / JWKS)

Real issuers sign tokens with a private key and publish the public key at a
`jwks_uri`. Each component verifies tokens independently:

**pgauthzd verifies the JWT** — for reads and writes alike; it is the front
door. Multi-issuer via `JWT_ISSUERS` (the token's `iss` selects the validator;
legacy single-issuer `JWKS_URL`/`JWKS_FILE` still work), so `jwks_uri` rotation
lives in one place. When policy enrichment is enabled (`OPA_URL` set), pgauthzd
forwards the verified token to OPA (`FORWARD_TOKEN_TO_OPA`) and OPA re-validates
it — defense in depth. The demo ships a static `opa/data/jwks.json` ES256 key;
in production point pgauthzd (and OPA, when enriching) at your issuer's remote
`jwks_uri`.

Because pgauthzd is the single front door that validates tokens — and the
internal **write callback** trusts OPA over the shared service token, doing
**no** JWT verification of its own — there is one place that handles tokens and
`jwks_uri` rotation.

**Write authorization.** pgauthzd's writer is the front door: it validates the
JWT + writer role itself and applies the write via pgx — no OPA on the write
path. (With the opt-in OPA overlay, the equivalent write policy-as-code is OPA's
`write.rego`.) The role-claim model is configurable for any issuer:

- `JWT_ROLES_CLAIM` — comma-separated list of dotted paths to roles arrays;
  roles are aggregated (set-union) across all of them, default `roles`. For
  Keycloak, roles split across realm and client claims:
  `realm_access.roles,resource_access.authz-api.roles`.
- `WRITER_ROLE` — the role value that authorizes tuple writes (matched in any
  configured claim), default `authz_writer`.

OPA (the write-authz decision) requires `WRITER_ROLE` within the configured
claim and authorizes `write`/`delete` — the authenticated subject is recorded as
the audit author (`performed_by`). The writer always runs as `authz_writer`
regardless of token contents, so a forged or over-scoped role claim cannot reach
admin operations. Admin/model management is intentionally **out of** the
write path — perform it via a separate `authz_admin` channel.

## Contextual tuples policy

A native check may carry `contextual_tuples`: what-if relationships
evaluated with the stored graph for that one decision, never written. The
engine gates the capability by DB role (`authz_contextual_reader`, held by
pgauthzd's `authzen_direct`), and pgauthzd gates it by caller on the public
listener with `CONTEXTUAL_TUPLES`:

- **`trusted-peps` (default):** only a caller that may assert a subject for
  the store — a `pep_clients` entry of its issuer, or `ALLOW_SUBJECT_OVERRIDE=true`.
  The same trust boundary as the subject policy below: a caller that may
  say *who* is asked about may also say *what if*.
- **`off`:** nobody on the public listener. Choose this when no application
  needs what-if checks.
- **`any`:** every authenticated caller. Refused under the production label.

The OPA callback listener always accepts them (its caller is OPA; a policy
may compute ephemeral tuples from token claims). A refused request is a
`403`; an accepted one is logged with `contextual_tuples: <count>` so the
decision log tells a hypothetical from a decision on the stored graph. What
a caller gains by injecting is bounded: a forged allow to its *own*
question and what-if probing of the graph; nothing persists, and the
`list_*`/`explain` plain functions never see the tuples.

## AuthZEN subject policy

`ALLOW_SUBJECT_OVERRIDE` controls whether a request-body subject may override
the JWT-derived subject:

- **`false` (default, token-only):** the JWT subject is authoritative; a
  differing body subject is rejected with `403`. Use this for **user-facing**
  deployments where the JWT identifies the end user.
- **`true` (trusted PEP/PDP):** the body subject is authoritative (JWT as
  fallback) for **every** token of every issuer — a PDP whose callers are all
  trusted enforcement points. Set this **only** then; production refuses it
  next to `pep_clients`.

**Prefer the per-client grant** ([ADR 0014](adr/0014-subject-assertion-policy.md)):
leave the switch off and list, per issuer in `JWT_ISSUERS`, the clients (token
`azp`) that may assert subjects and in which stores —
`"pep_clients": {"document-service": ["documents", "tenant-.*"]}`. Everything
else stays self-subject; a pattern cannot reach beyond the issuer's `stores`
binding; the same grant governs `performed_by` / `recorded_by` on writes; a
refused assertion is a `403` naming client and store; `pgauthzd doctor` prints
the effective matrix. Mixed deployments — a document service asserting for its
users, a BFF forwarding end-user tokens, an HR system that may read but never
assert — then share one instance.

The compose file defaults to `false` with no `pep_clients`; the demo/test stack
opts into `true` via `env.sh` (its self-minted test tokens carry no `azp`), so
the shipped compose is safe to copy to production as-is.

### OPA read subject policy (`REQUIRE_TOKEN_FOR_READS`)

OPA's read/evaluation policy has the same concern: for backward compatibility it
can derive the subject from an explicit `input.subject` when no JWT is present.
`REQUIRE_TOKEN_FOR_READS` gates that:

- **`true` (default, token-only):** a request with `input.subject` but no
  `input.token` is rejected (the decision is deny). The verified JWT is the only
  trusted identity — use this whenever OPA is reachable by anything but a trusted
  PEP, since OPA's `:8181` and the public `data.authz.*` endpoints would
  otherwise let any caller ask "can subject X do Y?" for an arbitrary X.
- **`false` (trusted PEP):** explicit-subject requests are accepted. Set this
  **only** when OPA sits behind a PEP that authenticates callers and passes the
  subject (and ideally the mTLS edge, see [Network exposure](#network-exposure)).

Like `ALLOW_SUBJECT_OVERRIDE`, `compose.yml` defaults to the safe value (`true`)
and the demo opts into `false` via `env.sh`.

**Avoiding `false` altogether with token-forwarding.** When the PEP in front of
OPA is `pgauthzd-opa`, prefer `FORWARD_TOKEN_TO_OPA=true` on it: the service then
forwards the verified bearer token to OPA as `input.token`, OPA re-validates it,
and `REQUIRE_TOKEN_FOR_READS` can stay **`true`** — no tokenless subject-trust
anywhere (defense in depth; the playground stack runs this way). The tokenless
`false` mode remains necessary only for trusted PEPs that evaluate access for
**arbitrary subjects** on behalf of others (there is no token for "can *bob*
read this?" when *alice's* service asks).

## Issuer bindings and the admin API

What a trusted issuer's tokens may do — the stores they reach, the DB roles
they may claim, the client roles, the PEP clients, whether they are accepted
at all — can live in the database instead of `JWT_ISSUERS`
([ADR 0016](adr/0016-issuer-bindings-and-admin-api.md)); trust itself
(issuer, audience, keys) always stays in the environment. The console's
Platform → Issuers tab manages the rows over the admin API as the signed-in
person when `PGAUTHZD_ADMIN_URL` is set (their token must pass the admin
gate; a tenant admin then sees and edits its issuer only), through the
engine functions otherwise.

- **`ISSUERS_SOURCE=env+db`** on every instance that should follow the rows
  (`authz.issuer_bindings`): merged at start and on every change (poll
  `ISSUERS_POLL_INTERVAL`, default 30 s; `NOTIFY` on a primary applies it
  sooner; a hot standby relies on the poll). A row can only **narrow** the
  environment: an issuer the environment does not trust is ignored, a row
  that unbinds or widens `stores` is rejected and logged
  (`pgauthzd_issuers_reloads_total{result="rejected"}`), the set in force
  never changes on a bad row. `/readyz` reports the applied revision;
  `doctor` the mode. `enabled=false` on a row refuses an issuer's tokens
  fleet-wide without a deploy — the incident-response switch.
- **Three ways to edit the same rows**, every write audited with its actor
  (`authz.issuer_bindings_audit`): the console's Platform → Issuers
  (`can_manage_issuers`: platform admins and the dedicated `issuer_admin`
  role), `pgauthzctl issuers export | import --prune` (the rows as a JSON
  file in git, reviewable, one transaction), and the admin API below.
- **The admin API** (`ADMIN_API_ENABLED=true`, default off) is the
  management surface for configuration as code: `/pgauthz/v1/admin/…` on a
  `full` instance, with management on its own pool as `pgauthzd_admin`
  (`ADMIN_DATABASE_URL`, the `authz_admin` tier, asserted at startup) so the
  instance's `DATABASE_URL` stays the writer tier. Serve it on its own listener
  (`ADMIN_LISTEN_ADDR`; the public listener then has no `/admin/` route),
  reachable by management clients only. The gate: an `admin` binding per
  issuer in `JWT_ISSUERS` — `{"admin":{"scopes":["pgauthz:admin"],
  "claims":{"realm_access.roles":["platform-admin"]},"clients":["terraform"],
  "scope":"platform"}}` — or the single-issuer shorthand `ADMIN_ROLE`.
  Management is **scoped per tenant**: an admin binding manages its own
  issuer unless `scope: platform`; `GET /pgauthz/v1/issuers` shows a caller
  its own issuer only. For machines — CI, a Terraform runner — put mTLS on
  the admin listener (`ADMIN_TLS_CERT` / `ADMIN_TLS_KEY` /
  `ADMIN_CLIENT_CA`) and map their client certificates with
  `ADMIN_CLIENT_CERTS` (`cn`, SAN `uri` or full `subject` → scope): a
  verified certificate is the credential, no token, and the audit names it
  (`cert:…`). Issue those certificates short-lived from an internal CA or a
  mesh: Go verifies chains, not revocation lists. People keep using
  tokens, so the audit names a person. See
  [pgauthzd/README.md → Admin API](../pgauthzd/README.md#admin-api-full-profile-admin_api_enabled).
- **`pgauthzctl` over the admin API** (`--server` with `--token` or
  `--cert/--key`) is the long-run way to operate: no database credentials
  outside the cluster, the actor is the credential's; issuers, stores and
  the model lifecycle (publish, test, plan, apply, rollout) all run over
  it — a CI job tests fixtures with a token of a CI user, no database
  access. `--dsn` stays for `model import`, installation and break-glass.
- **Checklist:** keep `REQUIRE_STORE_BINDING=true` — the environment's
  binding is the ceiling a row narrows within, so an issuer unbound in the
  environment stays unbound unless a row binds it; give the admin identity
  provider an `admin` binding with `scope: platform` and the tenants'
  identity providers none (or `scope: issuer` where tenants self-manage);
  alert on `pgauthzd_issuers_reloads_total{result="rejected"}`.

## Condition (ABAC) policy

Condition expressions are arbitrary SQL run in a sandbox (`_exec_condition` as
the zero-privilege `authz_eval` role). Layered defenses (in `roles.sql`):

- **Capability sandbox:** `authz_eval` has zero table/function grants — no
  data, file, or host access.
- **`statement_timeout`** on the service login roles (default `60s`) bounds
  evaluation time; a timed-out condition fails closed. **It applies to every
  statement on those connections** (checks, listings, time-travel), so size it
  above your slowest legitimate operation — set `CONDITION_STATEMENT_TIMEOUT`
  in `.env`.
- **`pg_sleep*` revoked from `PUBLIC`** so the sandbox can't hang on it.
- **Context size cap:** a request/stored context JSONB larger than
  `authz._max_context_bytes()` (default **256 KiB**) is rejected before
  evaluation with a clear error, bounding memory pressure from an oversized
  context. Tune per session/database via the GUC, e.g.
  `ALTER DATABASE authz SET authz.max_context_bytes = '524288';`.
- **Write-time validation:** a malformed condition expression is rejected at
  `INSERT`/`UPDATE`, not stored and silently denied.

Treat condition expressions as **admin-authored** (end users supply only
context *values*, passed as bound parameters — they cannot inject SQL). See
[DESIGN.md → Condition expression sandboxing](DESIGN.md#condition-expression-sandboxing).

## Replica consistency

Reads on the primary are read-your-writes (MVCC); read replicas are eventually
consistent (sub-second lag). The risk is a **stale allow after a revoke**.

- Route security-critical checks — especially the confirming check right after
  a **revoke** — to the **primary**.
- Accept bounded staleness for the high-volume common case.
- `synchronous_commit = remote_apply` makes replicas strongly consistent at a
  write-latency cost — see the next section for the shipped setup.

A practical way to operationalise this is to classify each decision and pin its
read path:

| Decision class | Examples | Read path |
|---|---|---|
| **Critical** | revoke admin, payment approval, the confirming check after a write | **Primary** (read-your-writes) |
| **Normal** | viewing a document, listing resources | Replica or embedded read-only engine (bounded staleness) |
| **Analytical** | access reviews, historical / audit reporting | Dedicated replica |

Application roles should get only runtime reader/writer roles; model
administration, condition management, and namespace grants belong to a separate
control plane (`db/security/roles.sql`). Product teams adding their own OPA
policies on top of the platform stack: see
[opa/README.md → Product-team policies](../opa/README.md#product-team-policies-platform-engineering-model)
(per-team packages + the `system_authz.rego` allowlist as the review
choke-point, or team-owned sidecar OPAs against the decision API).

For read-your-writes on a replica **without** pinning every sensitive read to the
primary, opt into **freshness tokens** ([ADR 0009](adr/0009-freshness-tokens.md)):
a write returns a signed LSN-watermark token, and a later read presents it with
`X-PGAuthz-Consistency: at_least_as_fresh`. A replica that hasn't replayed to the
token answers `409 + X-PGAuthz-Stale` so the caller retries against the primary —
so the primary hop happens only when the replica is *actually* behind, instead of
unconditionally. Enable by setting `FRESHNESS_TOKEN_KEYS` (the same list on the
writer and the readers). This complements `remote_apply` (write-side durability)
with a read-side freshness handle; it needs no PostgreSQL 19 primitives.

**Rotating the freshness key** is a zero-downtime overlap. `FRESHNESS_TOKEN_KEYS`
is ordered — the **first** key mints, **every** key verifies — and each token
embeds a key id derived from its secret, so the verifier picks the right key.
Because writers mint and readers verify (and instances restart at different
times), a reader must accept a key *before* any writer mints with it — hence
three rollouts, each safe under mid-rollout skew:

1. `FRESHNESS_TOKEN_KEYS="old,new"` on **all** instances — everyone learns the
   new key; minting stays on the old one.
2. `FRESHNESS_TOKEN_KEYS="new,old"` on **all** instances — minting flips to the
   new key; outstanding old-key tokens (including freshness-bound pagination
   cursors mid-scan) still verify.
3. `FRESHNESS_TOKEN_KEYS="new"` — once the old key's
   `pgauthzd_freshness_key_verifications_total{kid=…}` series has flatlined.
   A straggler token then fails `400` (fail closed) and the client re-mints
   with its next write.

A token grants nothing (it is a freshness assertion, not a capability), so a
compromised key at worst forges a *future* WAL position — a self-inflicted
stale-deny / extra primary hop, never an allow. Rotate on suspicion without
ceremony; step 3 immediately (skipping the overlap) only costs in-flight
`at_least_as_fresh` reads a `400`.

**Freshness is cooperative — it is not global revocation enforcement.** A
freshness token upgrades only the reads that *present* it; a default
(`minimize_latency`) read may still be served by a lagging replica. The two
mechanisms divide the work:

- **`remote_apply` (Layer B)** is the *deployment-level* revocation guarantee:
  a revoke is acknowledged only once every synchronous replica has applied it.
- **Freshness tokens** are *causal read-your-writes* for participating
  workflows: "this later read must see that earlier write."

If a PEP/BFF fronts pgauthz for end users, the PEP owns consistency selection:

- retain the newest token it has observed — **within one WAL timeline** a
  later token covers all earlier committed positions, so keeping the newest
  suffices. A timeline change (`wrong_epoch` after a failover) voids that
  ordering contract: discard retained tokens and reconcile the intended
  authorization state on the new primary before trusting new ones;
- never let an end user weaken consistency (the consistency header must be
  set by the PEP, not passed through from the client);
- require `at_least_as_fresh` (or `remote_apply` + replica discipline) for
  security-sensitive flows — permission changes, sharing, offboarding;
- bypass or revision-key any decision cache after a revocation, so a cached
  allow can't outlive the revoke the token machinery just enforced.

Optionally, set `FRESHNESS_PRIMARY_URL` (a reader-role DSN to the primary) on a
decision-only reader for **transparent fallback**: instead of the `409`, the
reader re-runs a not-fresh-enough read on the primary itself and returns the
answer (marked `X-PGAuthz-Served-By: primary`). This removes client retry logic,
but gives readers a network path to the primary and can shift load there when
replicas lag — keep `FRESHNESS_PRIMARY_POOL_MAX` small and watch the fallback
rate. Off in OPA mode (the AuthZEN read runs through OPA).

### Strict revocation: synchronous apply on the write path

The pgauthzd `full`/writer instance connects with
**`synchronous_commit = remote_apply`** (connection-scoped in its
`DATABASE_URL`; Helm: `writer.synchronousCommit`). With `synchronous_standby_names`
configured, a grant/revoke is only **acknowledged once every synchronous
standby has applied it** — after the ack, no replica in the set can serve a
stale allow. Without synchronous standbys it is a no-op. In one sentence:
*"revoked" is only reported once it is true everywhere reads are served — and
only replicas where that is guaranteed may serve reads.*

Operational contract (decide these explicitly, don't discover them in an
incident):

- **The invariant:** every replica serving reads must be in the synchronous
  set. Platform readiness ("is it up") does NOT imply caught-up — a replica
  evicted from the sync set must simultaneously stop receiving read traffic
  (lag-gated `-ro` membership), or choose `required` durability so writes
  block instead.
- **When a sync standby doesn't answer, the commit BLOCKS** (indefinitely —
  that blocking is the fail-closed behavior). The dangerous paths are the
  silent ones: a **client cancel** leaves the transaction *committed locally*
  ("canceling wait … transaction has already committed locally") and
  replicating asynchronously — surface it as "revocation pending", never as
  success or failure; and a **quorum shrink without read eviction** reopens
  the stale-allow hole.
- **Per-write consistency modes.** The connection default is the *policy*;
  individual writes override it via the `consistency` field on the write request,
  which pgauthzd maps to a per-transaction `SET LOCAL synchronous_commit`:
  `applied` (remote_apply — strict revocation) · `durable` (flushed on sync
  standbys) · `eventual` (primary-only; the opt-down for bulk/latency-tolerant
  grants). Unknown values fail closed. Direct-SQL callers do the same with
  `SET LOCAL synchronous_commit = …` in their own transaction. Keeping the
  default at `remote_apply` means a *forgotten* mode yields a slow write, not
  a silent stale-allow window — secure by default, fast by explicit opt-down.
- **Bulk loads / imports** should bypass the wait: run them on a separate
  channel (direct SQL) with `synchronous_commit = local`, or send
  `consistency: "eventual"` through the write API.
- **Caches — the end-to-end staleness bound.** `remote_apply` bounds *database*
  staleness, not the OPA decision cache above it. After an acknowledged revoke,
  the worst-case window in which a stale allow can still be served is:
  `replication staleness (0 on the synchronous set with remote_apply) + the
  decision-cache TTL for that (store, object type)`. Choose TTLs per object
  type with that formula in mind (`CACHE_TTL_SECONDS` — sensitive types can run
  at `0`), and for individual revocation-sensitive checks bypass the
  cache for that one decision: `"no_cache": true` on the OPA read input, or
  the standard `Cache-Control: no-cache` header on the AuthZEN API. Cache entries are keyed on the full request (store, subject,
  per-app role header included), so the TTL bounds only *temporal* staleness —
  never cross-tenant or cross-role reuse. Revision-keyed cache entries (a
  store watermark in the key, invalidated via the watch changefeed) are the
  roadmap refinement for high-TTL deployments.

The scaling suite carries the regression test: a revoke acknowledged under
`remote_apply` is denied on the replica immediately, over repeated
grant/revoke cycles (`tests/test-scaling.sh`).

## High availability & failover (the write path)

[Replica consistency](#replica-consistency) is about the **read** path; this is
about keeping **writes** available when the primary dies. pgauthz is
**single-primary** — PostgreSQL has no native multi-master, so a hot standby is
read-only *until it is promoted*. High availability here means **automatic
failover** (promote a standby to primary), not two simultaneously-writable nodes.

On the Helm/CloudNativePG deployment this is **already handled** when
`database.instances >= 2`:

- CNPG monitors the primary and, on failure, **promotes the most-advanced
  standby** and **repoints the `-rw` Service** to it.
- Everything that writes connects to that `-rw` name — the migrations Job and
  the pgauthzd `full`/writer instance — so after failover they reconnect to the
  **same DNS name** and land on the new primary. No redeploy, no config change.
- The `-ro`/`-r` read Services drop the dead node from rotation automatically.

**The application must retry writes.** During the promotion window (seconds to
tens of seconds) the old primary is gone and the new one is not yet writable, so
in-flight writes fail. Clients should retry on connection drop / `57P01`
(admin shutdown) / `25006` (read-only transaction — seen briefly mid-promotion).
pgauthz writes are retry-friendly: `write_tuples_checked` uses optimistic
concurrency / preconditions, so a retried conditional write re-validates rather
than blindly double-applying.

### Data-loss guarantee (RPO): synchronous vs. asynchronous

Failover *promotes* a standby; whether the promoted node has **all** acknowledged
commits depends on the replication mode:

| Mode | On primary failure | Write cost | Chart setting |
|---|---|---|---|
| **Asynchronous** (default) | commits not yet shipped to a standby are lost (small RPO > 0) | none | `database.replication.synchronous.enabled: false` |
| **Synchronous** | an acked commit is guaranteed on a standby → **RPO 0** | each commit waits for a standby ack | `enabled: true` (see [`values-ha.yaml`](../deploy/helm/pgauthz/values-ha.yaml)) |

For an **authorization** store, losing an acknowledged grant/revoke on failover
can resurrect a revoked permission, so **synchronous replication is the
conservative choice**. With `instances: 3` and `maxSyncReplicas: 1`, a commit
waits for **any 1 of the 2 standbys** → RPO 0, and a single node loss still
leaves a sync candidate so writes keep flowing. `minSyncReplicas: 0` keeps writes
available (async fallback) if **all** standbys are down; set it to `1` for
**strict** RPO 0 (writes block rather than ack un-replicated data) — an
availability-vs.-zero-loss choice for your environment. Equivalent on a
hand-rolled cluster: `synchronous_commit = remote_apply` /
`remote_write` + `synchronous_standby_names`.

> Failover and backups are complementary: failover survives **node loss**,
> continuous backups (`database.backup` / Barman, or external WAL archiving)
> survive **corruption and operator error**. Run both. The memo's per-session
> temp tables and the audit log need no special handling — connections re-open
> against the new primary and rebuild session state; audit partitions stream
> across with the rest of the data.

**Run a failover game-day** before you rely on it — verify auto-promotion, the
`-rw` repoint, and that an acked write survives (RPO 0). The chart README has a
copy-paste drill (planned `cnpg promote` switchover and an unplanned
pod-kill, plus the single-node-k3d stuck-`Terminating` gotcha): see
[deploy/helm/pgauthz/README.md → Testing failover](../deploy/helm/pgauthz/README.md#testing-failover-game-day).

## Reference configuration: single region, multi-AZ (SaaS)

The validated sweet spot — one region, instances spread across 3
availability zones, strict revocation, zero-RPO failover. Concrete Helm
setup:

```yaml
# values-prod-multiaz.yaml (layer on values.yaml + values-ha.yaml)
database:
  instances: 3                       # 1 primary + 2 standbys, one per AZ
  affinity:                          # spread across zones (AZ loss ⇒ 1 instance)
    enablePodAntiAffinity: true
    topologyKey: topology.kubernetes.io/zone
    podAntiAffinityType: required
  replication:
    synchronous:
      enabled: true
      maxSyncReplicas: 2             # BOTH standbys ack ⇒ every serving
                                     # replica is guaranteed (all-serving sync)
      minSyncReplicas: 1             # keep RPO 0 even with one standby down
  # backup: ...                      # always pair HA with backups

writer:
  synchronousCommit: remote_apply    # (default) strict revocation on ack
```

Why these choices, and what they give you:

- **`maxSyncReplicas: 2` (= all standbys) rather than 1.** With `ANY 1`
  quorum, the acking standby varies per commit — neither replica is
  individually guaranteed, so strict reads would have to hit the primary.
  With **both** standbys synchronous, every `-ro` member is covered: the
  `serving(-ro) ⊆ sync set` invariant holds **by construction**. In-region
  AZ round-trips are ~1 ms, so the write-latency cost is negligible —
  this trade only gets hard across regions.
- **Self-enforcing invariant.** With all standbys sync + `remote_apply`,
  an alive-but-lagging replica **blocks revokes** (visible, pageable)
  instead of silently serving stale allows; a *dead* replica drops out of
  both the sync set and `-ro` via readiness. The dangerous
  quorum-shrink-while-still-serving gap doesn't exist in this shape.
- **`minSyncReplicas: 1`** keeps writes flowing (still RPO 0) when one
  standby is down; set `2` if you prefer revokes to block until full
  redundancy is restored.
- **Stateless tier per AZ.** Run ≥ 2 replicas of pgauthzd (reader/writer/
  AuthZEN) + OPA spread across zones (standard deployment spread). Reads via the
  `-ro` Service cross AZs freely (~1 ms); if you want AZ-local reads, set
  the Service's `trafficDistribution: PreferClose` (K8s ≥ 1.31).
- **Write path** stays on the global `-rw` name — CNPG repoints it on
  failover (validated ~5 s switchover); clients retry per the
  [HA section](#high-availability--failover-the-write-path).
- **Per-write modes** ride on top: `consistency: eventual` for bulk
  imports/latency-tolerant grants, the `applied` default for everything
  else. OPA's decision cache stays at a small TTL
  (`DEFAULT_CACHE_TTL_SECONDS`); revocation-sensitive checks bypass it.

Failure drill this configuration survives (test it, don't trust it):
kill any single instance or a whole AZ → automatic promotion / continued
service, RPO 0, and no window in which a serving replica returns a
revoked permission.

### Variant: on-prem datacenter

**With three (or more) nodes — prefer this.** Three nodes give you quorum
locally: run k3s (3 control-plane nodes) + CNPG, and the
[multi-AZ reference configuration](#reference-configuration-single-region-multi-az-saas)
applies verbatim with `topologyKey: kubernetes.io/hostname` instead of the
zone key — `instances: 3`, both standbys synchronous, **safe automatic
failover** (the third node is the tiebreaker; no split-brain, no human in
the loop), validated ~seconds switchover semantics. If you can rack a third
node — even a modest one — this is strictly better than the two-node
variant below.

**With exactly two nodes:** primary + full stateless tier on node 1, synchronous standby +
stateless tier on node 2; a VIP (keepalived) or LB in front of OPA/AuthZEN.
Reads are node-local; writes cross to the primary. The consistency story
*simplifies* here: with one standby, `maxSyncReplicas: 1` makes it the entire
sync set (the serving ⊆ sync-set invariant holds by construction), an
alive-but-lagging standby **blocks revokes visibly**, and a *dead* standby
serves nothing — so `minSyncReplicas: 0` (async fallback) has no stale-allow
hole on this shape.

**Failover is operator-driven — deliberately.** Two nodes cannot distinguish
"peer died" from "link died"; automatic promotion without a third-party
witness eventually split-brains, and two primaries accepting authz writes is
the worst failure an authorization store can have. Monitoring alerts, a human
decides. (Want automatic? Add a small witness node — even a VM elsewhere —
and run k3s + CNPG or Patroni + etcd with three control-plane members; then
the multi-AZ reference config applies with
`topologyKey: kubernetes.io/hostname`.)

**Promotion runbook** (the three easy-to-miss steps are marked ⚠):

1. **Verify, don't guess:** confirm the primary is actually dead
   (`pg_isready` from *both* the standby and a third vantage point if you
   have one), not just unreachable from one side.
2. ⚠ **Fence the old primary first** — stop the service / power it off /
   drop it from the VIP — *before* promoting. If it comes back writable
   later, you have two primaries.
3. **Promote:** `SELECT pg_promote();` on the standby.
4. ⚠ **Clear the sync requirement on the new primary:**
   `ALTER SYSTEM RESET synchronous_standby_names; SELECT pg_reload_conf();`
   — the new primary has no standby yet, and with sync names set + the
   writer's `remote_apply`, **every write would block** until the peer
   rejoins. (Window is safe: the only replica is down, nothing can serve
   stale reads.)
5. **Repoint writes:** flip the VIP / the `authz-primary` DNS or network
   alias so the writer's `DATABASE_URL` resolves to the new primary.
   pgauthzd reconnects on its own; clients retry per the
   [HA section](#high-availability--failover-the-write-path).
6. ⚠ **Rejoin the old node as the new standby — never restart it as-is:**
   its timeline has diverged (it may hold *unacked* local commits — losing
   those is correct, they were never acknowledged). Fast path
   `pg_rewind --target-pgdata=... --source-server=...`; the always-works
   path is a fresh `pg_basebackup` clone. Then restore
   `synchronous_standby_names` on the new primary and confirm
   `pg_stat_replication.sync_state = 'sync'` — the strict-revocation
   guarantee is back.

**What monitoring must alert on** (each maps to a runbook step):
primary down (`pg_isready`), standby down or `pg_stat_replication` empty on
the primary, replication lag above threshold, and **commits blocked in sync
wait** (`pg_stat_activity.wait_event = 'SyncRep'`) — that last one is the
lagging-standby-blocks-revokes signal, which is the guarantee working as
designed, but an operator needs to know.

**RPO note:** with `remote_apply`, no *acknowledged* grant/revoke is ever
lost in this flow — the standby had applied everything acked before it could
be promoted. In-flight writes that were never acked may be lost; that is the
contract.

## Audit retention

The audit trail (`tuples_audit`) is monthly `RANGE`-partitioned; model and
condition history (`models_audit`, `conditions_audit`) are append-only logs.

- **Create partitions ahead of time.** Schedule
  `SELECT authz.ensure_audit_partitions()` (e.g. a nightly cron or `pg_cron`)
  so rows always land in a real monthly partition, not the default fail-safe
  partition.
- **Retention is a cheap partition drop:** `DROP TABLE authz.tuples_audit_YYYY_MM`
  (or `DETACH` + archive) for months past your retention window.
- The audit trail is append-only (a trigger blocks `UPDATE`/`DELETE` outside
  the sanctioned maintenance window). `delete_store(..., p_purge_audit => true)`
  removes a store's audit rows.
- **Retire stores; don't delete them, where audit history matters.** Use
  `authz.retire_store('mystore')` — a soft-delete that drops only the live
  tuples (reclaiming their partitions) and marks the store retired
  (`stores.deleted_at`), while **keeping** its dictionary
  (`types`/`relations`/`models`/`conditions`) and full audit log. The
  historical API (`audit_check_access`, `audit_list_*`) still resolves a retired
  store **by name**, so "could user X do Y at time T?" keeps working long after
  it stops serving live checks; the live APIs reject it, and its name stays
  reserved (no by-name ambiguity with the preserved history). Retirement is a
  **metadata operation** — it drops partitions (DDL) and writes the `deleted_at`
  marker, so it stays cheap (`O(partitions)`) and generates **no** per-tuple
  audit rows even for a store with millions of tuples; time-travel as of `>=`
  the retirement instant denies everything, and earlier instants resolve from
  the kept history.
- **Audit timestamps are *effective transaction* timestamps, not commit
  timestamps.** Every audit event (and the `deleted_at` retirement marker) is
  stamped with `transaction_timestamp()` — the time the writing transaction
  *started*, not when it committed and became visible. This is deliberate (every
  change in one transaction shares one instant, so time-travel sees a
  transaction's effect atomically), but it means a long-running transaction's
  recorded "instant" can precede the moment its changes actually became visible.
  Treat the audit clock as an effective-transaction-time ordering, not an
  authoritative commit-time one. (A future monotonic per-store revision counter
  would give a cleaner total order; see the roadmap.)

  `delete_store` is the *physical* removal (right-to-be-forgotten / erasure)
  path: it drops the dictionary rows, so even with audit rows preserved
  (`p_purge_audit => false`) their `store_id` / `object_type` / `relation` IDs
  become name-unresolvable and the historical API can no longer query that
  store. Reserve it for non-audited / test stores or deliberate erasure; a
  retired store can later be purged with `delete_store` when its retention
  window expires. Both `retire_store` and `delete_store` take the store-wide
  lock as their first statement: they wait for checked writes in flight
  (`write_tuples_checked`, `grant`, `apply_grants`) and for a running
  derived-permissions snapshot, and block new ones until they commit.

See [DEVELOPMENT.md → Audit partition maintenance](DEVELOPMENT.md#audit-partition-maintenance).

### Action log retention

The action log (`authz.events`, [ADR 0012](adr/0012-action-log.md)) is
monthly `RANGE`-partitioned on `occurred_at` and append-only like the audit
trail, with the same operational shape:

- **Partitions ahead of time:** schedule `SELECT authz.ensure_event_partitions()`
  alongside `ensure_audit_partitions()` (`init.sh` and the migration runner
  call both once at install).
- **Fleet-wide retention is a partition drop:** `SELECT
  authz.drop_event_partitions_before('2026-01-01')` drops every month whose
  rows are all older than the date (DDL, O(partitions); returns the count).
- **Per-store retention is a row delete:** `SELECT
  authz.purge_events('tenant_a', now() - interval '90 days')` removes one
  store's events older than the timestamp (O(rows), under the sanctioned
  maintenance window; returns the count) — for a tenant whose retention is
  shorter than the fleet's, or an erasure request short of `delete_store`.
  Prefer the partition drop for the fleet; reach for the purge per tenant.
- **Retention is guarded by the gates themselves.** Both functions refuse
  (`check_violation`, naming the gate) a cutoff that falls inside a live gate
  window — `authz.max_gate_window()` fleet-wide for the partition drop, the
  store's own for `purge_events` — because a dropped month or purged range
  under-counts, which can only *relax* a cap. `p_force => true` overrides
  deliberately. For the readiness runbook, compare your schedule with
  `SELECT authz.max_gate_window();` (`authz.gate_windows(store)` lists every
  clause's effective window; a calendar `day` counts as 25 h, `month` as
  31 d). Keep retention ≥ audit retention too if time-travel over *former*
  gate definitions is to stay exact — the guard protects live gates only.
- **Readiness in one row:** `SELECT * FROM authz.events_readiness('<store>')`
  (or no argument for every store) answers "can the gates be trusted right
  now?": gate counts by mode, the longest window, `history_since` (the
  earliest retained partition, or the oldest event), whether that history
  **covers** the longest window and by how much it falls short
  (`history_deficit` — a young deployment or an aggressive retention
  under-counts, which can only *relax* a cap), recording activity in the
  last hour, the worst occurred→recorded delay in that hour (an
  ingestion-lag proxy; queue-side lag and dead letters are the consumer's
  own metrics, see `examples/events/`), and the recorder identities seen in
  the last 24 hours. pgauthzd samples it into
  `pgauthzd_gates_total`, `pgauthzd_gate_history_covers`,
  `pgauthzd_gate_history_deficit_seconds`,
  `pgauthzd_events_last_recorded_age_seconds`,
  `pgauthzd_events_recording_delay_max_seconds` and
  `pgauthzd_events_recorders_24h` (per gated store, on the store-stats
  interval), and `pgauthzd doctor` warns for every gated store whose history
  does not yet cover its longest window. Alert on `covers = 0` for longer
  than the window itself, and on a recorder identity you do not expect.
- **Bounded timestamps:** `occurred_at` is caller-asserted (queues deliver
  late) but rejected beyond `authz.event_max_future_skew` (default **5 s**)
  ahead of, or `authz.event_max_backdate` (default **24 h**) behind, the
  database clock. Set the backdate bound to your ingestion path's worst-case
  lag: `ALTER DATABASE authz SET authz.event_max_backdate = '72 hours';`.
- **Payloads** are capped by `authz.max_context_bytes` like condition
  context; a batch is atomic; `delete_store` purges the store's events (they
  are the store's data, not graph history, so there is no keep option).
- **Replica lag:** a `decision-only` instance reading a replica sees counts
  lagged by replication (the same stale-allow class as
  [Replica consistency](#replica-consistency)); a recorder that writes with
  `consistency: applied` removes its own read-after-write gap.

## Preflight

`pgauthzd doctor --profile production` evaluates a configuration as a
production deployment before you promote it — the production profile's
gates, demo secrets, issuer bindings and JWKS, the DB role for the profile,
the callback listener, OPA and the decision-log sink — and exits non-zero on
any failure. In Kubernetes, `helm test <release>` runs the same check with
the reader's configuration, and, when `authzen.opa.enabled`, a second one
wired like the OPA gateway (`OPA_URL`, no database) so OPA's health and the
gateway's own config are checked too. The overrides the production profile
honours (`ALLOW_OPEN_DIAGNOSTICS`) warn in preflight rather than fail, as
they do at startup; pass `--strict` (`doctor.strict` in Helm) to fail on
warnings. Wire it into the pipeline that applies the config; it catches
the mistakes this guide lists before a pod ever starts.

## Decision log

pgauthzd can write one JSON line per decision ([ADR 0013](adr/0013-decision-log.md)):
the resolved request, the answer, `state`/`reason`, the caller and issuer,
the request id and latency, and **provenance** — the daemon version, the
store's model (registry name/version and the live checksum) and, when OPA
fronts the decision, OPA's version and bundle revisions. It is the record that lets you compare what
policies were meant to do with what they decided — which reason permits most
access, which principal keeps being denied, what changed after a model
publish — and the index into time travel: `audit_check_access(store, …,
p_at => ts)` re-decides any logged line with the tuples, model and gates in
effect at that moment.

```
DECISION_LOG=stdout            # or stderr, or file:/var/log/pgauthzd/decisions.log
DECISION_LOG_SAMPLE=0.1        # keep 10% of allows; denies/conditionals/errors always
DECISION_LOG_DETAIL=true       # state + reason on every line (detailed evaluation, log only)
DECISION_LOG_SEARCHES=true     # one line per search: dimensions + result count, never ids
DECISION_LOG_REQUIRED=true     # regulated / evidence-complete: fail closed on a failed write
DECISION_LOG_SAMPLE=1          # required by DECISION_LOG_REQUIRED (complete evidence)
```

- Off by default; the hot path is unchanged unless enabled. With
  `DECISION_LOG_DETAIL`, plain checks run the detailed evaluation (a second
  pass on `conditional` outcomes) — the caller's response is not affected.
- **`DECISION_LOG=postgres`** ([ADR 0015](adr/0015-decision-log-postgres-sink.md))
  writes the lines into a sink database (`DECISION_LOG_DSN`): the schema
  `decisionlog` and the daily-partitioned table `decisionlog.decisions`,
  created by the daemon at start, inserted in batches off the decision
  path, kept for `DECISION_LOG_RETENTION_DAYS` (default 30). The console's
  **Decisions** tab reads that table from its own database, so point the
  instances whose decisions it should show at the console's `PG_DSN` (the
  compose overlays do; the chart takes `decisionLog.dsn`). The DSN's role
  needs to create the schema; never use the engine's read-only role. A
  failed insert marks the sink down — `DECISION_LOG_REQUIRED` fails closed
  until the next batch succeeds; a crash loses at most the queue
  (`DECISION_LOG_QUEUE`), and a failed batch that no longer fits back into
  a full queue is lost and counted (`pgauthzd_decision_log_dropped_lines_total`
  — alarm on it), so evidence-grade per-line durability still means the
  file sink.
- A file sink is opened append-only and never rotated by the daemon; use
  copy-truncate rotation, or the container log pipeline via `stdout`.
- Privacy: subject and resource **ids** are logged (the graph's own
  identifiers, as in the audit trail); request-context **values**,
  contextual tuples, event payloads and tokens are not — only context key
  names. Treat the log like the audit trail.
- **Correlation (OpenTelemetry).** Every line carries `request_id` (the
  caller's `X-Request-ID`, else the trace id) and, with tracing on
  (`TRACING`: off by default, on when an OTLP endpoint is configured) and the
  request arriving with W3C `traceparent` or B3 headers, `trace_id` and `span_id` — the
  decision's own span when spans are exported (`OTEL_EXPORTER_OTLP_ENDPOINT`
  / `OTEL_TRACES_EXPORTER=otlp`; one server span per request, one
  `pgauthz.<endpoint>` span per decision with the outcome as attributes,
  a client span per OPA call — and OPA's own spans when its
  `distributed_tracing` points at the same collector), the propagated
  parent's otherwise. Propagation
  needs no exporter, so an application that traces its requests finds its
  decisions in the console's Decisions tab by trace id, and the tab links
  each line into the tracing UI (`CONSOLE_TRACE_URL`). Spans name subject and
  resource **types** only unless `TRACING_IDENTIFIERS=true`; the ids stay in
  the decision log.
- Searches are counted (`pgauthzd_search_requests_total`), not logged —
  unless `DECISION_LOG_SEARCHES=true`, which adds one line per search with
  the query dimensions and the result **count**, never the ids ("who
  enumerated what, and how much").
- The log is best-effort by default: `pgauthzd_decision_log_lines_total{result}`
  shows logged, sampled-out and failed writes, so a broken sink is visible.
  `DECISION_LOG_REQUIRED=true` turns it into evidence: after a failed write
  the instance is not ready and refuses decisions (503) until the sink
  accepts a line again — the guard retries the sink with a marker line at
  most once per second (`endpoint: decision_log_probe`), so a transient
  failure heals without a restart. It requires `DECISION_LOG_SAMPLE=1`. The
  rule is "no answer without the line you asked for": with
  `DECISION_LOG_SEARCHES` on as well, searches are refused (503) while the
  sink is down exactly like decisions, and a failed search-line write trips
  the same circuit; with search lines off, searches are counted only and
  never refused. Pair it with a sink you monitor — a full disk then stops
  authorization on purpose.

## Scale & supported limits

pgauthz targets **bounded** relationship graphs with a fairly fixed set of
models. Know these limits before sizing a deployment:

- **Identifier space (`integer`).** Stores, types, relations, models, and
  conditions use `integer GENERATED ALWAYS AS IDENTITY` keys (≈**2.1 billion**).
  IDENTITY **never reuses** a value, so the bound is on the *cumulative number
  ever created*, not the live count — but at 2.1 B that is not a practical limit
  even for churny environments that create-and-delete many stores/types/relations
  over time. (These IDs were `smallint`, capped at 32,767, before **v0.2.0**;
  widening to `integer` is a breaking re-baseline — see the CHANGELOG.)
- **Partition growth.** `authz.tuples` has one LIST partition per object *type*
  (hash sub-partitioned for high-cardinality types); `authz.tuples_audit` has one
  RANGE partition per month. Both grow the partition/catalog count — keep the type
  count bounded and prune old audit partitions (above). Thousands of partitions
  are fine; tens of thousands begin to pressure planning and the catalog.
- **Search result size.** `check_access` is bounded by graph depth/fan-out;
  `list_objects` / `list_subjects` are bounded by the **reachable set**, not the
  store size (see [BENCHMARKS.md](BENCHMARKS.md)). A query whose answer is large
  (e.g. a document readable by a whole org) is correspondingly expensive —
  paginate, and route large listings to a dedicated replica.
- **Tuple volume / concurrency — not yet measured.** Published benchmarks cover
  tens of thousands of tuples on a laptop. Capacity at 1M–100M tuples, under
  concurrent reads/writes, cold cache, skewed fan-out, and replica failover is
  **not yet characterized** — validate against your own data shape before relying
  on it at scale.

## Data subject requests (GDPR)

A tenant's customer asks what the tenant holds about them, or that it is
removed. In pgauthz a person is a subject `type:id`; the store is the unit
a tenant owns, and shared partitions are no obstacle — the audit and event
partitions are by time, the tuple partitions by object type, and every row
carries the store, so a per-subject or per-store delete is exact (only the
fleet-wide *partition drop* is shared by design).

- **Which records are the person's:** `SELECT * FROM
  authz.list_subject_objects(store, type, id)` — every object the subject
  can reach, one row per object and relation, narrowable to relations such
  as `owner` and to object types. This is the hand-over to the application
  teams: pgauthz knows the *references* (the record ids under each type),
  the applications hold the records. As CSV from the console (Store →
  *Data subject* → *Objects CSV*), over the admin API
  (`GET …/admin/stores/{store}/subjects/{type}/{id}/objects?format=csv`),
  with `pgauthzctl subject objects <store> <type:id> --csv --out file`, or
  `\copy … CSV HEADER` in psql; or as a JOIN against the application's
  tables where they share the database.
- **Access / portability:** `SELECT authz.export_subject(store, type, id)`
  — one JSON document: the subject's grants and memberships (expired rows
  marked), the tuples about the subject, what it can *effectively* do per
  type and relation (through teams, computed relations, wildcards), its
  recorded actions, and every tuple change that named it. Auditor tier;
  Store → *Data subject* in the console (`can_view_audit`)
  shows and downloads it together with the subject's lines of the decision
  log; the admin API (`GET …/subjects/{type}/{id}`) and `pgauthzctl subject
  export` return the engine's document. See [API.md](API.md#export_subject--erase_subject--data-subject-requests).
- **Erasure:** `SELECT authz.erase_subject(store, type, id, p_performed_by
  => 'dpo')` removes the tuples naming the subject on either side (incl.
  expired) and its events; `p_purge_audit => true` removes the audit rows
  that name it as well (otherwise the trail keeps that the rows existed and
  went — the usual choice; time travel over the subject's grants is exact
  only while it is kept). Admin tier in SQL; in the console only with
  `SUBJECT_ERASURE_ENABLED=true` and for **platform admins**
  (`platform#can_manage_access`, not store owners), with a typed
  confirmation — it also deletes the subject's decision-log lines. Purging
  events can only *relax* a gate that counts them.
- **Erasure comes last, and not over the API.** The takeout is the index
  of what the applications still have to delete: erase in pgauthz only
  after they are done, or the references are gone while the records remain.
  That ordering is why the admin API and `pgauthzctl` offer the takeout and
  the export but **no erasure** — a machine-callable erasure invites a
  script that runs it first — and why the console's erasure is off unless
  the deployment turns it on. The paths are the console's *Data subject*
  tab (`SUBJECT_ERASURE_ENABLED=true`; a platform admin, a typed
  confirmation, the audit record) and `erase_subject` in SQL for a DPO with
  database access.
- **A whole tenant:** `retire_store` then `delete_store(p_purge_audit =>
  true)` (above) plus `purge_events`; the store's decision-log lines stay —
  a record of what was decided may have to outlive the store — unless the
  deletion asks for them: the console's Delete dialog, the admin API's
  `purge_decisions=true`, `pgauthzctl store delete --purge-decisions`. The
  purge is keyed by the store's incarnation (`store_id`, ADR 0015
  addendum): a buffered line about the deleted store cannot come back, and a
  store recreated under the name is not touched. It is refused before
  anything is deleted where the instance writes no postgres sink; a sink
  failure after the engine's delete answers `502 partial`, and
  `DELETE …/admin/stores/{store}/decisions?store_id=` (`pgauthzctl store
  purge-decisions --store-id`) retries it for the deleted incarnation — one
  the engine's deletion receipt names (`GET …/deletions`,
  `pgauthzctl store deletions`), never a live store. Kept lines age out with everyone
  else's: the sink's retention drops whole days
  (`DECISION_LOG_RETENTION_DAYS`, default 30) and is not store-aware. With
  retention `0` nothing is ever dropped, so a deleted store's lines then
  stay for good, reachable only in SQL — purge on delete in that setup.
- **Both sides, always:** export and erasure match the person as the
  *subject* (what they did, what they may do) and as the *object* — the
  tuples about them, the actions others recorded on them (`events_about`),
  the decisions others asked for on them (`decisions_about`).
- **Two databases, one answer:** the engine and the decision log share no
  transaction. The console runs `erase_subject` first — the engine
  re-authorizes inside its transaction and the console's action log keeps
  the durable record — then, in one transaction on the decision log, writes
  an **erasure tombstone** (`decisionlog.erasures`: store, subject,
  `erased_at`) and removes the persisted lines on either side. The
  tombstone is what makes the 200 reliable: a line about the person that an
  instance accepted before the erasure and flushes afterwards is dropped by
  the sink on insert (lines decided after the erasure are new data and
  stay); tombstones are pruned with the retention window. Batches and
  erasures are ordered by a transaction-level advisory lock that the sinks
  hold shared and the erasure takes exclusive for an instant (the delete of
  persisted lines runs afterwards, unlocked), so a batch in flight at the
  moment of the erasure cannot resurrect a line, and the sinks never wait
  for each other or for the delete (ADR 0015 addendum). The sink refuses
  lines older than `DECISION_LOG_RETENTION_DAYS` (metric
  `pgauthzd_decision_log_expired_lines_total`), so a delivery delayed past
  retention cannot outlive the tombstone that covered it; the check is made
  in the batch's transaction on the database clock, and retention runs
  under the same lock, so the two cannot interleave. Every sink sharing a
  decision-log database must use the same retention, and its clock must be
  within a day of the database's (the local pre-check keeps one day of
  grace; the database's clock decides). A decision-log
  failure answers 502 `partial` with the engine part done and on record;
  a retry completes the rest — the erasure is idempotent.
- Not covered by typed matching: free text. `condition_context`, event
  payloads and `recorded_by` / `performed_by` / `actor` strings are
  exported as stored; an application that wrote a person's name into a
  payload has to find it itself. Audit rows name the actor who performed
  a change, not the subject — `erase_subject(p_purge_audit => true)`
  removes the rows that name the person on either side of a tuple, not
  rows where the person was the actor of someone else's change.

## Upgrades & migrations

Schema **structure** is versioned as forward-only migrations in `db/migrations/`,
applied by `sqlx migrate run` and tracked in `public._sqlx_migrations`; engine
**code** (functions/views/triggers) is idempotent and reloaded on top. There is
no `DROP SCHEMA` install path — installing and upgrading are the same operation
(only pending migrations run). See
[ADR 0001](adr/0001-schema-migrations.md).

- **Take a backup before upgrading.** Migrations are forward-only — there are no
  `down` scripts. Rollback = restore from backup / PITR. A logical
  `pg_dump -n authz` (or your usual base backup + WAL) immediately before
  applying a new release is the supported rollback path.
- **`public._sqlx_migrations` is per-database and must not be replicated.** Each
  replica / embedded read-only engine runs its own migrations to build structure;
  publications cover only `authz.*`, so the ledger is naturally excluded — keep
  it that way.
- **Apply migrations once, ahead of code.** On CloudNativePG the migration image
  ([`deploy/migrations/`](../deploy/migrations/)) does `sqlx migrate run` then
  loads the engine code in a single `SET ROLE authz` session; run it from an
  install/upgrade hook (it is safe to re-run — idempotent).
- A structural change requiring `CREATE INDEX CONCURRENTLY` (to avoid locking a
  large `authz.tuples`) ships as a `-- no-transaction` migration; schedule those
  during low-write windows.

### PostgreSQL major versions

pgauthz runs on **PostgreSQL 18 and 19**; CI runs the SQL, replication,
scaling and CEL suites on 18.7 and 19.0. The engine uses no feature that
exists in only one of the two, and the same migrations and engine code
install on both — so a pgauthz upgrade and a PostgreSQL major upgrade are
independent steps. Do them one at a time.

- **Compose** (the repository stack and [`deploy/compose`](../deploy/compose/)):
  the database image is `postgres:${POSTGRES_TAG:-18.7}`. The official image
  keeps its data in a per-major directory (`/var/lib/postgresql/<major>/docker`)
  and **refuses to start** when the volume holds another major's data;
  nothing is converted. Move the data with `pg_upgrade` or dump and restore
  into a new volume, then run the installer once (it is idempotent) so
  `roles.sql` and the engine code are in place.
- **CloudNativePG**: set `images.postgres.tag` to a 19 operand image. The
  registry publishes suffixed tags only (`19.0-system-trixie`,
  `19.0-standard-trixie`; there is no plain `19.0`) — keep the `-system-`
  flavour while `database.backup` uses the in-image Barman tools — and the
  operator must be
  a release that supports PostgreSQL 19 (1.31 is the first that defaults to
  it). Changing the image of an existing cluster to a new major starts the
  operator's offline in-place upgrade (`pg_upgrade`); take a backup first.
- **pg_cel**: the extension is built per major. Rebuild the image for the
  new one (`POSTGRES_TAG=19.0`, see
  [`extensions/pg-cel`](../extensions/pg-cel/README.md)) before the upgrade;
  `lang='cel'` conditions fail on an image that lacks the library for its
  major.
- **Mixed majors**: logical replication works across majors in both
  directions (the read-only application-database deployment may run a
  different major than the primary). Streaming replicas must run the
  primary's major.
- **Settings**: 19 raises the `max_locks_per_transaction` default from 64 to
  128 and each unit now covers half of what it did. pgauthz sets no value;
  if you set one explicitly, double it.

## Further reading

- [ARCHITECTURE.md](ARCHITECTURE.md) — security model (defense in depth),
  deployment topologies, decision records
- [DEVELOPMENT.md](DEVELOPMENT.md) — JWT setup, partition
  management, operational tasks
- [DESIGN.md](DESIGN.md) — design rationale (sandboxing, reverse expansion,
  transactional versioning)
