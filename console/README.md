# pgauthz Console — management UI (proof of concept)

A web console for the people who run pgauthz: design and edit a store's
model, test decisions for any subject, share objects, publish and roll out
registry versions, and read what happened. Its distinguishing idea: **who may
do what in the console is itself a pgauthz question**, answered by a pgauthz
store (`examples/models/console`) before every screen and every action.

```
Browser ──OIDC code+PKCE──▶ Keycloak
   │ http-only cookie
   ▼
console-bff (Go)  ──1. "may alice can_edit_model store:demo?"──▶ pgauthz (console store)
                  ──2. model_add_rule('demo', …) as alice     ──▶ pgauthz (store demo)
                  ──3. record_event('console', …)             ──▶ pgauthz (console store)
```

Status: **proof of concept** on branch `poc/console`. It works end to end on
the dev stack; see *What is not there yet* before relying on it.

## Run it

```bash
./keycloak/config/generate-mkcerts.sh          # once: *.pgauthz.test certs
./start.sh --cel --console                      # implies --keycloak (and --opa)
(cd keycloak/terraform && terraform init && terraform apply)   # console-bff client, console_admin role
./init.sh                                       # engine + roles (creates authz_console)
source env.sh
psql_file "$PG_DB" examples/models/console/model.sql
psql_file "$PG_DB" examples/models/console/seed.sql
open https://app.pgauthz.test/console/
```

`tests/test.sh` loads the console store as a fixture, so after a full
`./bootstrap.sh` the two `psql_file` lines are already done. Add
`127.0.0.1 app.pgauthz.test` to `/etc/hosts` if it does not resolve.

**Without Keycloak, in the dev stack:** `./start.sh --console-local` (add
`--cel` to keep CEL) serves the console at `http://localhost:8095/console/`
with the local admin `admin` / `admin` (`CONSOLE_LOCAL_ADMIN_PASSWORD`), no
proxy, no OPA — `compose-console-local.yml`; run `./init.sh` once if the
engine is not installed yet. The personas above need the Keycloak overlay.

**Without an identity provider** — a first look, a test deployment — the BFF
offers a **local admin sign-in**: set `CONSOLE_LOCAL_ADMIN_USER` and
`CONSOLE_LOCAL_ADMIN_PASSWORD` (and no `ISSUER`, or both). That person signs
in as `user:<name>` with the memberships in `CONSOLE_LOCAL_ADMIN_TEAMS`
(default `role_console_admin`, the team the seed makes platform admin) and
holds `CONSOLE_LOCAL_ADMIN_STORE_ROLE` (default `owner`; `none` for no store
role) on every store — contextually, nothing is written — so the account can
test, edit, publish and share everywhere, which is what a testing account is
for; the console store still decides every question. Deactivate it by unsetting the
two variables and restarting: the form disappears and every local session is
rejected at once. It is one shared password, so the BFF refuses it under
`DEPLOYMENT_ENVIRONMENT=production` unless
`CONSOLE_LOCAL_ADMIN_ALLOW_IN_PRODUCTION=true` is set deliberately.

**Deployments:** the Helm chart (`console.enabled`,
[deploy/helm/pgauthz](../deploy/helm/pgauthz/README.md#management-console))
and the Docker Compose deployment (`--profile console`,
[deploy/compose](../deploy/compose/README.md#profiles)) run the console next
to the engine, create its store once and give it its own sessions database.

Demo users (password `password`) come in two kinds. The **console personas**
each hold one realm role that the console turns into a team membership, so
what they see follows from `examples/models/console/seed.sql`:

| User | Realm role | Who they are | What they can do in the console |
|---|---|---|---|
| `platform-admin` | `console_admin` | IT / operations | platform admin: create, adopt and delete stores, reassign owners, health, issuers; owner of the `console` store |
| `auditor` | `console_auditor` | audit | `auditor` on every demo store and registry viewer: Activity, decisions, point-in-time checks; read-only |
| `iam-dev` | `console_iam_dev` | IAM developer, owns the models | `author` + `publisher` on every demo store, registry publisher: edits, publishes, rolls out |
| `app-dev` | `console_app_dev` | application developer | `viewer` + `tester` on `demo` and `todo`: reads the model, tests their own access under the test policy |
| `app-secarch` | `console_app_secarch` | application security architect | `author` on `demo` (their application's store), `tester` on `todo`, registry viewer |
| `support` | `console_support` | support | `supporter` on `demo`, `todo`, `gdrive`: checks and explains anyone's access, never edits |

**alice**, **bob**, **carol** and **eva** are the *application users* — the
subjects the demo models decide about (alice also keeps `console_admin` and
owns `demo`, `todo` and `gdrive`; bob tests `demo` and authors `todo`; carol
views `demo`; eva audits it).

## What you see

| Area | Screen | Needs (console store) |
|---|---|---|
| **Stores** | the stores you can see, with your capabilities; unclaimed stores (platform admin) and *New store* | `store#can_view`; `platform#can_view_all_stores`, `platform#can_create_store` |
| Store → **Model** | three read views of the live model (DSL, canonical JSON, SQL calls); "Edit as DSL" to write the whole model in that DSL (a starter model for an empty store); the structured editor, one tab per section (types with their namespace and labels, relations with their rules and type restrictions in one step and their payload schema, rules, type restrictions, conditions, temporal gates, grant rules with the action they are recorded as, relation constraints — `max_direct` and `min_direct` enforced, `max_effective` advisory), each section's add button and edit form inside its tab; the section is in the URL (`stores/<store>/model/<section>`) | `can_view`; editing `can_edit_model` |
| Store → **Data** | tuples with filter; grant/revoke; **Export** as JSON (native, round-trippable with conditions, context and expiry), CSV or the OpenFGA ReadTuples shape — a dedicated capability, and every export is recorded in the console's action log (who, when, format, rows); **Import** of any of the three (shape detected, preview, then one transaction as you, scoped by the namespaces of the object types touched, up to 10000 tuples); **Offboard** a subject (count, confirm, `delete_user_tuples`); **Share** an object under the model's grant rules as a chosen actor of the store — `grant_options` says what that actor may grant and revoke per relation and who may hold it, additions and removals queue up and are saved as one `apply_grants` transaction, each decided by the engine; holders are live tuples of the offered relations, 200 per relation with the full count, and "n / max active" against a capped relation's `max_direct` | `can_view`; writes and sharing `can_grant`; export `can_export` (exporter, owner) |
| Store → **Test** | four modes: single check + explain; matrix (subjects × actions × resources, one batch call); search in three directions (which objects can X reach / who can reach Y / what may X do on Y — the last from `list_actions`, split into permissions and relations, each explainable, appendable as a scenario case; the direction is in the URL); "as me via pgauthzd" (your own token, with the detail envelope: OPA, hooks, veto); the single check, the matrix and every search direction take **contextual tuples** (one per line, `user:bob member team:eng`: hypothetical relationships for the question only, nothing written — the tree names them, an appended scenario case carries them). The **test policy** limits a plain tester to their own access with redacted trees, no enumeration and no history; every test is recorded in the console's action log; **Scenarios**: the store's saved checks as a `tests.authz.yaml` fixture (append a single check or a search result as a case, or write it), run through pgauthzadm's runner — the one behind `pgauthzctl model test` — in an ephemeral store rebuilt from this store's current model (or a registry model), saved for the team, exported with the model as DSL for the CLI and CI; every example model ships a `scenarios.authz.yaml` to paste in; two views — the **Test harness** (tuples as a table, each test a collapsible block with its cases and the last run's outcome; add/rename/remove tests, add/remove assertions and tuples, regenerating the YAML) and **Edit as YAML** (highlighted, line-numbered, comments kept) — validated as you type; a result row points back at its scenario | `can_run_tests`; `can_test_others`, `can_test_explain_full`, `can_test_search`, `can_test_history` widen it; saving scenarios `can_edit_model`; seeding a fixture from the store's data `can_export` |
| Store → **Rollout** | managed-model state and drift, the versions of the store's model (an unmanaged store picks a registry model first), plan (dry run), apply; publish the live model | `can_view`; `can_rollout` to apply; `can_publish` on the store **and** `registry#can_publish` to publish |
| Store → **Activity** | console actions on this store, the relationship audit trail, the model change history (rules, conditions, gates, grant rules, relation constraints added or removed, by whom), the store's action log | `can_view_audit` |
| Store → **Decisions** | pgauthzd's decision log for this store, read from its postgres sink ([ADR 0015](../docs/adr/0015-decision-log-postgres-sink.md)): a window and filters (subject, resource, action, outcome), the window's summary (outcomes; the reasons, actions and subjects behind the denials), the lines newest first with the full record (client, actor, OpenTelemetry trace id — linked into the tracing UI with `CONSOLE_TRACE_URL`), and two hand-overs into Test: explain the same question now, replay it at that instant. The console reads `decisionlog.decisions` from its own database (`PG_DSN`); the instances write it with `DECISION_LOG=postgres` and `DECISION_LOG_DSN=<the console's PG_DSN>`; without the table the tab says so | `can_view_decisions` |
| Store → **Data subject** | a person's request about their data (GDPR): the objects a `type:id` relates to — per type and relation, narrowable to relations such as `owner`, as a table and as **CSV for the application teams** to select the person's records (`list_subject_objects`); everything the store holds about the subject as one JSON document (grants and memberships, tuples about the subject, effective access, recorded actions, audit rows, decision-log lines: `export_subject` + the console's sink); and — only with `SUBJECT_ERASURE_ENABLED=true` — its erasure with confirmation (`erase_subject` + the sink's lines; the audit rows only when chosen). Erasure comes **last** in a data-subject request, after the applications deleted their records by the takeout | `can_view_audit`; erasure: platform `can_manage_access` + `SUBJECT_ERASURE_ENABLED` |
| Store → **Access** | who has which console role on the store; grant/remove; a store never loses its last owner. **Namespaces**: `author` / `viewer` on one namespace of the store (an application team's slice) | `can_view`; `can_manage_access` to change |
| Store → **Policies** | when OPA fronts the deployment: the Rego that applies to this store — its hooks, the global hooks, shared libraries, platform policy — with sources, plus OPA's version and bundle revisions; read-only (policies are authored in git and shipped as validated bundles) | `can_view`; `CONSOLE_OPA_URL` + `CONSOLE_OPA_TOKEN` on the BFF |
| Store → **Operations** | can the gates be trusted (`events_readiness`, every clause's window); the recorder allowlist (`grant_recorder_actions` / `revoke_recorder_actions`); tuple maintenance (reclaim expired tuples with a grace, find and remove redundant tuples); this store's action-log retention (`purge_events`, refused inside a live gate window unless forced); the changefeed cursor and safe-until, the derived-permissions status when installed; the partitions of both logs (read-only here) | `can_view_audit`; actions `can_manage_access` |
| Store → **Admin** | the store's lifecycle: retire it (soft delete — live data gone, history and name kept) or delete it (typed name, optional audit purge) | `can_manage_access` |
| **Registry** | one picker over models and stores: the models are the landing chips (few by design), typing searches models and stores by name, description and model (matches capped, never the whole fleet as chips). A model (`registry/model/<name>`) shows its versions and its fleet — every store running it, a (?) explaining the colours; a store (`registry/<store>`) shows the model and version it runs, the versions with the applied one marked, and the fleet | `registry#can_view` |
| **Platform** | admins (grant/remove; never zero), configuration and health; **Operations**: the monthly partitions of both logs with sizes and coverage ahead, create them ahead (`ensure_audit_partitions` + `ensure_event_partitions`), fleet-wide action-log retention (`drop_event_partitions_before`, gate-guarded), gate readiness per store, the longest gate window, store sizes; **Issuers**: the trusted identity providers' bindings for the whole fleet (`authz.issuer_bindings`) — what each issuer's tokens may do (stores, DB roles, client roles, PEP clients, enabled), created and edited here with the engine's validation, the history, and the set in force: every issuer the instance trusts, whether its bindings come from the environment or a row, the applied revision, and per row whether it is applied, not applied (rejected: a row may only narrow) or untrusted. With `PGAUTHZD_ADMIN_URL` the tab runs **over pgauthzd's admin API as the signed-in person** — their own token is presented, so pgauthzd's gate and tenant scoping decide what they see and may change (a tenant admin: its issuer only); the local admin, having no token, uses the console's client certificate (`PGAUTHZD_ADMIN_CERT`/`_KEY`, `_CA`); the console still gates on `can_manage_issuers` first and records every write in its action log. Without it, the engine functions directly plus the set in force from a pgauthzd callback (`PGAUTHZD_INTERNAL_URL` + `PGAUTHZD_SERVICE_TOKEN`). Trust itself (issuer, audience, keys) stays in the instances' `JWT_ISSUERS`; see [pgauthzd's `ISSUERS_SOURCE`](../pgauthzd/README.md#configuration) and its [admin API](../pgauthzd/README.md#admin-api-full-profile-admin_api_enabled), the same rows over HTTP for configuration as code | `platform#can_view_health`, `platform#can_manage_access`, `platform#can_manage_issuers` |

Relations carry a kind (migration 0019): **what a subject is** (a relation:
viewer, owner, member) versus **what a subject can do** (a permission:
can_read, or a directly granted capability such as `run: [agent]`). The Test tab groups the action
picker by kind, words the question accordingly ("is alice *a viewer of*
doc:x?" versus "is alice *allowed can_read on* doc:x?"), and explains a "no"
on a relation by offering the type's permissions; the Data tab's Add form
completes only assignable relations, since the engine refuses tuples on a
permission.

Removing anything (model parts, tuples, role assignments) is select →
"Remove selected…" → an inline confirmation that lists what goes → one
transaction; there is no single-click delete. A whole store leaves through
its Admin tab (owners and platform admins), after its name is typed back:
**Retire** (`authz.retire_store`) is the audit-safe way out — the live
tuples go and every live API refuses the store from then on, but the model
dictionary, the audit history and the name stay, the console roles on it
stay, and the store shows as *retired* (Activity, Access and Admin remain
usable; a retired store's action log is live-only and comes back empty;
the home table hides retired stores unless "show retired" is ticked);
**Delete** in the "Danger zone" (`authz.delete_store`) removes it for good,
retired or not, with the choice to purge the audit history too, and the
console roles on that store go with it. Stores carry a description
and a documentation link (`authz.update_store`), edited by owners on the
store header. The home page lists the stores you can see as a table with
their model status, your access, the creation time (`stores.created_at`)
and the last model, condition or tuple change from the audit trail; platform
admins also see stores nobody manages in the console yet and can adopt or
delete them there (typed confirmation as well). Conditions and temporal
gates are listed with their description, mode and clauses, created and
last-changed times, and a *Details* row showing the SQL call that recreates
the item and its JSON (a condition's row also has *Try it*: a request
context and a mocked stored context evaluated without any tuple); both are edited in place (a save under the same name
replaces the definition; gate clauses are JSON with one template per
primitive; every JSON field is one shared editor that highlights, parses as
you type and names the line and column of a mistake, and the form will not
submit while it is invalid). Inputs carry no placeholder text: what goes in
and an example are in the label or the (?) next to it, so the guidance stays
once you start typing. The UI is in English by default with a German translation
(chosen on the personal Settings page behind the gear in the top bar), and
columns and sections carry (?) help texts. Dictionaries are plain JSON
(`frontend/src/i18n/<lang>.json`, English strings are the keys). An operator
overrides entries, or adds a language, without rebuilding: put `<lang>.json`
files in a directory and point `CONSOLE_I18N_DIR` at it — the BFF serves them
at `api/i18n/<lang>` and the SPA merges them over the built-in dictionary; an
`"@language": "Français"` entry names a new language in the picker.

The console's own store is created by `./start.sh --console` from
`examples/models/console/model.sql` + `seed.sql` when it is missing, and
never reset afterwards; the test suite loads the same fixture under the name
`console_test` (psql variable `cs`), so a test run leaves the live grants
alone. When a release extends the console model (a new role or capability),
an existing console store needs that delta applied once, as the engine's
admin role — the fixture is the reference; the statements are idempotent.
The `exporter` role and `can_export` (2026-10) are:

```sql
SELECT authz.model_register_relation('console', r) FROM unnest(ARRAY['exporter', 'can_export']) AS r;
SELECT authz.model_add_rule('console', 'store', 'exporter', 'direct');
SELECT authz.model_add_type_restriction('console', 'store', 'exporter', 'user');
SELECT authz.model_add_type_restriction('console', 'store', 'exporter', 'team', 'member');
SELECT authz.model_add_rule('console', 'store', 'can_view', 'computed', 'exporter');
SELECT authz.model_add_rule('console', 'store', 'can_export', 'computed', r) FROM unnest(ARRAY['exporter', 'owner']) AS r;
SELECT authz.model_set_relation_metadata('console', 'can_export', '{"kind": "permission"}');
```

The console store's model, in OpenFGA style, is in
[`examples/models/console/model.sql`](../examples/models/console/model.sql);
the roles are `owner`, `author`, `publisher`, `sharer`, `tester`, `supporter` (tests anyone's access with full trees, edits nothing), `auditor`,
`viewer` on a store, `admin` and `issuer_admin` (the issuers' bindings only) on the platform, `publisher`/`viewer` on the
registry, and `author`/`viewer` on a **namespace** (`namespace:<store>/<name>`).
A namespace role is how an application team owns its slice of a shared
store: types carry a namespace, and the console checks every model or data
change against the namespace of the type it touches — a namespace author may
add types, rules, restrictions, gates and tuples inside their namespace,
while relations, conditions, the DSL apply and types without a namespace are
store-wide and need the store role. Both namespace roles open the store (two
link tuples written on the first grant make the store's `can_view` reach the
namespace). Namespaces themselves are managed on the Model tab: a type gets
one on creation or through "Namespace…" on its row (empty = store-wide), the
summary under the types table renames a namespace, moving its types and its
role assignments together — a namespace exists exactly as long as a type
names it.

Who should use the console for what: the **platform team** creates and
retires stores and owns shared core types (`platform:admin`, store `owner`);
**model owners** per bounded context are `author`/`publisher` on their store
or namespace; **application developers** are `viewer` plus `tester` and use
the Test tab under the test policy; **auditors** are `auditor`. One store per
cluster of bounded contexts that share identity and vocabulary and need
decisions across applications, namespaces for ownership inside it; separate
stores where nothing is shared (and always per tenant).

## How the access works

- **People** are `user:<id>` in the console store, the id read from the
  **ID token** — what OpenID Connect issues to the console about the person
  who signed in; the access token is the API's and is only forwarded to
  pgauthzd (its `scope` decides the Test pages, see below). The id is the
  first non-empty of `CONSOLE_SUBJECT_ID_CLAIMS` (default
  `preferred_username,sub`; dotted paths allowed), or a CEL expression over
  the claims in `CONSOLE_SUBJECT_ID_CEL` (`has(claims.upn) ? claims.upn :
  claims.sub`) for identity providers whose claims need shaping — the same
  id the issuer's delegated admin rule derives for pgauthzd must come out.
  Token-technical claims (`iss`, `iat`, `exp`, `aud`, `azp`, `jti`, `sid`, …)
  are refused at startup and never taken as an identity: they are always
  present, and a typo there would make every sign-in the same person.
  The local admin sign-in: `user:<CONSOLE_LOCAL_ADMIN_USER>`, with the
  configured teams instead of token claims.
- **Directory memberships come from the ID token, as contextual tuples.** For
  every realm role, group and organization in the ID token the BFF adds
  `user:alice member team:role_<name>` / `team:group_<path>` / `team:org_<alias>`
  to each console check (`CONSOLE_TEAM_CLAIMS`, default
  `role=realm_access.roles,groups,organization`). Nothing is written: the
  IdP stays the source of truth for membership, and the Access tab can grant
  a role to a team that only exists there. The identity provider must put
  those claims into the ID token (Keycloak: the mappers' "add to ID token",
  which the demo's `console-bff` client sets for realm roles and groups).
- **Explicit roles** are ordinary tuples of the console store, written by the
  Access tab (`user:bob tester store:demo`). The creator of a store becomes
  its first owner; ownership is transferable; the last owner cannot be
  removed.
- **`pgauthz:test` on the session's token opens the Test pages.** A session
  whose access token carries `pgauthz:*` scopes but not `pgauthz:test` sees
  no Test tab and gets no `can_run_tests` (nor the other `can_test_*`),
  whatever the console store grants — the identity provider decides whom it
  issues testing sessions to. The local admin has no token and is never
  masked. The demo's `console-bff` client carries the scope by default.
- **Technical users are subjects too.** A CI pipeline or a Terraform runner
  is `service_account:<client id>` in the console store and holds store,
  registry and platform roles like a person (`service_account:ci tester
  store:gdrive`). pgauthzd's admin API asks this store for them — and for
  people calling it with their own token — when the issuer's admin rule
  delegates (`"decide":{"store":"console"}`, see
  [pgauthzd/README.md → Admin API](../pgauthzd/README.md#admin-api-full-profile-admin_api_enabled)),
  so one Access tab manages who may test, roll out or publish, whether the
  caller is a person in the console or `pgauthzctl` in a job.
- **Decided twice, the second time for real.** The screen asks before it
  shows a button; the BFF asks again *inside* the transaction that makes the
  change, after taking a per-object lock (`pg_advisory_xact_lock` on
  `store:X` / `platform:default`). A role revoked in between denies the
  change, and two owners removing each other at once leave one owner — the
  last-owner rule is counted under the same lock. Because a store role can
  come from `platform#admin`, store changes hold the platform lock shared
  and platform-admin changes take it exclusively: revoking an admin waits
  for what they already started and denies what they start afterwards.
- **More than one identity provider.** Besides the platform's provider
  (`ISSUER`, `CLIENT_ID`, `CLIENT_SECRET`; its button says `PROVIDER_LABEL`,
  default: the issuer's host), a group issuer's admins can register the
  console as a client at their own provider (Platform → Issuers, *Console
  sign-in through this provider*: label, client id, client secret, an
  optional discovery URL when the provider's `openid-configuration` is not
  at the issuer's well-known location). The sign-in page then offers one
  button per reachable provider, a session remembers which one signed it
  in (refresh and logout go there), and the person's id and memberships
  come from that provider's ID token the way they do for the platform's —
  the delegated admin rule pgauthzd holds for the same issuer must derive
  the same id. A discovery document naming another issuer takes the
  provider off the page (its tokens would never match). Registrations and
  secrets live in the console's own database (`console_providers`), like
  the sessions.
- **Outbound hosts.** Discover and a registered sign-in provider make the
  console fetch URLs an issuer admin typed. The host must be the platform
  issuer's, one of the fleet's environment-anchored issuers', or match
  `CONSOLE_OUTBOUND_HOSTS` (`*.idp.example, login.microsoftonline.com`);
  anything else is refused with a message naming the setting, and
  redirects are never followed — an issuer admin cannot turn the console
  into a request proxy into the network. pgauthzd has the same list for
  the keys it fetches: `GROUP_ISSUER_HOSTS`. Deployments with a dedicated
  egress proxy that enforces the policy set
  `CONSOLE_OUTBOUND_HOST_POLICY=proxy` (and `OUTBOUND_HOST_POLICY=proxy`
  on pgauthzd) with `HTTPS_PROXY` / `NO_PROXY` in the environment: the
  in-app checks are then off and the proxy decides. `off` is for
  development and refused in production.
- **Groups at scale.** Platform → Groups lists a page of the groups the
  person may see, searched on the server by name, description or a store
  name; which groups those are is one reverse search in the console store,
  not a check per group, and the same query decides whether the Groups tab
  shows. The group pickers (a store's group, moving a store, sharing
  models, an issuer's group) fetch matching names as you type.
- **Auto-login.** An internal deployment with one provider needs no
  sign-in page: `CONSOLE_AUTO_LOGIN=true` sends a signed-out visitor
  straight to the platform's provider (an issuer URL names a registered
  one instead; a registered provider can also be marked *Sign people in
  here automatically* — one provider at most, the platform's wins). The
  chooser stays reachable: after a sign-out (once), at
  `<console>/?login=select`, and `?login=<issuer>` deep-links into one
  provider — a tenant's bookmark. An issuer's **alias** (Platform →
  Issuers, the binding row's short name) stands for the URL in both:
  `?login=tenant-a`, `CONSOLE_AUTO_LOGIN=tenant-a`.
- **Sessions live as long as the access token.** Memberships come from the
  token, so the BFF renews it with the refresh token shortly before expiry
  and ends the session (401, sign in again) when it cannot. The cookie's 8
  hours are an upper bound, not a promise.
- **"Your own access" in the test policy** means the person's id under the
  console subject type or one of `CONSOLE_SELF_SUBJECT_TYPES` (the types
  that denote people in the managed stores); `agent:alice` is another
  principal and needs `can_test_others`.
- **The platform admin** reaches every store through `store:X platform
  platform:default`: they can see it, adopt unclaimed stores and reassign
  owners, but editing, publishing or sharing still needs a store role.
- **Store groups** ([ADR 0017](../docs/adr/0017-store-groups.md)) sit one
  level below the platform: `group:<name>` carries `admin` and
  `issuer_admin`, and `store:X group group:<name>` links a store to its
  group the way `store.platform` links it to the platform — a group admin
  sees and administers every store of the group (`can_view`,
  `can_manage_access`), a platform admin every group. Membership is the
  engine's (`authz.store_groups`, managed under Platform → Groups and over
  the admin API); the console mirrors it as those link tuples and keeps
  them in step on every listing. New stores land in the `default` group
  unless the form says otherwise; a store outside every group is its own
  group of one. Moving a store between groups is the platform's, since it
  changes who administers it. **Roles on a group reach its stores:** every
  store role exists on `group:<name>` too (`tester`, `viewer`, `author`, …,
  granted under *Admins & sharing*), and each store capability is also
  "from group" — a team may test every store of groups A and B and view one
  store of group C, with three grants. The stores list filters by group.
  **Group issuers** (phase 2): under Platform →
  Issuers a row may name a store group instead of store patterns and carry
  the provider's own trust anchor (JWKS URL, discovered from the issuer
  URL, and the audiences); its tokens reach the group's stores and nothing
  else, so the group's admins (`can_manage_issuers` on the group) add their
  tenant's identity provider themselves, bounded by the group. Such a row
  may carry delegated admin rules only. **Model sharing** (phase 3): a
  registry model belongs to the group whose store published it; a store
  applies its own group's and the platform's models, another group's only
  after that group shared them (*Models shared with* under the group in
  Platform → Groups, `model_consumer`); the Rollout plan names the blocker
  otherwise, and the Registry shows every model's owner.
- **Every action is attributed and recorded.** Writes run in one
  transaction with `authz.performed_by = user:alice`, so the tuple audit
  trail, `created_by` of a published version and `applied_by` of a rollout
  name the person, not the service role. Each console action is also an
  event in the console store's action log (`record_event('console', 'user',
  'alice', 'can_edit_model', 'store', 'demo', …)`), which the Activity tab
  shows.
- A **403** from the BFF names the missing capability and object, and the UI
  says so ("This needs *edit model* on store:demo").

## Tests

`go test ./...` in `backend/` runs the unit tests; the database-backed race
tests (concurrent last-owner removal, platform-revocation ordering, the
namespace-rename gate) need `PGAUTHZ_TEST_DATABASE_URL` and a console store
(`PGAUTHZ_TEST_CONSOLE_STORE`, default `console`) and skip without them.
`../tests/test-console-go.sh` loads the fixture as `console_gotest`, runs
them as mandatory (`PGAUTHZ_TEST_REQUIRE_DATABASE=1`) and drops the store;
`tests/test-all.sh` and CI include it. The access model's own SQL checks are
`../examples/models/console/tests.sql` (run by `tests/test.sh`).

The **browser tests** (`frontend/tests/ui/`, Playwright on headless
Chromium) cover what handler tests cannot: the share dialog's
request/response race, Save's binding to the loaded object, the post-save
state when the refresh fails, the expiry chip; the Decisions tab's summary,
pager, filters, detail with its trace, and the replay hand-over into Test
(`decisions.spec.js`, over 30 lines `decisions.sql` loads into the console's
database through the console-db service — the spec skips without it); the Data
subject tab's look-up, objects table, relation filter, download links and
the erasure's confirmation step (`subject.spec.js`); Platform →
Issuers' create / validate / edit / history / remove round trip (`issuers.spec.js`,
one issuer per run under `https://uitest.example/`, deleted on exit). They need a running console
with the local admin — `./start.sh --console-local`, then
`../tests/test-console-ui.sh`, which loads `frontend/tests/ui/fixture.sql`
as the store `console_uitest`, runs `npx playwright test` (installing the
pinned Chromium build into Playwright's cache on first use) and drops the
store; without a console at `CONSOLE_URL` (default
`http://localhost:8095/console/`) it skips, with
`PGAUTHZ_TEST_REQUIRE_CONSOLE=1` it waits up to a minute for one and fails
instead. `tests/test-all.sh` includes it (skipping without a console); CI
enforces it in its own job, `console-ui-test`, which brings up the
console-local stack and runs the script with the require flag.

### API shapes

`frontend/src/types.js` holds the BFF's response shapes as JSDoc typedefs
(no runtime): the `api.js` calls declare what they resolve to and each
component types the state it keeps a response in, so an editor resolves
fields and flags a misspelt one. Keep it in step with the Go structs' json
tags when a response changes.

### Test ids

Every control an end-to-end test would drive carries a `data-testid`, named
`<tab>-<thing>[-<key>]` in kebab-case: the tab or screen first (`model`,
`admin`, `activity`, `store`), then the element, then the item it belongs to
when there is one (`model-type-labels-edit-document`,
`model-grant-rule-document-viewer`, `admin-retire-submit`,
`activity-view-model`, `store-tab-admin`). New UI gets them as it is built,
so a Playwright suite can select by role and test id instead of by text,
which is translated.

## Pieces

- `backend/` — the Go BFF (`cmd/console`, `internal/{config,oidc,server}`):
  OIDC login (code + PKCE, confidential client), sessions in its own
  Postgres, the gate (`internal/server/authz.go`), one handler file per tab.
  Talks to the engine as the `authz_console` role
  (`db/security/roles.sql`): admin tier + contextual-tuple checks + SELECT on
  the metadata and audit tables — the console store is the gate in front of
  that privilege.
- `frontend/` — a Lit 3 SPA with no build step (import map pins `lit`);
  `npm run check` lints. Light DOM, styled by `styles.css`; the explain tree
  is the playground's component.
- [`../pgauthzadm`](../pgauthzadm) — the embeddable library the BFF uses for
  model export, the SQL rendering and the registry lifecycle; `pgauthzctl`
  uses the same code (no subprocesses in the container).
- `compose-console.yml`, `Dockerfile` (build context = repo root, for
  `pgauthzadm`), `proxy.conf` (serves `/console/` and `/playground/` on
  `app.pgauthz.test`, so both overlays compose), Keycloak client
  `keycloak/terraform/client.console-bff.tf`.

Configuration (environment): `ENGINE_DSN`, `PG_DSN` (sessions), `ISSUER`,
`CLIENT_ID`/`CLIENT_SECRET`, `REDIRECT_URI`, `BASE_URL`, `BASE_PATH`,
`TLS_CA_FILE`, `CONSOLE_STORE` (default `console`), `CONSOLE_PLATFORM_ID`,
`CONSOLE_REGISTRY_ID`, `CONSOLE_SUBJECT_TYPE`, `CONSOLE_SUBJECT_ID_CLAIMS`, `CONSOLE_SUBJECT_ID_CEL`, `CONSOLE_SELF_SUBJECT_TYPES`, `CONSOLE_TEAM_CLAIMS`,
`CONSOLE_I18N_DIR` (translation overrides), `CONSOLE_OPA_URL` / `CONSOLE_OPA_TOKEN` (Policies tab), `PGAUTHZD_URL` (readiness shown on Settings), `PGAUTHZD_ADMIN_URL` (a pgauthzd admin listener — Platform → Issuers then runs over the admin API as the signed-in person; `PGAUTHZD_ADMIN_CERT` / `_KEY` / `_CA` the console's client certificate for sessions without a token, the local admin), `PGAUTHZD_INTERNAL_URL` / `PGAUTHZD_SERVICE_TOKEN` (a pgauthzd's internal callback listener and OPA's service token — without the admin URL, Platform → Issuers shows the issuer set in force from it; empty: the rows only), `PGAUTHZD_DECISION_URL` (the
"as me" test mode; empty hides it), `CONSOLE_TRACE_URL` (the tracing UI's trace page with a
`{trace_id}` placeholder — the Decisions tab links a decision into the application's trace), `DPOP_ENABLED` (default `false`: sign-ins obtain access tokens bound to a key of the session — DPoP, RFC 9449 — and the console proves that key when it presents a person's token to pgauthzd; needed when pgauthzd runs with `DPOP=required`, and the identity provider must support DPoP for the console's client), `ERROR_DETAILS_ENABLED` (default `false`: a refusal that stems from the deployment's configuration — today pgauthzd refusing a session's token over DPoP — shows the generic message, and its reason with the setting to change goes to the server log only; `true` shows the reason in the error box, for setting a deployment up), `SUBJECT_ERASURE_ENABLED` (default `false`: the Data
subject tab's erasure, for platform admins; the takeout and the export need no switch), `CONSOLE_LOCAL_ADMIN_USER` / `_PASSWORD` /
`_TEAMS` / `_ALLOW_IN_PRODUCTION` (the local admin sign-in; `ISSUER` may then be
empty).

## What is not there yet

- **Decisions across stores.** The Decisions tab is per store; a
  platform-wide view (every store, every instance) and alerting on the
  summary are not built. The "as me" test mode shows OPA's part for one
  decision; the logged line (`via`, `policy`, `hooks`, `hook_denials`) is
  in the tab's detail.
- **Arbitrary subjects through OPA.** With `FORWARD_TOKEN_TO_OPA`, OPA takes
  the subject from the token, so the OPA path is self-subject only; other
  subjects are decided engine-direct (no hooks). A tester-grade PEP client
  (ADR 0014) with a service token would lift that.
- **Saved test scenarios.** The matrix a tester builds is not yet saved as a
  `tests.authz.yaml` fixture; the runner lives in pgauthzctl.
- **Replacing the playground.** The console is the successor of
  [`playground/`](../playground/README.md); still to move over before the
  playground goes: the resolution-path **graph** (the explain tree is shown
  as a tree here, not drawn), the DOT export, and the "act as the PEP" bar
  (record / reserve events against a store's gates). Then the playground,
  its Keycloak client and its compose overlay are removed.
- **Identities are usernames.** People are `user:<preferred_username>`,
  so a username reassigned in the IdP inherits the old holder's console
  roles. The durable key is `(issuer, sub)`; moving to it means a mapping
  table (or `user:<issuer-alias>|<sub>` ids) and a display-name lookup for
  the Access tab, and it changes every tuple in the console store — a
  deliberate open item while there are no deployments to migrate. Until
  then, treat username reuse as an IdP policy question.
- **Scenarios never touch real data.** A scenario run creates an ephemeral
  store, rebuilds the managed store's current model in it (or applies a
  registry model), writes the fixture's own tuples and decides there; the
  fixture cannot name the store it runs in, and nothing of the managed
  store's tuples takes part — a check that passes on live data fails in a
  scenario until the fixture lists the facts it needs. The one way real data
  enters a fixture is "Seed from the store's data", which is an export: it
  goes through the Data tab's export endpoint, needs `can_export` and is
  recorded in the console's action log like any export, capped at 500
  tuples. A saved fixture is readable by everyone with `can_run_tests` on
  the store (as the Data tab is with `can_view`), and the export for
  pgauthzctl returns that fixture plus the model as DSL — the model, not
  the data.
- **End-user sharing semantics.** The Data tab's Add writes tuples directly
  for console sharers; its Share dialog exercises `apply_grants` under the
  grant rules as a chosen actor, which is what an application does through
  pgauthzd with the token's subject — the console lets a sharer act as any
  subject, pgauthzd does not. That is the contract, not an oversight: the
  actor is *chosen*, so `can_grant` (sharer, owner, namespace author) is a
  highly trusted console role — the same trust the tab's direct Add/Remove
  carries, bounded by the engine's grant rules for the chosen actor rather
  than by nothing — and every save is recorded as the signed-in person
  with the actor and object named, so the trail shows who acted as whom.
  The dialog lists live holders of the offered relations only, the first
  200 per relation with the full count beside them; the rest are revoked
  from the tuple list.
- **pgauthzd as the data plane.** The BFF goes to the engine directly (one
  service role, gated by the console store). Routing writes through
  pgauthzd-full with the person's token as an ADR 0014 PEP client would add
  the daemon's decision log and claim gates; the Keycloak client already
  carries the API audience for that.
- **Model import from files** and the playground's graphs are not absorbed
  yet (pasting `.fga` content into "Edit as DSL" works, since it is the same
  parser pgauthzctl uses); the playground overlay still runs alongside
  (`--playground --console`).
- No model-change preview: edits are live in the store (publish the model
  first, then roll back by applying the previous version).
