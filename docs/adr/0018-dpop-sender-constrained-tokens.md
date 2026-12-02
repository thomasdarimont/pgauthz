# ADR 0018 — DPoP sender-constrained access tokens

- **Status:** Accepted (implemented 2026-12-02)
- **Date:** 2026-12-02
- **Deciders:** maintainers
- **Relates to:** [0007](0007-pgauthzd-front-door.md) (pgauthzd validates the
  JWT), [0014](0014-subject-assertion-policy.md) (PEP clients),
  [0016](0016-issuer-bindings-and-admin-api.md) (the admin API uses the same
  middleware), `pgauthzd/README.md` → Authentication

## Context

pgauthzd accepted bearer JWTs only: whoever holds a token can use it until it
expires. Profiles such as FAPI 2.0 require access tokens to be
sender-constrained, either by mutual TLS or by DPoP (RFC 9449), and exclude
RS256 in favour of PS256, ES256 and EdDSA. Deployments that cannot run a
client-certificate PKI across organisations choose DPoP, and a policy
decision point inside such a deployment has to speak it like any other
resource server.

Two properties of pgauthzd shape the design. It is stateless and scaled out,
so there is no shared place to remember which proofs were already used. And
it is called both by services with their own tokens and by components that
forward a user's token.

## Decision

1. **Three modes, per instance and per issuer.** `DPOP=off|optional|required`,
   overridable with `"dpop"` in a `JWT_ISSUERS` entry. A binding row
   (`authz.issuer_bindings.dpop`, migration 0032) may ask for `optional` or
   `required`; like every row it only narrows, so the stricter of row and
   environment applies and `off` is refused in a row. The default is
   `optional`: bearer tokens behave as before, and a token that carries
   `cnf.jkt` is accepted only with the `DPoP` scheme and a valid proof.
   Accepting a bound token as a bearer token would be the downgrade the
   binding exists to prevent (RFC 9449 §7.1), so `optional` is not `off`.
2. **Proof verification follows RFC 9449 §4.3 completely**: type, algorithm
   allow-list, embedded public key without private material, `htm`, `htu`,
   `iat` window, `ath`, thumbprint equal to `cnf.jkt`, unseen `jti`.
3. **`htu` is checked against configured base URLs** (`DPOP_BASE_URLS`,
   default `BASE_URL`). Without them the request's own host is used, as for
   the discovery document; that is acceptable for development and documented
   as something to set in production, because the caller chooses the `Host`
   header.
4. **Replay protection: memory first, then pgauthzd's own state store.**
   Each instance keeps the `jti` values of accepted proofs in memory until
   the proof is too old to pass. With `STATE_DATABASE_URL` it also records
   them in a database of the daemon's own (schema `pgauthzd_state`, an
   unlogged table), so a proof used at one instance is refused by all. The
   store is not the engine's database: the check path stays read-only
   there, and replicas cannot be written to. A store that does not answer
   fails DPoP requests with 503. Without the store the cross-instance
   window is the proof's lifetime, and a full cache refuses new proofs.
5. **Optional server nonces** (`DPOP_NONCE_KEYS`) make a proof carry a
   value the deployment issued recently, which stops proofs minted in
   advance. A nonce is its minting time and an HMAC over it, so every
   instance holding the keys accepts it and nothing is stored.
6. **Algorithms are allow-lists.** `JWT_SIGNING_ALGS` for access tokens (now
   including PS256/384/512 and EdDSA), `DPOP_SIGNING_ALGS` for proofs (RS256
   and its siblings supported but not in the default).
7. **The client half ships with it.** `pgauthzadm/oauthclient` implements
   private_key_jwt and DPoP proofs with the standard library, and
   `pgauthzctl` uses it, so a deployment with `DPOP=required` is usable from
   day one. It lives in `pgauthzadm` because every Go module already depends
   on it.

## Consequences

- Only the client a token was issued to can produce its proof. The
  management console is that client for its sessions: with `DPOP_ENABLED`
  it keeps a key per session, sends the proof with the token request and
  the refresh, and with every call that presents the person's token. A
  gateway that passes on tokens issued to another client cannot, and under
  `required` must call as a PEP with its own bound token.
- With `OPA_URL` set, pgauthzd checks the proof and forwards the token; OPA
  re-verifies the signature and never sees the proof. pgauthzd is the front
  door, so this is the intended place for the check.
- Every DPoP request costs one insert into the state store when one is
  configured; a repeat at the same instance is refused from memory. The
  table is unlogged, so after a database crash or failover the proofs then
  in flight can be replayed once, as after an instance restart.
- Without the state store, a captured token and proof can be replayed once
  against each other instance within `DPOP_PROOF_MAX_AGE` (60 s by
  default), for the same method and URL. Nonces do not change this, since
  a nonce outlives a proof; a shorter proof lifetime and load-balancer
  affinity on the `Authorization` header narrow it.
- The console stores the session key next to the session's tokens, in its
  own database. It has the same sensitivity as the refresh token there.
- A group issuer, which exists only as a row, takes the instance's mode
  unless its row asks for more. A tenant's admins can therefore require
  DPoP for their own identity provider, and cannot switch it off.

## Alternatives considered

- **A `jti` table in the engine's database.** Would put a write on the
  check path and fail on replicas (ADR 0012, ADR 0013). The state store is
  a separate database for this reason.
- **One DPoP key for the whole console** instead of one per session. Fewer
  keys to store, but every session's tokens would be bound to the same key,
  and replicas would have to share it.
- **Mutual TLS sender constraining (RFC 8705).** Already possible for the
  admin listener's client certificates; as the general mechanism it needs a
  PKI every caller takes part in and TLS termination at pgauthzd.
- **`off` as the default.** Would keep accepting bound tokens as bearer
  tokens after an upgrade; `optional` changes nothing for tokens without
  `cnf.jkt` and closes the downgrade for those with it.
