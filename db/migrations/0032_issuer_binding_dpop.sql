-- 0032: a binding row's DPoP mode. An instance decides per issuer whether
-- access tokens must be sender-constrained (RFC 9449; pgauthzd DPOP, and
-- "dpop" per issuer in JWT_ISSUERS). Issuers that exist only as a row —
-- group issuers (0029) — had no place to say so, and a tenant could not ask
-- for more than the instance's default. A row may only tighten: 'optional'
-- or 'required', never 'off'; NULL = as the instance (or its environment
-- entry) says. The daemon applies the stricter of the two.
ALTER TABLE authz.issuer_bindings
    ADD COLUMN dpop text CHECK (dpop IN ('optional', 'required'));

ALTER TABLE authz.issuer_bindings_audit
    ADD COLUMN dpop text;
