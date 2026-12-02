// Package pgauthzadm is the embeddable administration library for pgauthz:
// model export and rendering, the model registry lifecycle (status,
// versions, plan, publish, apply, rollout), and the tests.authz.yaml
// fixture format with its runner (fixture.go). It is the shared part of the
// pgauthzctl CLI, extracted so long-running processes (the management
// console's BFF) call the engine in-process instead of spawning a CLI.
//
// The subpackage oauthclient is the client half of a FAPI 2.0 style
// deployment (private_key_jwt, DPoP proofs), kept here because this is the
// module every Go component shares.
//
// Every function takes a DB — satisfied by *pgx.Conn, pgx.Tx and
// *pgxpool.Pool — and maps 1:1 onto the engine's SQL API (docs/API.md). The
// library adds no authorization of its own: callers decide who may call what
// (pgauthzctl: whoever holds the DSN; the console: its own authorization
// store), and the connection role bounds what the engine permits.
package pgauthzadm
