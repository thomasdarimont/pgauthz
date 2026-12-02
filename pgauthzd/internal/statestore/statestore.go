// Package statestore is pgauthzd's own database: the small amount of state a
// stateless daemon still has to share between its instances. It is separate
// from the engine's database on purpose — the check path stays read-only
// there (ADR 0012), replicas cannot be written to, and what is kept here is
// operational, short-lived and the daemon's, not authorization data.
//
// First tenant: the DPoP proofs already used (RFC 9449 §11.1), so a proof
// accepted by one instance is refused by every other one.
package statestore

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema is the schema the store creates and owns.
const Schema = "pgauthzd_state"

// The proofs table is UNLOGGED: a row matters for about a minute, so
// surviving a crash is not worth a WAL record per request. After a crash or
// a failover the table is empty, which re-opens the replay window for the
// proofs then in flight — the same exposure as a restarted instance.
const ddl = `
CREATE SCHEMA IF NOT EXISTS pgauthzd_state;
CREATE UNLOGGED TABLE IF NOT EXISTS pgauthzd_state.dpop_proofs (
	proof      bytea PRIMARY KEY,          -- sha256(key thumbprint, jti)
	expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS dpop_proofs_expires_at ON pgauthzd_state.dpop_proofs (expires_at);
`

// Store is the state database.
type Store struct {
	pool *pgxpool.Pool
	stop chan struct{}
	done chan struct{}
}

// Open connects, creates the schema when it is missing and starts the
// sweeper. The role needs CREATE on the database (or an existing
// pgauthzd_state schema it owns).
func Open(ctx context.Context, dsn string) (*Store, error) {
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("STATE_DATABASE_URL: %w", err)
	}
	if pc.MaxConns > 8 || pc.MaxConns == 0 {
		pc.MaxConns = 8 // single-row statements; a few connections go a long way
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("state store: %w", err)
	}
	s := &Store{pool: pool, stop: make(chan struct{}), done: make(chan struct{})}
	if err := s.init(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("state store: %w", err)
	}
	go s.sweep()
	return s, nil
}

// init creates the schema. Several instances start at once, and concurrent
// CREATE … IF NOT EXISTS can still collide in the catalog, so the DDL runs
// under a transaction-scoped advisory lock.
func (s *Store) init(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('pgauthzd_state.init'))`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, ddl); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SeenProof records a DPoP proof and reports whether it was recorded before
// — by this instance or any other. key identifies the proof (key thumbprint
// and jti); expires is when the proof can no longer pass on its own.
func (s *Store) SeenProof(ctx context.Context, key string, expires time.Time) (bool, error) {
	sum := sha256.Sum256([]byte(key))
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO pgauthzd_state.dpop_proofs (proof, expires_at) VALUES ($1, $2) ON CONFLICT (proof) DO NOTHING`,
		sum[:], expires)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 0, nil
}

// Ping reports whether the store answers (readiness).
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// sweep removes expired proofs. Every instance sweeps; the statement is
// cheap when there is nothing to do.
func (s *Store) sweep() {
	defer close(s.done)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if _, err := s.pool.Exec(ctx, `DELETE FROM pgauthzd_state.dpop_proofs WHERE expires_at < now()`); err != nil {
				slog.Warn("state store: sweeping expired DPoP proofs failed", "error", err)
			}
			cancel()
		}
	}
}

// Close stops the sweeper and closes the pool.
func (s *Store) Close() {
	close(s.stop)
	<-s.done
	s.pool.Close()
}
