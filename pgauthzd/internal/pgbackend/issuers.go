package pgbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"thomasdarimont.de/authz/pgauthzd/internal/authz"
	"thomasdarimont.de/authz/pgauthzd/pkg/issuers"
)

// IssuerBindingsRevision is the current revision of authz.issuer_bindings —
// what the reloader polls (reader tier, SECURITY DEFINER function).
func (b *Backend) IssuerBindingsRevision(ctx context.Context) (int64, error) {
	var rev int64
	err := b.readPool(ctx).QueryRow(ctx, `SELECT authz.issuer_bindings_revision()`).Scan(&rev)
	return rev, err
}

// IssuerBindings lists the database's issuer bindings.
func (b *Backend) IssuerBindings(ctx context.Context) ([]issuers.Binding, error) {
	rows, err := b.readPool(ctx).Query(ctx, `
		SELECT issuer, stores, db_roles, client_db_roles, pep_clients, enabled, coalesce(description, ''),
		       created_at, coalesce(created_by, ''), updated_at, coalesce(updated_by, ''),
		       coalesce(store_group, ''), coalesce(jwks_url, ''), coalesce(audience, ''), audiences, admin, coalesce(alias, ''), coalesce(dpop, '')
		  FROM authz.list_issuer_bindings()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []issuers.Binding
	for rows.Next() {
		var r issuers.Binding
		var admin []byte
		if err := rows.Scan(&r.Issuer, &r.Stores, &r.DBRoles, &r.ClientDBRoles, &r.PEPClients, &r.Enabled, &r.Description, &r.CreatedAt, &r.CreatedBy, &r.UpdatedAt, &r.UpdatedBy,
			&r.StoreGroup, &r.JWKSURL, &r.Audience, &r.Audiences, &admin, &r.Alias, &r.DPoP); err != nil {
			return nil, err
		}
		if len(admin) > 0 {
			if err := json.Unmarshal(admin, &r.Admin); err != nil {
				return nil, fmt.Errorf("issuer %s: admin rules: %w", r.Issuer, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IssuerBindingsAudit: one page of authz.issuer_bindings_audit (newest
// first, keyset by seq) and the total, for one issuer or every one.
func (b *Backend) IssuerBindingsAudit(ctx context.Context, issuer string, groups []string, limit int, before *int64) ([]issuers.AuditRow, int64, error) {
	var iss any
	if issuer != "" {
		iss = issuer
	}
	var grp any
	if groups != nil {
		grp = groups
	}
	rows, err := b.readPool(ctx).Query(ctx, `
		SELECT seq, action, performed_at, coalesce(performed_by, ''), issuer, stores, enabled, coalesce(description, ''), coalesce(store_group, '')
		  FROM authz.list_issuer_bindings_audit($1, $2, $3, $4)`, iss, limit, before, grp)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []issuers.AuditRow{}
	for rows.Next() {
		var a issuers.AuditRow
		if err := rows.Scan(&a.Seq, &a.Action, &a.PerformedAt, &a.PerformedBy, &a.Issuer, &a.Stores, &a.Enabled, &a.Description, &a.StoreGroup); err != nil {
			return nil, 0, err
		}
		if a.Stores == nil {
			a.Stores = []string{}
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var total int64
	err = b.readPool(ctx).QueryRow(ctx, `SELECT authz.count_issuer_bindings_audit($1, $2)`, iss, grp).Scan(&total)
	return out, total, err
}

// ListenIssuerBindings wakes onChange on every NOTIFY authz_issuer_bindings
// (sent by the binding trigger) until ctx ends. A dedicated connection from
// the primary pool; a lost connection is retried every few seconds. Polling
// is the fallback the reloader always runs, since NOTIFY does not reach a
// hot standby.
func (b *Backend) ListenIssuerBindings(ctx context.Context, onChange func()) {
	for ctx.Err() == nil {
		conn, err := b.pool.Acquire(ctx)
		if err == nil {
			if _, err = conn.Exec(ctx, "LISTEN authz_issuer_bindings"); err == nil {
				for ctx.Err() == nil {
					if _, err = conn.Conn().WaitForNotification(ctx); err != nil {
						break
					}
					onChange()
				}
			}
			conn.Release()
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// AssertAdmin verifies the connection role holds authz_admin — what the
// admin API's SQL functions require; a management instance without it
// refuses to start rather than fail every call.
func (b *Backend) AssertAdmin(ctx context.Context) error {
	var ok bool
	if err := b.pool.QueryRow(ctx, `SELECT pg_has_role(current_user, 'authz_admin', 'MEMBER')`).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the connection role is not a member of authz_admin (connect a management instance as a role that holds it, e.g. pgauthzd_admin)")
	}
	return nil
}

// SetIssuerBinding creates or replaces a binding (authz.set_issuer_binding)
// as the connection role; the actor is recorded in the audit row.
func (b *Backend) SetIssuerBinding(ctx context.Context, bnd issuers.Binding, performedBy string, expect *issuers.Expect) (int64, error) {
	var expectExists any
	expectGroup := issuers.ExpectAny
	if expect != nil {
		expectExists = expect.Exists
		if expect.Exists {
			expectGroup = expect.Group
		}
	}
	cdr, _ := json.Marshal(orMap(bnd.ClientDBRoles))
	pep, _ := json.Marshal(orMapList(bnd.PEPClients))
	admin, _ := json.Marshal(bnd.Admin)
	if bnd.Admin == nil {
		admin = []byte("[]")
	}
	var rev int64
	err := b.pool.QueryRow(ctx, `SELECT authz.set_issuer_binding($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15, $16, $17)`,
		bnd.Issuer, orSlice(bnd.Stores), orSlice(bnd.DBRoles), string(cdr), string(pep), bnd.Enabled, nullable(bnd.Description), nullable(performedBy),
		nullable(bnd.StoreGroup), nullable(bnd.JWKSURL), nullable(bnd.Audience), orSlice(bnd.Audiences), string(admin), nullable(bnd.Alias), expectGroup, expectExists, nullable(bnd.DPoP)).Scan(&rev)
	return rev, bindingError(err)
}

// bindingError surfaces the engine's validation of a binding
// (authz._validate_issuer_binding raises invalid_parameter_value) as the
// caller's 400 with the engine's message, an ownership race (ZA003: the
// row changed hands since the caller read it) as issuers.ErrOwnership
// (409); anything else stays a fault.
func bindingError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "22023":
			return fmt.Errorf("%w: %s", authz.ErrInvalidRequest, pgErr.Message)
		case "ZA003":
			return fmt.Errorf("%w: %s", issuers.ErrOwnership, pgErr.Message)
		}
	}
	return err
}

// IssuerBindingHistoryGroups: the store groups an issuer's binding ever
// belonged to (authz.issuer_binding_history_groups).
func (b *Backend) IssuerBindingHistoryGroups(ctx context.Context, issuer string) ([]string, error) {
	rows, err := b.readPool(ctx).Query(ctx, `SELECT g FROM authz.issuer_binding_history_groups($1) g`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DeleteIssuerBinding drops a binding (authz.delete_issuer_binding).
func (b *Backend) DeleteIssuerBinding(ctx context.Context, issuer, performedBy, expectGroup string) (bool, error) {
	var existed bool
	err := b.pool.QueryRow(ctx, `SELECT authz.delete_issuer_binding($1, $2, $3)`, issuer, nullable(performedBy), expectGroup).Scan(&existed)
	return existed, bindingError(err)
}

func orSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
func orMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
func orMapList(m map[string][]string) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	return m
}
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
