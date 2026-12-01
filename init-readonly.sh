#!/usr/bin/env bash
#
# Installs the READ-ONLY engine excerpt: the substrate + read CODE profiles only
# (see db/engine/manifest.sh) — access checks, search (list_*), explain, and
# condition evaluation, with NO write/management API and NO audit triggers or
# functions. The structural migrations create all tables (including the audit
# tables), but with no audit code they stay inert in a read replica.
#
# Intended for an APPLICATION database that holds a replicated copy of the
# tuples + model (see db/replication/) and answers access queries locally,
# the in-database alternative to calling a central authz service per check.
# The replicated authz.* tables are populated by logical replication; this
# script only installs the engine that reads them.
#
# WARNING: this resets the authz schema (DROP SCHEMA authz CASCADE). Point it at
# the target app database, never at a primary that holds the authoritative
# write side.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/env.sh"
source "$SCRIPT_DIR/db/engine/manifest.sh"

echo "==> Resetting schema (clean install)..."
reset_schema

echo "==> Applying structural migrations (sqlx)..."
apply_migrations

# Read-only loads only the substrate + read CODE — no write/management API, no
# audit triggers/functions. Migrations create all tables (incl. the audit
# tables), but without the audit code they stay inert in a read-only replica.
echo "==> Loading engine code (read-only: substrate + read)..."
while IFS= read -r f; do
  psql_file "$PG_DB" "$SCRIPT_DIR/db/engine/$f"
done < <(engine_files_for substrate read)

echo "==> Setting up read-only security role..."
psql_file "$PG_DB" "$SCRIPT_DIR/db/security/roles_readonly.sql"

# Optional CEL evaluator, only if the replicated store uses lang='cel'
# conditions and the pg_cel extension is present in this image.
check_pg_cel_consistency "$PG_DB"
echo "==> Enabling CEL evaluator (pg_cel) if available..."
if [ "$(psql_exec "$PG_DB" -tA -c "SELECT 1 FROM pg_available_extensions WHERE name = 'pg_cel'" 2>/dev/null)" != "1" ]; then
  echo "    pg_cel not installed — sql conditions only"
elif psql_exec "$PG_DB" -v ON_ERROR_STOP=1 -c "CREATE EXTENSION IF NOT EXISTS pg_cel SCHEMA authz;" >/dev/null; then
  echo "    pg_cel enabled — CEL conditions evaluable"
else
  # Shipped but not loadable (see init.sh): fail instead of running without CEL.
  echo "ERROR: the image ships pg_cel but CREATE EXTENSION failed (see above)." >&2
  exit 1
fi

echo ""
echo "==> Read-only engine installed (no write API, no audit tables)."
echo "    Populate authz.* via replication from the central store, then run"
echo "    access checks locally: SELECT authz.check_access(...);"
