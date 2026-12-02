#!/usr/bin/env bash
#
# pgauthzd's state store against a real database (pgauthzd/internal/statestore):
# two instances creating the schema at once, a DPoP proof recorded by one and
# refused by the other, exactly one winner in a race. Creates and drops its
# own database (pgauthzd_state_gotest) in the stack's PostgreSQL. Mandatory:
# a skipped test fails the script.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PG_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$PG_DIR/env.sh"

if ! command -v go >/dev/null 2>&1; then
    echo "    SKIP  go not on PATH — skipping the state store tests"
    echo "==> 0 passed, 0 failed (of 0 go unit checks)"
    exit 0
fi

DB=pgauthzd_state_gotest
cleanup() {
    psql_exec postgres -q -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
echo "==> Creating the state database $DB..."
psql_exec postgres -q -v ON_ERROR_STOP=1 -c "CREATE DATABASE $DB" >/dev/null || exit 1

cd "$PG_DIR/pgauthzd"
out=$(PGAUTHZD_TEST_STATE_DSN="postgres://${PG_USER}:${PG_PASSWORD}@${PG_HOST}:${PG_PORT}/${DB}" \
      go test -count=1 -v ./internal/statestore/ 2>&1)
status=$?
echo "$out"

passed=$(echo "$out" | grep -c '^[[:space:]]*--- PASS:')
failed=$(echo "$out" | grep -c '^[[:space:]]*--- FAIL:')
skipped=$(echo "$out" | grep -c '^[[:space:]]*--- SKIP:')
if [ "$skipped" -gt 0 ] || [ "$passed" -eq 0 ]; then
    echo "ERROR: the state store tests did not run — they are mandatory here" >&2
    status=1
fi
echo "==> ${passed} passed, ${failed} failed (of $((passed + failed)) go unit checks)"

[ "$status" -eq 0 ]
