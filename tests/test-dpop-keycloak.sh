#!/usr/bin/env bash
#
# DPoP and private_key_jwt against a real authorization server: Keycloak
# issues DPoP-bound access tokens to a client that authenticates with a
# signed assertion, and pgauthzd's JWT middleware accepts them with their
# proofs (pgauthzd/internal/api/dpop_keycloak_test.go).
#
# Starts a throwaway Keycloak (dev mode, no volume) on KEYCLOAK_DPOP_PORT
# (default 18089) and removes it afterwards. To use a Keycloak that is
# already running, set KEYCLOAK_DPOP_TEST_URL (and, unless admin/admin,
# KEYCLOAK_DPOP_TEST_ADMIN / KEYCLOAK_DPOP_TEST_PASSWORD); the test creates
# and deletes its own realm.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak}:${KEYCLOAK_VERSION:-26.8.2-3}"
PORT="${KEYCLOAK_DPOP_PORT:-18089}"
NAME="pgauthz-dpop-keycloak-$$"

if [ -z "${KEYCLOAK_DPOP_TEST_URL:-}" ]; then
  if ! command -v docker >/dev/null; then
    # PGAUTHZ_CI=1 (the dedicated CI job): no Keycloak is a FAILURE, so the
    # interoperability check cannot silently drop out of CI.
    if [ "${PGAUTHZ_CI:-0}" = "1" ]; then
      echo "FAIL: docker not found and KEYCLOAK_DPOP_TEST_URL not set (PGAUTHZ_CI=1 requires the test)"; exit 1
    fi
    echo "SKIP: docker not found and KEYCLOAK_DPOP_TEST_URL not set"; exit 0
  fi
  echo "==> Starting a throwaway Keycloak ($IMAGE) on 127.0.0.1:$PORT"
  docker run -d --rm --name "$NAME" -p "127.0.0.1:$PORT:8080" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    "$IMAGE" start-dev >/dev/null
  trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
  export KEYCLOAK_DPOP_TEST_URL="http://127.0.0.1:$PORT"
  for _ in $(seq 1 90); do
    curl -sf "$KEYCLOAK_DPOP_TEST_URL/realms/master/.well-known/openid-configuration" >/dev/null 2>&1 && break
    sleep 2
  done
  curl -sf "$KEYCLOAK_DPOP_TEST_URL/realms/master/.well-known/openid-configuration" >/dev/null \
    || { echo "FAIL: Keycloak did not come up"; docker logs --tail 30 "$NAME" || true; exit 1; }
fi

echo "==> DPoP / private_key_jwt interoperability against $KEYCLOAK_DPOP_TEST_URL"
cd "$SCRIPT_DIR/pgauthzd"
out=$(go test ./internal/api/ -count=1 -run TestKeycloakDPoPInterop -v 2>&1)
status=$?
echo "$out"
# The test skips without a Keycloak; here one is given, so a skip is a failure.
if echo "$out" | grep -q -- '--- SKIP: TestKeycloakDPoPInterop'; then
  echo "FAIL: the interoperability test skipped"; exit 1
fi
exit "$status"
