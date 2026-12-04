#!/usr/bin/env bash
# Kavach coverage runner. One command, two profiles:
#   default: engine + kcl, no build tags          -> coverage.out
#   redis:   engine with the redis build tag, so the shared-bucket and
#            shared-waitlist tests run against miniredis -> coverage-redis.out
# Usage: bash scripts/coverage.sh [default|redis|all]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."

# -race needs a C compiler (cgo); fall back to plain coverage where none exists.
RACE="-race"
command -v gcc >/dev/null 2>&1 || RACE=""

default_profile() {
  echo "== coverage profile: default (engine + kcl)"
  go test $RACE -covermode=atomic -coverprofile=coverage.out ./engine ./kcl
  go tool cover -func=coverage.out | tail -1
}

redis_profile() {
  echo "== coverage profile: redis-tagged (engine)"
  go test $RACE -tags redis -covermode=atomic -coverprofile=coverage-redis.out ./engine
  go tool cover -func=coverage-redis.out | tail -1
}

case "${1:-all}" in
  default) default_profile ;;
  redis)   redis_profile ;;
  all)     default_profile && redis_profile ;;
  *) echo "usage: bash scripts/coverage.sh [default|redis|all]" >&2; exit 2 ;;
esac
