#!/usr/bin/env bash
# Build and test ARTEX in throwaway Docker containers (docker-compose.test.yml).
# The Linux/macOS/Git Bash twin of scripts/test-docker.ps1, which documents the
# commands and the ARTEX_TEST_* environment variables.
#
#   scripts/test-docker.sh build | test <pkg> [go flags] | root | all | ui | clean-cache
set -uo pipefail

# Git Bash would rewrite the container paths given to docker.
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.." || exit 1

CACHE_VOLUMES=(artex-citest-gomod artex-citest-gocache artex-citest-npm)
IMAGES=(artex-citest-go:local artex-citest-node:local)
INNER=/work/src/scripts/test-docker-inner.sh

usage() {
  echo "usage: $0 build | test <pkg> [go flags] | root | all | ui | clean-cache" >&2
  exit 2
}

command=${1:-}
shift || true
case "$command" in
  build | root | all | ui | clean-cache) ;;
  test) [ $# -gt 0 ] || usage ;;
  *) usage ;;
esac

if ! ncpu=$(docker info --format '{{.NCPU}}'); then
  echo "error: Docker is not available" >&2
  exit 1
fi

if [ "$command" = clean-cache ]; then
  code=0
  for v in "${CACHE_VOLUMES[@]}"; do
    if [ -n "$(docker volume ls -q --filter "name=^$v\$")" ]; then docker volume rm "$v" || code=1; fi
  done
  for i in "${IMAGES[@]}"; do
    if [ -n "$(docker image ls -q "$i")" ]; then docker image rm "$i" || code=1; fi
  done
  exit "$code"
fi

# Docker refuses a CPU limit above what it has.
if [ -z "${ARTEX_TEST_CPUS:-}" ] && [ "${ncpu%$'\r'}" -lt 2 ]; then export ARTEX_TEST_CPUS=1; fi
# Three groups and their databases together may need 15 GiB with the default limits.
if [ -z "${ARTEX_TEST_SEQUENTIAL:-}" ]; then
  mem=$(docker info --format '{{.MemTotal}}')
  if [ "${mem%$'\r'}" -lt $((15 * 1024 * 1024 * 1024)) ]; then export ARTEX_TEST_SEQUENTIAL=1; fi
fi

# A project of its own per run, and an empty env file so that compose does not
# read the .env of an installation in the repository root. A relative name: with
# path conversion off, Docker on Windows would not understand /tmp.
env_file=$(mktemp .test-docker-env.XXXXXX) || exit 1
compose=(docker compose --project-name "artex-citest-$$" --env-file "$env_file" --file docker-compose.test.yml)
failed=()

# Only this run's project: its containers, networks, databases and work copy.
cleanup() {
  "${compose[@]}" down --volumes --remove-orphans
  rm -f "$env_file"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# step NAME SERVICE [COMMAND...]: one container to completion.
step() {
  local name=$1
  shift
  printf '\n==== %s\n' "$name"
  if ! "${compose[@]}" run --rm -T "$@" </dev/null; then
    failed+=("$name")
    return 1
  fi
}

prepare() {
  local v
  for v in "${CACHE_VOLUMES[@]}"; do
    docker volume create --label io.artex.citest=1 "$v" >/dev/null || { failed+=("cache volumes"); return 1; }
  done
  "${compose[@]}" build "$@" || { failed+=("image build"); return 1; }
  step "copy source" sync
}

go_deps() { step "go dependencies (network)" go-deps bash "$INNER" go-deps "$@"; }

# The three CI groups at the same time. Each has its own database.
shards() {
  local names=(shard-server shard-trafficdb shard-other) s id code
  if [ "${ARTEX_TEST_SEQUENTIAL:-0}" = 1 ]; then
    for s in "${names[@]}"; do step "$s" "$s"; done
    return
  fi
  printf '\n==== test groups: %s\n' "${names[*]}"
  "${compose[@]}" up --detach "${names[@]}" || { failed+=("test groups did not start"); return; }
  "${compose[@]}" logs --follow "${names[@]}"
  for s in "${names[@]}"; do
    id=$("${compose[@]}" ps --all --quiet "$s")
    code=""
    if [ -n "$id" ]; then code=$(docker wait "${id%$'\r'}"); fi
    code=${code%$'\r'}
    echo "$s exit code: $code"
    if [ "$code" != 0 ]; then failed+=("$s"); fi
  done
}

case "$command" in
  build)
    prepare go-image && go_deps full && step "go checks" checks bash "$INNER" checks
    ;;
  test)
    prepare go-image && go_deps && step "go test $*" pkg bash "$INNER" pkg "$@"
    ;;
  root)
    prepare go-image && go_deps && step "root tests" root bash "$INNER" root
    ;;
  all)
    if prepare go-image && go_deps full; then
      step "go checks" checks bash "$INNER" checks
      shards
      step "root tests" root bash "$INNER" root
      step "SQL scripts" sql
    fi
    ;;
  ui)
    prepare go-image node-image && go_deps &&
      step "npm ci (network)" web-deps bash "$INNER" web-deps &&
      step "UI checks and build" web bash "$INNER" web &&
      step "go build -tags embedui" embed bash "$INNER" embed
    ;;
esac

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nFAILED: %s\n' "${failed[*]}"
  exit 1
fi
printf '\nOK: %s\n' "$command"
