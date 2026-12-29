#!/usr/bin/env bash
# The steps of scripts/test-docker.ps1 / test-docker.sh, run INSIDE the throwaway
# containers of docker-compose.test.yml. Do not run it on your machine: it
# assumes /src (the checkout, read-only) and /work (the copy it builds and tests).
set -euo pipefail

SRC=/work/src
META=/work/meta

# Copy the checkout with the content git would commit, uncommitted and untracked
# files included, ignored ones (.env, config.json, data/) left out. A Windows
# checkout with core.autocrlf=true has CRLF on disk, which would upset gofmt,
# the shell scripts and the migration checksums: files go through git's clean
# filter into a temporary index, then out again with LF. /src is not written.
sync_source() {
  if [ ! -d /src/.git ]; then
    echo "error: /src/.git is not a directory (a linked git worktree is not supported)" >&2
    exit 2
  fi
  git config --global --add safe.directory '*'
  mkdir -p /tmp/objects "$SRC" "$META"
  cp /src/.git/index /tmp/index
  (
    export GIT_DIR=/src/.git GIT_WORK_TREE=/src GIT_INDEX_FILE=/tmp/index
    export GIT_OBJECT_DIRECTORY=/tmp/objects GIT_ALTERNATE_OBJECT_DIRECTORIES=/src/.git/objects
    cd /src
    git -c core.autocrlf=true -c core.safecrlf=false add -A
    git -c core.autocrlf=false -c core.eol=lf checkout-index -a --prefix="$SRC/"
    git ls-files -z -- '*.go' >"$META/gofiles"
  )
  # An empty repository, so tools that look for one (biome reads .gitignore
  # through it) behave as in CI.
  git init -q "$SRC"
}

# The only step with internet access.
go_deps() {
  cd "$SRC"
  go mod download
  if [ "${1:-}" = full ]; then
    go mod tidy -diff
    go mod verify
  fi
}

web_deps() {
  cd "$SRC/web"
  npm ci --ignore-scripts --no-audit --no-fund
}

# The go-checks job of .github/workflows/ci.yml.
go_checks() {
  cd "$SRC"
  echo "== gofmt"
  local unformatted
  unformatted=$(xargs -0 gofmt -l <"$META/gofiles")
  if [ -n "$unformatted" ]; then
    echo "gofmt required:"
    echo "$unformatted"
    exit 1
  fi
  echo "== go build"
  go build ./...
  local target
  for target in darwin/arm64 darwin/amd64 windows/amd64; do
    echo "== go build $target"
    GOOS=${target%/*} GOARCH=${target#*/} go build ./...
  done
  echo "== go vet"
  go vet ./...
  echo "== skill script tests"
  python3 -B -m unittest discover -s scripts/skill_tests -p 'test_*.py'
  # The memory-budget test would count the race detector's own allocations.
  echo "== go test ./traffic/hookvm (without -race)"
  go test -count=1 ./traffic/hookvm
}

# Reads `go test -v` output and keeps package results, failing tests with their
# output, and at the end every skipped test with its reason.
# ARTEX_TEST_VERBOSE=1 shows everything.
summarize() {
  if [ "${ARTEX_TEST_VERBOSE:-0}" = 1 ]; then
    cat
    return
  fi
  local awk_cmd=(awk)
  if awk -W version 2>&1 | grep -q mawk; then awk_cmd=(awk -W interactive); fi
  "${awk_cmd[@]}" '
    function flush_all(   n) { for (n in buf) printf "%s", buf[n]; split("", buf); split("", why) }
    /^=== PAUSE / { cur = ""; next }
    /^=== (RUN|CONT|NAME) / { cur = $3; next }
    /^ *--- (PASS|FAIL|SKIP): / {
      name = $3
      if ($2 == "FAIL:") { print; printf "%s", buf[name] }
      if ($2 == "SKIP:") skipped[++skips] = name "  " why[name]
      delete buf[name]; delete why[name]; cur = ""
      fflush(); next
    }
    /^(ok|FAIL)[ \t]/ {
      if ($1 == "FAIL") flush_all(); else { split("", buf); split("", why) }
      print; fflush(); cur = ""; all = 0; next
    }
    /^(PASS|FAIL)$/ { cur = ""; next }
    /^panic:|^fatal error:|WARNING: DATA RACE/ { if (!all) flush_all(); all = 1 }
    all { print; next }
    cur != "" {
      buf[cur] = buf[cur] $0 "\n"
      if ($0 ~ /_test\.go:[0-9]+:/) { line = $0; sub(/^[ \t]+/, "", line); why[cur] = line }
      next
    }
    { print; fflush() }
    END {
      flush_all()
      printf "\n== %d skipped tests\n", skips
      for (i = 1; i <= skips; i++) print "  " skipped[i]
    }
  '
}

# go test -race over the given import paths, one package at a time: packages of
# one group share a PostgreSQL server. Extra arguments go to go test.
race_test() {
  local -n selected=$1
  shift
  # The CPU limit makes the big packages slower than on a CI runner.
  go test -race -count=1 -p 1 -v -timeout 30m "${selected[@]}" "$@" 2>&1 | summarize
}

# One of the three groups of the go-test job in ci.yml.
shard() {
  cd "$SRC"
  local module pkg group
  local packages=()
  module=$(go list -m)
  while IFS= read -r pkg; do
    case "$pkg" in
      "$module/server") group=server ;;
      "$module/traffic" | "$module/db") group=traffic-db ;;
      "$module/traffic/hookvm") continue ;; # Tested by go_checks.
      *) group=other ;;
    esac
    if [ "$group" = "$1" ]; then packages+=("$pkg"); fi
  done < <(go list ./...)
  if [ ${#packages[@]} -eq 0 ]; then
    echo "error: no Go packages selected for $1" >&2
    exit 1
  fi
  race_test packages
}

# Packages chosen by the user: `pkg ./server -run TestX`.
pkg_test() {
  cd "$SRC"
  if [ $# -eq 0 ]; then
    echo "error: name a package, for example ./server" >&2
    exit 2
  fi
  local pattern=$1 pkg list hookvm=""
  shift
  local packages=()
  list=$(go list "$pattern")
  while IFS= read -r pkg; do
    case "$pkg" in
      */traffic/hookvm) hookvm=$pkg ;;
      *) packages+=("$pkg") ;;
    esac
  done <<<"$list"
  local status=0
  if [ ${#packages[@]} -gt 0 ]; then
    race_test packages "$@" || status=$?
  fi
  if [ -n "$hookvm" ]; then
    go test -count=1 -v "$hookvm" "$@" 2>&1 | summarize || status=$?
  fi
  return $status
}

# The root permission tests of ci.yml: they skip as an ordinary user. Started as
# root; the binary is built as the test user, so the build cache stays theirs.
root_test() {
  cd "$SRC"
  local dir
  dir=$(mktemp -d)
  chmod 755 "$dir"
  chown 1001:1001 "$dir"
  setpriv --reuid=1001 --regid=1001 --clear-groups env HOME=/home/tester \
    go test -race -c -o "$dir/server.test" ./server
  env -u ARTEX_PG_DSN "$dir/server.test" -test.v \
    -test.run 'Test(PermissionMigration|RunDir|ShareTask|ShareRun|ShareWith|TaskArchiveRestoreRunDirOwnership|PrepareExecPrivilege|IsolationSelf|LockDown|OpenJepaDir|SkillWriteKeepsOwner)' \
    2>&1 | summarize
}

# The web job of ci.yml.
web_checks() {
  cd "$SRC/web"
  npx biome ci .
  npx tsc --noEmit
  local script
  for script in $(node -p 'Object.keys(require("./package.json").scripts).filter((s) => s.startsWith("test:")).join(" ")'); do
    echo "== npm run $script"
    npm run "$script"
  done
  npm run build:static
  # The skill scripts that need Node, as in the python job of ci.yml.
  cd "$SRC"
  node --test scripts/skill_tests/runtime_harvest.test.js
}

# The release build, with the UI that web_checks exported.
embed_build() {
  cd "$SRC"
  mkdir -p server/webui/dist
  cp -r web/out/. server/webui/dist/
  CGO_ENABLED=0 go build -tags embedui -o /tmp/artex ./cmd/artex
  echo "go build -tags embedui: ok"
}

step=${1:-}
shift || true
case "$step" in
  sync) sync_source ;;
  go-deps) go_deps "$@" ;;
  web-deps) web_deps ;;
  checks) go_checks ;;
  shard) shard "$@" ;;
  pkg) pkg_test "$@" ;;
  root) root_test ;;
  web) web_checks ;;
  embed) embed_build ;;
  *)
    echo "usage: $0 sync|go-deps|web-deps|checks|shard|pkg|root|web|embed" >&2
    exit 2
    ;;
esac
