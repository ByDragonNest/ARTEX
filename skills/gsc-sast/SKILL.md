---
name: gsc-sast
description: When target source code, Git repos, dependency manifests, or build artifacts are exposed, call GSC MCP for SAST/SCA/secret scanning producing verifiable code-level findings with PoC verification.
---

# GSC SAST — Static Code Scanning

For users with a **deployed GSC instance**. Connect GSC via MCP so ARTEX agents
can run static security scans on **code assets** discovered during penetration testing,
closing the gap between external surface (recon/DAST) and code-internal issues.

`GSC_ALLOWED_ROOTS` limits scannable paths; `scan_repo` only accepts directories
under it. When unset GSC applies its default policy. Set explicitly in production.

## 0. Prerequisites

GSC ships as a public Docker image (engine + MCP service + PoC sandbox).
Deploy via image — no source checkout or extra sandbox images needed.

- **Image**: `ghcr.io/poliakarmai/gsc-scanner`, **pinned by digest** (never use
  mutable tags like `:latest` or `:v1`):
  ```bash
  IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
  docker pull "$IMAGE"
  ```
- **State volume**: `scan_repo` persists findings to SQLite (`/app/.hermes/state`).
  Mount a writable volume: `-v gsc-state:/app/.hermes/state`.
- **Sandbox (bwrap)**: `verify_finding` executes PoCs inside a bubblewrap sandbox
  (mount/pid/net/user namespaces, empty env, read-only system tree). Requires two
  container flags:
  ```bash
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined
  ```
  Without them the kernel denies user namespaces and `verify_finding` returns
  `status: "unavailable"` — meaning "PoC did not execute", NOT "no vulnerability found".

`unavailable` = PoC **was not run**. Only `verified` / `not_reproducible` are
findings on the code. Never use `GSC_ALLOW_HOST_POC=1` — that executes PoCs on the
host without isolation. Never mount `docker.sock`: that gives PoCs root-equivalent
host daemon access, not isolation.

## 1. Setup

### 1.1 Deploy GSC MCP

GSC's MCP service uses Streamable HTTP (SSE response), default endpoint `/mcp`.
It must be reachable from the ARTEX panel. The panel refuses MCP servers on
loopback and link-local addresses on purpose (and inside Docker `127.0.0.1` is
the panel's own container, not the host). Only the operator can change that;
never work around it.

For same-host deployment (ARTEX + GSC on one machine), put GSC on a private
Docker network shared with the panel only, and publish no port. The token travels
over plain HTTP — never expose it beyond that network:

```bash
docker network create gsc-net
docker network connect gsc-net <panel-container>   # lost when that container is recreated: run it again
IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
docker run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --name gsc --network gsc-net \
  -v /data/targets:/data:ro \
  -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN=<random-token> \
  -e GSC_ALLOWED_ROOTS=/data \
  "$IMAGE" mcp --transport http --host 0.0.0.0 --port 8001
```

`--host 0.0.0.0` lets the server accept connections arriving over that network;
without `-p` no port is published on the host.

When GSC and ARTEX are on different machines, do not send the token over plain
HTTP: put TLS in front of GSC (a reverse proxy such as nginx or caddy) on an
address the panel can reach.

### 1.2 Configure ARTEX MCP

In ARTEX: **System → MCP → Add Server**, fill in the form:

- **Transport**: `http (remote)`
- **Name**: `gsc`
- **URL**: `http://gsc:8001/mcp` (or the HTTPS address of the reverse proxy)
- **Request headers** (one `KEY=VALUE` per line):
  ```
  Authorization=Bearer <GSC_MCP_TOKEN>
  ```

Save and reload. Confirm the tool list includes `mcp__gsc__scan_repo`,
`mcp__gsc__verify_finding`, etc.

---

## 2. Tools

| Tool | Purpose |
| --- | --- |
| `mcp__gsc__scan_repo` | Run GSC scan on a local repo path; returns severity summary + top findings |
| `mcp__gsc__scan_diff` | Scan only files changed relative to the git base (PR review) |
| `mcp__gsc__list_findings` | Quick-read recent findings from GSC's database (no re-scan) |
| `mcp__gsc__verify_finding` | Re-run a finding's PoC in the sandbox; report whether still exploitable |
| `mcp__gsc__get_finding` | Fetch full details for one finding (rule, location, fix, confidence) |
| `mcp__gsc__list_detectors` | List available scan engine detectors (rule ID + language) |

All tools are read-only: they do not modify target code, auto-fix, or open PRs.
Findings are for human confirmation. Also available: `mcp__gsc__verify_findings`
(batch verification), `mcp__gsc__verify_fix`, `mcp__gsc__get_poc`, `mcp__gsc__doctor`
(self-check: sandbox, volumes, root downgrades).

---

## 3. Common Workflows

### 3.1 Discover source / repo → static scan

When recon finds exposed source (`.git` leak, public repo, source tarball,
front-end bundle `.map` files, dependency manifests like `package.json` /
`requirements.txt`):

1. Place the source in a local directory (must be under `GSC_ALLOWED_ROOTS`)
2. `mcp__gsc__scan_repo(repo_path=<path>)`
3. Read CRITICAL/HIGH `rule_id` / `file` / `line` from the `top` list

### 3.2 Use discovered secrets / credentials for next steps

GSC findings of hardcoded keys, DB connection strings, JWT secrets, cloud
provider keys, internal addresses — treat these as **attack-surface leads**
(auth bypass, privilege escalation, SSRF into internal networks), not as
vulnerabilities in themselves. Always `mcp__gsc__verify_finding` first.

### 3.3 Verify whether a finding is exploitable

`mcp__gsc__verify_finding(repo_path=<path>, finding_key=<key>)` executes the
PoC in the sandbox, returning `verified` / `not_reproducible`. Only `verified`
findings go into the report — static rule hits are not confirmed vulnerabilities.

---

## 4. Limits & Notes

- **Read-only**: GSC MCP never writes to targets, auto-fixes, or opens PRs.
  Findings are for human confirmation only.
- **Authorization**: Only scan authorized targets. Respect project scope and
  rate limits.
- **Paths**: `scan_repo` rejects paths outside `GSC_ALLOWED_ROOTS`.
- **Semantics**: GSC is **static** (source-level) scanning, complementary to
  ARTEX's dynamic surface (recon/DAST/traffic). Use findings for cross-validation,
  not as a replacement for dynamic confirmation.