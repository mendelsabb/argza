# argza — design (v0, 2026-12-23)

> **This is the original design (December 2026).** The product moved on; where this file and README.md /
> SECURITY.md disagree, those are current. Main differences: there is a `argza fix` that runs a shown
> command after a yes; `install` and `setup` start systemctl/useradd; the service runs as a static
> `argza` user, not DynamicUser; `watch` sends alerts (with the first fix command) to the channels you
> set up; MCP has 6 tools and some scan live; `auto-update` exists (opt-in); `diff`, `install-timer`,
> `selftest`, `--sarif` and `--prom` were not built (`changes` replaces `diff`); zizmor and OpenSSF
> Scorecard are not in CI yet.

Working name: **argza** (binary `argza`). A single static binary that tells humans *and* machines what is
wrong on a Linux server, why it matters, and the exact fix — without ever becoming a new way in.

Every decision came from research into real incidents and user reports (kept with the project's internal notes).

---

## 1. Who it is for and the one-line promise

Small teams, solo devs and companies running Linux VMs (VPS, EC2, Hetzner, DigitalOcean, on-prem) without a
dedicated ops person — and the AI assistants and automation they use.

> `argza scan` → the 3–5 things most likely to hurt this server, each in plain words, with the exact fix for
> this distro, how to verify it, and how to undo it. Nothing leaves the machine. Nothing is changed.

## 2. What exists and why this is still needed

Reuse, don't rebuild: CVEs → Trivy; CIS/STIG compliance → OpenSCAP/ComplianceAsCode; metrics → Netdata /
node_exporter; active defence → fail2ban/CrowdSec; raw host data for AI → Red Hat linux-mcp-server.

The gap nobody fills for a small team:
1. **Judgement, not data.** Curated findings with severity, why, fix *for this distro*, verify, undo.
2. **Ops + security in one pass.** Disk/inodes/Docker logs/OOM/no swap/cert expiry/pending reboot/failed units
   /backups *and* exposed DB ports/Docker-bypasses-ufw/password SSH/world-readable secrets.
3. **Effective state, not config files.** sshd drop-in precedence, served cert vs on-disk cert, Docker
   publishing past the firewall, the cgroup of each listening PID (nohup vs systemd).
4. **Quiet by default.** Top issues first, role-aware (Docker host, web, DB), narrow expiring suppressions.
5. **Zero infrastructure, zero telemetry.** No agent server, no account, no network call unless enabled.
6. **AI-ready findings.** A read-only MCP surface over *findings* (`list_findings`, `get_finding`, `summary`),
   not a shell.
7. **Fix → verify → re-scan loop** with "new / fixed / regressed since last run".

## 3. Architecture

```
argza scan        # one-shot scan → human report (stdout) + last report saved to state dir
argza scan --json | --sarif | --prom      # machine formats
argza explain SSH-0001                    # full explanation, fix, verify, undo
argza diff                                 # new / fixed / regressed vs previous run
argza mcp                                  # MCP server over stdio, reads last redacted report
argza install-timer                        # prints (does not apply) a hardened systemd unit+timer
argza selftest                             # proves the security promises on this host
```

- **Go**, `CGO_ENABLED=0`, static, `-trimpath`, reproducible. Tiny dependency set (stdlib first).
- **No execve.** Checks read `/proc`, `/sys`, config files and package DBs natively. We parse sshd config
  ourselves (Include + first-value-wins) instead of running `sshd -T`. If a check truly needs a command, it
  reports "not checked: needs <cmd>" rather than running it.
- **`--root` / `--proc` prefixes** so every check runs against fixture filesystems in tests (and offline
  images).
- **Checks are data + code:** each check has a stable ID, metadata (title, why, severity, confidence,
  category, references, per-distro fix/verify/undo templates) and a detector function returning typed
  evidence. Distro detection from `/etc/os-release` (Debian/Ubuntu, RHEL/Alma/Rocky/Fedora/Amazon, Alpine).
- **Result states per check:** `fail`, `warn`, `pass`, `unknown` (can't see from inside: cloud firewall,
  provider snapshots), `skipped` (not applicable / needs deep mode).

### Privilege tiers
| Tier | How | Sees |
|---|---|---|
| **basic** (default) | any unprivileged user, no capabilities | listeners (`/proc/net/tcp*`), sshd config, sysctls, disk/inodes, swap, OOM count (`/proc/vmstat`), failed units (via files), OS/EOL, reboot-required, cert files where readable, perms via `stat()` |
| **deep** (opt-in) | systemd timer, `DynamicUser` + `CAP_DAC_READ_SEARCH` only | root-only dirs (letsencrypt/live, crontabs, docker container configs, journald), authorized_keys, shell-history *metadata* |
| `sudo argza scan` | allowed, discouraged | same as deep; still never opens secret files, never executes, never writes outside state dir |

Never `CAP_SYS_PTRACE`, never the docker group/socket, never root daemon, no listening sockets.

## 4. Output contracts

- **Human:** severity-sorted, top 5 shown, `--all` for the rest. Each: title, one-sentence why, fix block,
  verify line, "can lock you out" warning where relevant. Host strings stripped of control/ANSI chars.
- **JSON** (versioned JSON Schema 2020-12): `{schema, tool:{version}, host:{id, os, kernel, roles[]},
  run:{id, started, tier}, findings:[{id, title, status, severity, confidence, category, evidence{…typed,
  redacted…}, why, fix:{commands[], risk}, verify, undo, references[], untrusted_host_text{}}]}`.
- **SARIF 2.1.0:** rules → reportingDescriptor; findings → result with file locations or `host://` URIs.
- **Prometheus textfile:** `gaps_findings{severity="high"} 3`, `gaps_check_status{id="DISK-0001"} …`.
- **Exit codes:** 0 ok, 1 warn, 2 high/critical (Nagios-style) — cron/CI friendly.
- **MCP (stdio only):** `summary()`, `list_findings(severity?, category?)`, `get_finding(id)`. Enum/ID
  inputs only, `additionalProperties:false`, `readOnlyHint:true`, `openWorldHint:false`,
  `listChanged:false`, `outputSchema` + `structuredContent`, host strings in `untrusted_host_text`,
  response size caps. Reads the last redacted report — never scans live, never runs commands.

## 5. Security model (promises we publish and test)

1. No listening ports. 2. Never executes other programs or applies changes (fixes are printed).
3. Unprivileged by default; deep tier = `CAP_DAC_READ_SEARCH` only, opt-in. 4. Cannot read other processes'
   environment (no ptrace cap; `selftest` proves EACCES). 5. Secret files: `stat()` only, never `open()`
   (published path list; `O_NOFOLLOW`, regular files only, 1 MiB read cap). 6. Nothing leaves the machine
   unless push is enabled. 7. Every output passes two-layer redaction (typed allowlist + gitleaks-style
   regex/entropy filter); a public planted-secret corpus must never appear in any format (CI gate).
8. Command lines: executable name + owner only. 9. Fix commands built from fixed templates; host strings
   validated + shell-quoted. 10. Signed, attested, reproducible releases (cosign keyless, GitHub attestations,
   SBOM, govulncheck, pinned Actions, zizmor, OpenSSF Scorecard). 11. No auto-update. 12. SECURITY.md +
   security.txt.

Later SaaS push: Ed25519 key generated on the host (systemd-creds/TPM where available), server keeps public
keys only, key can only append reports for its own host, **no command channel back**, optional E2E so the
service sees counts not details.

## 6. Check catalog — v0.1 (the 20 that matter most)

| ID | Check | Tier | Sev |
|---|---|---|---|
| DISK-0001 | Filesystem ≥80% / ≥90% full | basic | high |
| DISK-0002 | Inodes ≥80% / ≥90% | basic | high |
| DOCK-0001 | Docker json-file logs with no max-size | basic(daemon.json) | high |
| DOCK-0002 | Published container port on 0.0.0.0 for a DB/admin port (bypasses ufw) | basic(/proc/net) | critical |
| NET-0001 | DB/cache/search port listening on public interface | basic | critical |
| NET-0002 | Docker API on TCP 2375/2376 | basic | critical |
| SSH-0001 | PasswordAuthentication effectively yes (incl. cloud-init drop-in) | basic | high |
| SSH-0002 | PermitRootLogin yes | basic | high |
| FW-0001 | No host firewall active (state + lockout pre-flight in fix) | basic/deep | medium |
| MEM-0001 | OOM kills since boot and/or no swap on small RAM | basic | high |
| UPD-0001 | Automatic security updates not enabled | basic | high |
| UPD-0002 | Reboot pending (reboot-required / running kernel ≠ newest) | basic | medium |
| OS-0001 | OS end-of-life (built-in EOL table) | basic | high |
| TLS-0001 | Cert expires <21 days / expired | deep | high |
| SVC-0001 | Failed systemd units | basic | medium |
| SVC-0002 | Listening app started from a login session (nohup/tmux) | deep | medium |
| LOG-0001 | journald with no size cap and large usage | basic | medium |
| TIME-0001 | Clock not NTP-synchronised | basic | medium |
| SEC-0001 | World-readable .env / private keys (paths only) | basic/deep | high |
| FS-0001 | World-writable dirs without sticky bit in web/app roots | basic | medium |

Next (v0.2+): served-vs-disk cert, backups present/fresh, cron silent failures, deleted-but-open files,
FD limits, IPv6 firewall gap, read-only remount, unknown authorized_keys/UID-0, docker group members,
compromise indicators (binaries in /tmp, /dev/shm), DNS, apt/dpkg half-configured, steal time (sampled).

## 7. Testing

- **Fixture tests:** each check has good/bad fixture trees under `testdata/` run via `--root/--proc`.
- **Distro matrix in containers:** ubuntu:24.04/22.04, debian:12, rockylinux:9, almalinux:9,
  amazonlinux:2023, alpine:3 — scan must never crash, never emit secrets, finish < 5 s.
- **Planted-misconfig images:** cloud-init password drop-in, Docker DB on 0.0.0.0, 777 web root, readable
  .env with fake AWS key, full disk via loop file, etc. → expected findings exact.
- **Security tests:** redaction corpus across all formats; strace-style test that no execve/openat of secret
  paths occurs; fuzz the sshd/redis/postgres/nginx config parsers.

## 8. Roadmap
- v0.1 CLI + 20 checks + text/JSON + fixtures + distro matrix.
- v0.2 SARIF/Prometheus, `diff`, MCP stdio, hardened timer unit, `selftest`.
- v0.3 +20 checks, role detection & suppressions, signed releases, apt/dnf repo.
- v1.0 public launch (blog series on Medium feeds it).
- Later: optional hosted dashboard for many servers (push, ingest-only, no command channel) — the paid part.
