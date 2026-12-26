# Security

argza runs on servers, often with extra read access, so it is built to never become a new way in.

## Promises (each one is tested)

| Promise | How it's enforced / tested |
|---|---|
| `scan`, `watch`, `explain`, `status` and `mcp` only read; they never change the system | They write only to argza's own state folder (`/var/lib/argza`). `install`, `setup` and `auto-update` write only their own files under `/etc` (and `/usr/local/bin` for a hand install) when you run them with sudo; installed from the .deb/.rpm, `install` removes only a hand install argza itself wrote (the marked unit and the binary it ran) |
| `scan`, `watch` and `mcp` never start another program | `test/run.sh` traces a scan with strace and expects exactly one `execve` (argza itself) |
| `fix` runs a command only after you type yes to that exact command | It shows each command and runs exactly that text; commands with placeholders or parts hidden by redaction are only shown, never run; risky fixes list every step and need a full "yes"; it re-checks afterwards. Besides `fix`, only `install`, `setup` and `auto-update` start programs (systemctl, systemd-sysusers/useradd), and only when you run them with sudo |
| Never opens secret files (`.env`, private keys, shell history, `/etc/shadow`, `/proc/*/environ`) | Refused in the single host-access layer (`internal/host`); only their permissions are read with `stat`; strace test |
| Redacts secrets from every output (text, JSON, MCP, alerts, logs) | One redactor on every outgoing string; a planted-secret corpus must never appear in any format (unit + end-to-end tests) |
| What leaves the machine | Only alerts, only to the channels you configure: the problem title, a one-line summary (it can name a user, a source IP of a login, a path or a process), the first fix command and the host name, after redaction. On public ntfy.sh anyone who knows the topic name can read them, so treat the topic like a password, or use your own ntfy server or a webhook |
| No listening port, no telemetry | `scan` and `mcp` make no network calls; `watch` only posts to the alert URLs you configure, which are never logged |
| Least privilege | The service runs as its own `argza` system user (no login, no home) with no capabilities (`--deep` adds only read access, `CAP_DAC_READ_SEARCH`), in a systemd sandbox with memory, CPU and syscall limits |
| Safe for AI | The MCP server is stdio-only, has 6 fixed read-only tools, validates every input, and labels host text as untrusted |
| Supply chain | Reproducible builds, Go toolchain pinned, CI actions pinned to commit SHAs, `govulncheck` on every push; releases are signed (Sigstore) with build provenance and an SBOM |

## Verifying a release

```
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/mendelsabb/argza/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify argza-linux-amd64 --repo mendelsabb/argza
```

## Packages and repositories

The apt and dnf repositories at https://argza.com are signed with one OpenPGP key:

```
argza release signing   RSA 4096, expires 2028-12-25
B6C7 8381 CA86 DEA9 AEA6  20A2 3F8C 136B 48D0 B789
```

Check it yourself: `curl -fsSL https://argza.com/argza.asc | gpg --show-keys`. The installer only trusts this exact
key file (its SHA-256 is pinned in the installer). apt checks the signed `InRelease` file and the hash of every package list;
dnf checks the signed `repomd.xml` and the signature of every rpm (`gpgcheck=1`, `repo_gpgcheck=1`). `test/pkg.sh`
proves both refuse a swapped key, an edited package list and an rpm signed by another key. The install script's
binary path (no apt/dnf) checks the SHA-256 from `checksums.txt`: that catches a corrupted download, not a
malicious one; verify the cosign signature above for that.

## Reporting a vulnerability

Please report privately through GitHub: the repository's **Security** tab → **Report a vulnerability**.
Don't open a public issue for security problems. You'll get an answer within 7 days.
