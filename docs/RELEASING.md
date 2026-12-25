# Releasing and distribution

Three ways in, all built from the same static binaries:

| door | what the user runs | trust |
|---|---|---|
| one-liner | `curl -fsSL https://argza.com/install \| sh` | adds the signed repo below (apt/dnf), else downloads the binary and checks its SHA-256 (integrity only; signature via cosign, see SECURITY.md) |
| apt | `/etc/apt/sources.list.d/argza.sources` + `/etc/apt/keyrings/argza.asc` | `InRelease`/`Release.gpg` signed; apt refuses unsigned or altered lists |
| dnf/yum | `/etc/yum.repos.d/argza.repo` (`gpgcheck=1`, `repo_gpgcheck=1`) | `repomd.xml.asc` and every rpm signed |

The packages install `/usr/bin/argza`, the service at `/usr/lib/systemd/system/argza.service` and
`/usr/lib/sysusers.d/argza.conf`. They enable and start nothing; `sudo argza` (option 4) or
`systemctl enable --now argza` turns watching on. `/etc/argza` (alert settings, secrets) is never shipped,
replaced or deleted, also not on purge. Installing the package over a hand install (`sudo argza install`)
replaces it and keeps its enabled/running state and `--deep`.

## Files

- `packaging/nfpm.yaml`, `packaging/*.sh`: the package and its install/remove scripts (shared by deb and rpm)
- `scripts/build-packages.sh VERSION [OUT]`: .deb + .rpm for amd64 and arm64 (nfpm in Docker, pinned by digest)
- `scripts/build-repos.sh PKG_DIR KEY OUT`: signed apt + dnf repositories as static files, public key, example
  `argza.sources` / `argza.repo`
- `install.sh`: the one-liner (served as `https://argza.com/install`)
- `test/pkg.sh`: end-to-end test in Docker (8 distros, both architectures for Ubuntu 24.04 and Rocky 9, upgrade,
  removal, tampering refused); `test/pkg-vm.sh`: on a real Ubuntu 24.04 VM (systemd, migration, auto-update);
  `test/pkg-rpm-systemd.sh`: the rpm's scripts with systemd running (Rocky 9 container)

## Hosting layout (https://argza.com)

Unpack the release asset `argza-repos.tar.gz` at the site root:

```
/install          install.sh (text/plain)
/argza.asc     repository public key
/apt/dists/stable/{InRelease,Release,Release.gpg,main/binary-{amd64,arm64}/Packages{,.gz}}
/apt/pool/main/g/argza/*.deb
/rpm/*.rpm  /rpm/repodata/{repomd.xml,repomd.xml.asc,...}
```

Serve over HTTPS only. Each release's repository holds only that release's packages.

## Before the first release (owner)

1. **Signing key.** Make it on a trusted machine, not in CI:
   ```
   gpg --quick-gen-key "argza release signing <you@example>" rsa4096 sign 2y
   gpg --armor --export-secret-keys <FPR> > argza-signing.key      # keep offline + in a password manager
   gpg --gen-revoke <FPR> > argza-revoke.asc                        # keep offline
   ```
   RSA 4096 with SHA-512 signatures is what was tested (Ubuntu 22.04/24.04, Debian 12, EL9, Fedora 41, AL2023).
   Use a passphrase. Put the fingerprint in SECURITY.md. Before it expires, extend it (`gpg --quick-set-expire`)
   and republish `argza.asc`; users' keyrings are refreshed only by re-running the installer.
2. **GitHub secrets** (Settings → Secrets → Actions, or `gh secret set`):
   - `ARGZA_GPG_PRIVATE_KEY`: the armored private key (`gh secret set ARGZA_GPG_PRIVATE_KEY < argza-signing.key`)
   - `ARGZA_GPG_PASSPHRASE`: its passphrase
   The release job fails if the key is missing; it never publishes unsigned repositories.
3. **Repository public.** The release job doesn't run while the repo is private (Sigstore's log is public).
4. **Domain.** Point argza.com at the static host and unpack `argza-repos.tar.gz` there after each release.

## Automatic updates

Stock `unattended-upgrades` only installs updates from the distribution's own origins (Ubuntu 24.04: checked with `unattended-upgrade --dry-run`; Debian 12: same in its default config), so argza
updates wait for `apt upgrade` until the admin opts in: `sudo argza auto-update on` writes
`/etc/apt/apt.conf.d/51argza-auto-update` (matches `origin=argza,label=argza,suite=stable` of the signed
Release file); `off` removes it. On dnf systems, dnf-automatic (if enabled) treats argza like any package.
