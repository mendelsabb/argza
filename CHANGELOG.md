# Changelog

## 0.1.11

- **Clearer scan verdict.** The summary line now spells out how urgent "urgent" is —
  e.g. `11 to fix · 6 urgent (3 critical, 3 high)` — and a short legend under the list explains
  the `✔` / `!` / `✗` marks and the A–F grade.
- **README: how it's different.** A short paragraph places argza against the tools people already know
  (Lynis, Datadog, fail2ban, Wazuh), so a first-time reader knows what it is — and is not — in one read.

## 0.1.10

- **Complete, copy-safe fix commands.** The UID-0 finding (USR-0001) now lists accounts with
  `awk -F: '$3==0 {print $1}' /etc/passwd` (the old `grep ':0:'` also matched GID 0 and other fields),
  and gives a real `usermod -u` command with how to pick an unused id and fix file ownership, instead of
  a bare `usermod -u`. The world-readable-secret finding (SEC-0001) replaces the `<app-user>` placeholder
  with how to find the account the app runs as (its service `User=`, or who owns the app's other files).

## 0.1.9

A pass on trust and clarity of the fix flow and scan output:

- **"Fixed" now means verified.** After a fix runs, argza re-checks and says so — `✔ fixed — re-checked,
  it passes now.` When the check passes but follow-up notes remain (chown the file, rotate the keys), it
  no longer claims a bare "fixed": `✔ this check passes now. N note(s) above are follow-ups argza can't
  do or verify — do those too.`
- **One prompt, not two.** A guided fix used to ask "Fix this now?" and then "Run it?", so a single `y`
  ran only the first and left the fix skipped. argza now shows the command(s) first and asks once (single
  step: `Run it?`; several steps: `Run them? yes / step / n / q`). Still command-first, still one yes.
- **The scan says what argza can do about each problem:** every finding is tagged `[auto-fix]` (argza can
  apply it after your yes) or `[guide]` (it shows the steps, you run them), with a one-line legend, and
  auto-fixable problems point straight at `argza fix <ID>` instead of `argza explain`.
- **Plain-language pass** on some jargon: the Docker API finding no longer prints `:::2375` (easily read
  as a typo) but "port 2375, bound to all network interfaces"; UID 0, "service account", "login shell"
  and `nologin` are now explained in plain words.
- **Install, for people who don't pipe scripts into a shell:** the site and README now give equal billing
  to reading the script first and to the signed `.deb`/`.rpm` + checksums on the releases page, and say
  plainly that the one-liner only adds argza's signed apt/dnf repo (so your package manager verifies updates).

## 0.1.8

- The "new login from a new address" (AUTH-0001) and "new account created" (USR-0003) alerts point you to
  `argza explain <ID>` for the details — but that used to print only "skipped", a dead end. It now gives a
  real explanation: what the background watcher does, why a new login or account is worth a look, and the
  exact steps to check who it was (with the destructive ones, pkill/userdel, shown as clearly-labelled
  "only if it wasn't you" guidance, never run for you). Both are marked judgment-only.
- `argza explain` now heads a judgment-only finding's steps with "How to look into it" instead of
  "How to fix it", matching the fact that argza won't change those for you.

## 0.1.7

Clarity pass, so a developer (not just a sysadmin) can act on what argza finds.

- argza no longer offers "Fix this now?" for problems it can't actually finish. Several fixes (Docker API
  exposed, Docker log rotation, broken DNS) really need a config-file edit; argza used to run a lone
  `systemctl restart` that changed nothing, then report "still open", which read like the tool or the user
  had failed. These are now honest guidance that names the exact file to edit and ends with
  "re-run sudo argza scan to confirm":
  - NET-0002 (Docker API open) now names the file that opens the port (daemon.json `hosts`, or the
    `-H tcp://` on the dockerd service line) and the exact part to delete.
  - DOCK-0001 (no log rotation) gives the exact daemon.json to write, tailored to whether the file exists,
    plus the recreate-containers step.
  - DNS-0001 (broken DNS) gives concrete steps instead of a diagnostic that can't fix anything.
- DOCK-0002 (user in the docker group) now shows the real username (`sudo gpasswd -d alice docker`)
  instead of a `<user>` placeholder, and is marked judgment-only so argza never removes someone from a
  group for you.
- The guidance prompt reads "argza won't change this one for you. What to do:" instead of
  "This one needs your judgment", which only fit some of these.

## 0.1.6

- Fix: the writable-system-file check (FS-0003) now auto-applies like the others. Its findings carried
  the mode in the subject ("/etc/crontab (0666)"), which left a literal `<file>` in the fix command, so
  "Fix this now? yes" did nothing. The subject is now the bare path (the mode moved into the summary),
  the fix fills in the real path, and `argza fix FS-0003` runs `chown root:root` + `chmod go-w` and
  re-checks. Verified end to end on a test VM (a world-writable /etc/cron.d file, 666 to 644).
- Clearer interactive prompt for judgment-only findings (UID-0 accounts, SUID binaries, etc.): instead
  of "Next problem? (Enter = yes, q = stop)", which read like "yes, fix it", argza now says
  "Nothing to apply here. Press Enter for the next problem (q = stop)" so it's obvious nothing was
  changed.

## 0.1.5

- Fix: "Fix this now?" now works for the path-based findings. The secrets check (SEC-0001) and the
  world-writable system-config check shipped their fix commands with a literal `<file>`/`<folder>`
  placeholder, which argza refuses to run (an unfilled placeholder is never executed), so answering
  "yes" quietly did nothing and left the finding open. argza now fills in the real path the check
  already found before offering the fix, so `sudo argza fix SEC-0001` (or the interactive menu) runs
  `chmod 600 /real/path/.env`, re-checks, and reports "fixed". Verified end to end on a test VM.
- A fix whose only remaining lines are guidance (comments) now reports "fixed" instead of "partly
  done": a non-runnable `#` note is shown as a note and no longer counts as a skipped step.

## 0.1.4

- Signs of attack: argza now flags a process whose real program file is an anonymous in-memory file
  (`memfd:`), the "fileless" trick where malware runs straight from memory with nothing on disk to scan or
  delete (perfctl, Koske). Container runtimes (runc, containerd, crun) re-exec themselves from a memfd for
  a moment at container start, so those are skipped to keep busy Docker and Kubernetes hosts quiet. Flagged
  the same way as a process running from `/tmp`: a warning, not a verdict. Verified against a live memfd
  process on a test VM.
- New check IOC-0006 (signs of crypto-mining performance tuning): warns when the kernel's `msr` module has
  `allow_writes=on` — the CPU-register tuning a RandomX/Monero miner does to run faster, and something an
  ordinary server almost never enables — with 1 GB hugepages noted as corroboration. CPU overclocking and
  undervolting tools do the same, so it's a warning with a clear "not running one of those?" prompt, never
  a false verdict. 1 GB hugepages alone (databases, VMs) never trigger it. Fixture-tested; the `msr` module
  is x86-only, so the live warning path wasn't exercised on the arm64 test VM.

## 0.1.3

- `argza scan --security`: a focused view of just the breach and exposure checks (signs of attack, SSH,
  accounts, firewall, open ports, readable secrets, persistence, updates), with its own grade and exit
  code - for "is this box safe right now?" without the rest of the health report.
- Secrets: the readable-secrets check now also catches world-readable crypto wallets and keystores
  (`wallet.dat`, `*.keystore`, geth `UTC--*` keys, `*.mnemonic` / `*.seed`) and cloud, registry and IaC
  credentials (`~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, gcloud ADC, `*.kubeconfig`,
  `.npmrc`, `.pypirc`, `.dockercfg`, `.terraformrc`). Still metadata-only: it checks permissions, never
  opens the files.

## 0.1.2

- Signs of attack: argza now reads each process's real program file (`/proc/PID/exe`, which the kernel sets
  and a process can't forge), so a miner that renames itself after a kernel thread or an ordinary service —
  while running from `/tmp`, `/var/tmp` or `/dev/shm` — is caught even when its name and command line lie.
  A binary deleted from a temp folder while still running is flagged too; a normal daemon running its old
  file after a package upgrade is not. Fires under `sudo argza scan` (the unprivileged 24/7 watcher can't
  read other users' exe links, so not yet in the service).

## 0.1.1

- `sudo argza start [--deep]` / `sudo argza stop`: turn 24/7 watching on or off in one command (installs the
  service, enables and restarts it, shows status and where alerts go). Every hint now points at it.
- Quieter installer: no dpkg progress or needrestart noise (the full log is shown if apt fails).
- New-user alert advice also looks in `/var/log/secure` (Red Hat family servers have no auth.log).
- Honest footprint: about 10 MB of memory (measured), hard cap still 64 MB.
- README: the real install line, what the installer does, how to read it first.
- Tested from argza.com on fresh Ubuntu 24.04, Debian 12 and Rocky Linux 9 (SELinux enforcing, no denials).

## 0.1.0 (first public release)

- `argza scan`: 56 checks for the gaps that take Linux servers down or let attackers in (disks, memory,
  services, containers, ports, SSH, accounts, sudo, firewall, updates, certificates, backups, cron, persistence),
  each with why it matters, the first command to look, and the fix.
- `argza watch` (systemd service): fast probes every 2 s, config changes in about 2 s, full scan every 10 min;
  alerts to ntfy, Slack, Discord, Telegram or a JSON webhook; quiet hours and a daily summary for non-urgent findings.
- Team rules (`/etc/argza/rules.conf`): ready-made packs, allowed exceptions with an end date, managed files,
  change windows, and who ran the sudo command behind a change (from the systemd journal, forged lines ignored).
- `argza mcp`: a read-only MCP server for AI assistants; host text is labelled untrusted.
- Signed releases (Sigstore), SBOM, build provenance; apt and dnf packages.
