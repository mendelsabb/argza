# Changelog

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
