# Contributing

Thanks for helping. The most valuable contribution is a **false alarm or a missed problem** from a real
server: open an issue with the "Wrong alert" template and paste `argza explain <ID>` (it is redacted).

## Build and test

You need Docker (nothing else; Go runs in a pinned container).

```
docker run --rm -v "$PWD":/src -w /src golang:1.26.12-bookworm go test ./...
./test/run.sh      # 8 distros, the planted-misconfiguration image, strace and secret-leak checks, MCP
./test/watch.sh    # the service: alerts, outages, kill -9, upgrades
```

## Rules for a change to be merged

- **Read-only stays read-only.** `scan`, `watch` and `mcp` never write outside argza's state folder and
  never start a program (`test/run.sh` checks this with strace).
- **No secret ever leaves.** Anything printed goes through `internal/redact`; add a corpus case if you add an output.
- **Every alert earns its place.** A new check comes with a test for the problem it catches and one for the
  normal situation that must stay quiet.
- Plain words in user-facing text: say what happened, why it matters, and the first command to look.

## Sign-off

Add `Signed-off-by: Your Name <email>` to each commit (`git commit -s`): it certifies the
[Developer Certificate of Origin](https://developercertificate.org/) for your change.
