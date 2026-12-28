package checks

import (
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

var dockLogs = check.Check{ID: "DOCK-0001", Title: "Docker container logs grow without limit", Category: "ops"}

func init() {
	dockLogs.Run = runDockLogs
	check.Register(dockLogs)
}

func runDockLogs(h *host.Host) []check.Finding {
	if !h.Exists("/usr/bin/dockerd") && !h.Exists("/usr/sbin/dockerd") {
		return []check.Finding{dockLogs.Skip("Docker is not installed")}
	}
	driver, maxSize := "json-file", ""
	b, err := h.ReadFile("/etc/docker/daemon.json")
	switch {
	case err == nil:
		var cfg struct {
			LogDriver string            `json:"log-driver"`
			LogOpts   map[string]string `json:"log-opts"`
		}
		if json.Unmarshal(b, &cfg) != nil {
			return []check.Finding{dockLogs.Unknown("/etc/docker/daemon.json is not valid JSON (Docker would refuse to start)")}
		}
		if cfg.LogDriver != "" {
			driver = cfg.LogDriver
		}
		maxSize = cfg.LogOpts["max-size"]
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		return []check.Finding{dockLogs.Unknown("/etc/docker/daemon.json is not readable by this user")}
	default:
		return []check.Finding{dockLogs.Unknown("cannot read /etc/docker/daemon.json")}
	}
	if driver != "json-file" || maxSize != "" {
		return []check.Finding{dockLogs.Ok("log driver " + driver + " with rotation")}
	}
	f := dockLogs.Base(check.Fail, check.High)
	f.Summary = "Docker uses json-file logs with no max-size"
	f.Evidence = map[string]string{"log-driver": driver, "max-size": "none"}
	f.Why = "By default Docker never rotates container logs. A chatty container slowly fills the disk until " +
		"everything on the server fails at once."
	// Marked Investigate: the real change is an edit to daemon.json, which argza won't do for you
	// (a broken daemon.json stops Docker from starting). Restarting alone wouldn't fix it, so we don't
	// offer a "Fix this now?" that can't finish; we give the exact edit instead.
	f.Fix = &check.Fix{Investigate: true, Commands: dockerLogSteps(err == nil),
		Verify: `docker info --format '{{.LoggingDriver}}'`,
		Undo:   "restore the previous daemon.json and restart docker"}
	f.References = []string{"https://docs.docker.com/engine/logging/configure/"}
	return []check.Finding{f}
}

// dockerLogSteps gives plain, concrete steps to turn on log rotation. The edit differs depending on
// whether /etc/docker/daemon.json already exists, so the reader isn't left guessing.
func dockerLogSteps(haveFile bool) []string {
	tail := []string{
		"sudo systemctl restart docker",
		"# containers started before this keep their old setting, so recreate them:",
		"#   docker compose up -d --force-recreate   (or: docker rm -f <name>, then run it again)",
		"# then re-run 'sudo argza scan' to confirm",
	}
	if haveFile {
		return append([]string{
			"# add a log limit to your existing /etc/docker/daemon.json.",
			`# inside the top-level { }, add this line (keep everything already there):`,
			`#     "log-driver": "local"`,
			`# the "local" driver keeps logs small and rotates them for you. Then restart Docker:`,
		}, tail...)
	}
	return append([]string{
		"# Docker has no log limit. Create /etc/docker/daemon.json with exactly this:",
		`#     {"log-driver": "local"}`,
		`# the "local" driver keeps logs small and rotates them for you. Then restart Docker:`,
	}, tail...)
}
