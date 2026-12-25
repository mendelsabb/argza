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
	f.Fix = &check.Fix{
		Commands: []string{
			`# merge into /etc/docker/daemon.json (keep any settings already there):`,
			`#   {"log-driver": "local"}   or   {"log-opts": {"max-size": "10m", "max-file": "3"}}`,
			"sudo systemctl restart docker",
			"# existing containers keep their old log settings: re-create them (docker compose up -d --force-recreate)",
		},
		Verify: `docker info --format '{{.LoggingDriver}}' && sudo du -sh /var/lib/docker/containers`,
		Undo:   "restore the previous daemon.json and restart docker",
	}
	f.References = []string{"https://docs.docker.com/engine/logging/configure/"}
	return []check.Finding{f}
}
