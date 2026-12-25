package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

// DOCK-0003 reads Docker's own state files, not the Docker API: the socket would make argza root-equivalent,
// the state files are only readable (deep mode gives the watcher read access, nothing more).
var dockDown = check.Check{ID: "DOCK-0003", Title: "A container crashed, keeps restarting, or was stopped", Category: "ops"}

func init() {
	dockDown.Run = runDockDown
	check.Register(dockDown)
}

const dockerContainers = "/var/lib/docker/containers"

// dockState is the part of config.v2.json we use. Config.Env and everything else is never parsed,
// so secrets in container environments can't end up in an alert.
type dockState struct {
	ID    string `json:"ID"`
	Name  string `json:"Name"`
	State struct {
		Running    bool      `json:"Running"`
		Paused     bool      `json:"Paused"`
		Restarting bool      `json:"Restarting"`
		OOMKilled  bool      `json:"OOMKilled"`
		Dead       bool      `json:"Dead"`
		ExitCode   int       `json:"ExitCode"`
		StartedAt  time.Time `json:"StartedAt"`
		FinishedAt time.Time `json:"FinishedAt"`
		Error      string    `json:"Error"`
	} `json:"State"`
	RestartCount           int  `json:"RestartCount"`
	HasBeenManuallyStopped bool `json:"HasBeenManuallyStopped"`
	Config                 struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

type dockHostCfg struct {
	RestartPolicy struct {
		Name string `json:"Name"`
	} `json:"RestartPolicy"`
	AutoRemove bool `json:"AutoRemove"`
}

const maxContainers = 500

// containers reads every container's state. denied is true when the files exist but can't be read.
func containers(h *host.Host) (out []dockState, policy map[string]string, denied bool, err error) {
	ents, err := h.ReadDir(dockerContainers)
	if err != nil {
		return nil, nil, errors.Is(err, fs.ErrPermission), err
	}
	policy = map[string]string{}
	for _, e := range ents {
		if len(out) >= maxContainers {
			break
		}
		if !e.IsDir() || len(e.Name()) != 64 {
			continue
		}
		dir := dockerContainers + "/" + e.Name()
		b, err := h.ReadFile(dir + "/config.v2.json")
		if errors.Is(err, fs.ErrPermission) {
			return nil, nil, true, err
		}
		var s dockState
		if err != nil || json.Unmarshal(b, &s) != nil || s.ID == "" {
			continue // mid-write or removed: next round
		}
		if hb, err := h.ReadFile(dir + "/hostconfig.json"); err == nil {
			var hc dockHostCfg
			if json.Unmarshal(hb, &hc) == nil {
				policy[s.ID] = hc.RestartPolicy.Name
				if hc.AutoRemove {
					policy[s.ID] = "autoremove"
				}
			}
		}
		out = append(out, s)
	}
	return out, policy, false, nil
}

func (s dockState) name() string {
	n := strings.TrimPrefix(s.Name, "/")
	if p, svc := s.Config.Labels["com.docker.compose.project"], s.Config.Labels["com.docker.compose.service"]; p != "" && svc != "" {
		return fmt.Sprintf("%s (service %s of compose project %s)", n, svc, p)
	}
	return n
}

// exitMeaning turns common exit codes into words.
func exitMeaning(code int, oom bool) string {
	switch {
	case oom:
		return "killed because it ran out of memory (OOM)"
	case code == 137:
		return "exit code 137: killed (SIGKILL, often out of memory or a forced stop)"
	case code == 139:
		return "exit code 139: crashed (segmentation fault)"
	case code == 143:
		return "exit code 143: stopped by SIGTERM"
	case code == 125, code == 126, code == 127:
		return fmt.Sprintf("exit code %d: the command could not start (missing binary, bad entrypoint or permissions)", code)
	}
	return fmt.Sprintf("exit code %d", code)
}

// crashLoopWindow: a running container that restarted this recently, with this many restarts, is looping.
const (
	crashLoopWindow   = 10 * time.Minute
	crashLoopRestarts = 3
	// a container that stopped long ago is old news; the snapshot diff (argza changes) keeps the record
	dockStaleAfter = 24 * time.Hour
	// after the daemon starts, containers with a restart policy need a moment to come back
	dockDaemonSettle = 90 * time.Second
	dockRestartGrace = 30 * time.Second
)

// dockerdStart finds the Docker daemon and when it started.
func dockerdStart(h *host.Host, now time.Time) (time.Time, bool) {
	ps, err := allProcs(h)
	if err != nil {
		return time.Time{}, false
	}
	for _, p := range ps {
		if p.comm == "dockerd" {
			if age, ok := processAge(h, p.pid); ok {
				return now.Add(-age), true
			}
			return time.Time{}, true
		}
	}
	return time.Time{}, false
}

func runDockDown(h *host.Host) []check.Finding {
	if !h.Exists("/usr/bin/dockerd") && !h.Exists("/usr/sbin/dockerd") {
		return []check.Finding{dockDown.Skip("Docker is not installed")}
	}
	cs, policy, denied, err := containers(h)
	switch {
	case denied:
		return []check.Finding{dockDown.Unknown("Docker's container state is readable only by root; deep mode lets the watcher read it")}
	case errors.Is(err, fs.ErrNotExist):
		return []check.Finding{dockDown.Ok("no containers")}
	case err != nil:
		return []check.Finding{dockDown.Unknown("cannot read " + dockerContainers)}
	}
	now := nowFn()
	dStart, dUp := dockerdStart(h, now)
	if !dUp && h.Exists("/proc/1/stat") {
		// containers are all down while the daemon is; that's the must-run services check's alert, not 500 of ours
		return []check.Finding{dockDown.Unknown("the Docker daemon is not running, so containers can't be judged")}
	}
	daemonFresh := dUp && now.Sub(dStart) < dockDaemonSettle
	// stoppedByDaemon: the container stopped while the daemon was shutting down (systemctl restart docker)
	stoppedByDaemon := func(c dockState) bool {
		return dUp && !c.State.FinishedAt.After(dStart) && dStart.Sub(c.State.FinishedAt) < 2*time.Minute
	}
	var out []check.Finding
	running, waiting := 0, 0
	for _, c := range cs {
		pol := policy[c.ID]
		add := func(st check.Status, sev check.Severity, summary, why string, fix []string) {
			f := dockDown.Base(st, sev)
			f.Confidence = "high"
			f.Subject = strings.TrimPrefix(c.Name, "/")
			f.Summary = summary
			f.UntrustedHostText = []string{c.Name, c.Config.Image}
			// "restart_count", not "restarts": the watcher re-alerts when "restarts" grows, and a loop that
			// already alerted must not page again every 15 seconds
			f.Evidence = map[string]string{"container": f.Subject, "image": c.Config.Image, "restart_policy": pol,
				"exit_code": fmt.Sprint(c.State.ExitCode), "restart_count": fmt.Sprint(c.RestartCount),
				"compose_project": c.Config.Labels["com.docker.compose.project"]}
			f.Why = why
			f.Fix = &check.Fix{Investigate: true, Commands: fix}
			out = append(out, f)
		}
		short := strings.TrimPrefix(c.Name, "/")
		logs := "docker logs --tail 50 " + short
		switch {
		case c.State.Restarting || (c.State.Running && c.RestartCount >= crashLoopRestarts && now.Sub(c.State.StartedAt) < crashLoopWindow):
			last := ""
			if c.State.ExitCode != 0 || c.State.OOMKilled {
				last = ", last " + exitMeaning(c.State.ExitCode, c.State.OOMKilled)
			}
			add(check.Fail, check.High,
				fmt.Sprintf("container %s keeps restarting (crash loop): %d restarts%s", c.name(), c.RestartCount, last),
				"Docker restarts it, it dies again. From outside it looks up for a few seconds at a time, so health checks and users see errors that come and go.",
				[]string{logs, "docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}} {{.State.Error}}' " + short})
		case c.State.Running || c.State.Paused:
			running++
		case c.State.Dead || pol == "autoremove":
			continue
		case now.Sub(c.State.FinishedAt) > dockStaleAfter || c.State.FinishedAt.IsZero() || c.State.FinishedAt.Year() < 2000:
			continue // stopped long ago or never started: not news
		case c.HasBeenManuallyStopped:
			add(check.Warn, check.Medium,
				fmt.Sprintf("container %s was stopped by someone (docker stop, kill or compose stop) at %s", c.name(), c.State.FinishedAt.Local().Format("15:04")),
				"Nothing crashed: a person or a script stopped it. If others depend on it, they are failing now.",
				[]string{"docker start " + short + "   # if it should be running", logs})
		case pol == "" || pol == "no":
			if stoppedByDaemon(c) {
				add(check.Warn, check.High,
					fmt.Sprintf("container %s stopped when the Docker daemon restarted at %s and has no restart policy, so it is still down", c.name(), dStart.Local().Format("15:04")),
					"Restarting Docker stops every container. Those with a restart policy come back by themselves; this one doesn't.",
					[]string{"docker start " + short, "# come back by itself next time: docker update --restart unless-stopped " + short})
				continue
			}
			if c.State.ExitCode == 0 && !c.State.OOMKilled {
				continue // a one-off job that finished fine
			}
			add(check.Warn, check.High,
				fmt.Sprintf("container %s exited and won't come back: %s (no restart policy)", c.name(), exitMeaning(c.State.ExitCode, c.State.OOMKilled)),
				"It has no restart policy, so it stays down until someone starts it.",
				[]string{logs, "docker start " + short, "# keep it up from now on: docker update --restart unless-stopped " + short})
		default: // restart policy set, not manually stopped, yet not running: Docker gave up (on-failure:N) or the daemon didn't bring it back
			if c.State.ExitCode == 0 && pol == "on-failure" {
				continue
			}
			if daemonFresh || now.Sub(c.State.FinishedAt) < dockRestartGrace {
				waiting++ // Docker may still bring it back (daemon restart, or restart backoff): can't tell yet
				continue
			}
			add(check.Fail, check.High,
				fmt.Sprintf("container %s is down: %s, and Docker did not bring it back (restart policy %s)", c.name(), exitMeaning(c.State.ExitCode, c.State.OOMKilled), pol),
				"It should be running (it has a restart policy and nobody stopped it), but it isn't.",
				[]string{logs, "docker start " + short})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	if waiting > 0 {
		// not "all fine": right after boot a container that's been dead for hours would read as fixed,
		// then come back as new a minute later. An unknown keeps every open container problem open.
		return append(out, dockDown.Unknown(fmt.Sprintf("%d container(s) down that Docker may still restart; checking again shortly", waiting)))
	}
	if len(out) == 0 {
		return []check.Finding{dockDown.Ok(fmt.Sprintf("containers: %d running, none crashed or looping", running))}
	}
	return out
}
