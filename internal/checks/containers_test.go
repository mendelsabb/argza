package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
)

func dockFile(i int, name, state string, restarts int, manual bool, policy string) map[string]string {
	id := strings.Repeat(fmt.Sprintf("%x", i%16), 64)
	dir := "/var/lib/docker/containers/" + id + "/"
	cfg := fmt.Sprintf(`{"ID":%q,"Name":"/%s","State":%s,"RestartCount":%d,"HasBeenManuallyStopped":%v,
	  "Config":{"Image":"postgres:16","Env":["POSTGRES_PASSWORD=hunter2"],"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":%q}}}`,
		id, name, state, restarts, manual, strings.TrimPrefix(strings.TrimSuffix(name, "-1"), "shop-"))
	return map[string]string{dir + "config.v2.json": cfg, dir + "hostconfig.json": `{"RestartPolicy":{"Name":"` + policy + `"}}`}
}

func TestContainersCrashLoopStopAndQuiet(t *testing.T) {
	old := nowFn
	defer func() { nowFn = old }()
	now := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	nowFn = func() time.Time { return now }
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }
	files := map[string]string{"/usr/bin/dockerd": ""}
	for _, m := range []map[string]string{
		dockFile(1, "shop-api-1", `{"Running":true,"StartedAt":"`+ts(time.Hour)+`"}`, 0, false, "unless-stopped"),
		dockFile(2, "shop-worker-1", `{"Running":true,"StartedAt":"`+ts(20*time.Second)+`","ExitCode":1}`, 7, false, "always"),
		dockFile(3, "shop-db-1", `{"Running":false,"ExitCode":137,"OOMKilled":true,"FinishedAt":"`+ts(time.Minute)+`"}`, 0, false, "no"),
		dockFile(4, "shop-redis-1", `{"Running":false,"ExitCode":0,"FinishedAt":"`+ts(2*time.Minute)+`"}`, 0, true, "always"),
		dockFile(5, "shop-migrate-1", `{"Running":false,"ExitCode":0,"FinishedAt":"`+ts(time.Minute)+`"}`, 0, false, "no"),
		dockFile(6, "shop-old-1", `{"Running":false,"ExitCode":1,"FinishedAt":"`+ts(72*time.Hour)+`"}`, 0, false, "no"),
		dockFile(7, "shop-cache-1", `{"Running":false,"Restarting":true,"ExitCode":2,"FinishedAt":"`+ts(5*time.Second)+`"}`, 4, false, "always"),
	} {
		for k, v := range m {
			files[k] = v
		}
	}
	fs := runDockDown(fixture(t, files))
	got := map[string]string{}
	for _, f := range fs {
		got[f.Subject] = string(f.Status) + " " + string(f.Severity) + " " + f.Summary
		if strings.Contains(f.Summary+fmt.Sprint(f.Evidence), "hunter2") {
			t.Fatal("container env leaked into a finding")
		}
	}
	want := map[string]string{"shop-worker-1": "fail high", "shop-db-1": "warn high", "shop-redis-1": "warn medium", "shop-cache-1": "fail high"}
	if len(got) != len(want) {
		t.Fatalf("got %d findings: %v", len(got), got)
	}
	for k, w := range want {
		if !strings.HasPrefix(got[k], w) {
			t.Fatalf("%s: want %q, got %q", k, w, got[k])
		}
	}
	if !strings.Contains(got["shop-db-1"], "out of memory") || !strings.Contains(got["shop-worker-1"], "7 restarts") ||
		!strings.Contains(got["shop-redis-1"], "stopped by someone") || !strings.Contains(got["shop-db-1"], "compose project shop") {
		t.Fatalf("wording: %v", got)
	}
}

func TestContainersAllFineAndDenied(t *testing.T) {
	f := map[string]string{"/usr/bin/dockerd": ""}
	for k, v := range dockFile(1, "web", `{"Running":true,"StartedAt":"2026-12-24T10:00:00Z"}`, 0, false, "always") {
		f[k] = v
	}
	if fs := runDockDown(fixture(t, f)); len(fs) != 1 || fs[0].Status != check.Pass || !strings.Contains(fs[0].Summary, "1 running") {
		t.Fatalf("got %+v", fs)
	}
	if got := statuses(runDockDown(fixture(t, map[string]string{}))); got != "skipped" {
		t.Fatalf("no docker: %s", got)
	}
}

func TestContainersDuringDockerRestart(t *testing.T) {
	old := nowFn
	defer func() { nowFn = old }()
	now := time.Now().UTC()
	nowFn = func() time.Time { return now }
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }
	files := map[string]string{"/usr/bin/dockerd": "", "/proc/uptime": "1000.00 1900.00\n",
		"/proc/1/stat": stat(1, "systemd", 0, 0, 0, 1), "/proc/812/stat": stat(812, "dockerd", 1, 0, 50, 100*(1000-20))}
	for _, m := range []map[string]string{
		dockFile(1, "shop-web-1", `{"Running":false,"ExitCode":143,"FinishedAt":"`+ts(25*time.Second)+`"}`, 0, false, "always"),
		dockFile(2, "shop-db-1", `{"Running":false,"ExitCode":143,"FinishedAt":"`+ts(25*time.Second)+`"}`, 0, false, "no"),
	} {
		for k, v := range m {
			files[k] = v
		}
	}
	fs := runDockDown(fixture(t, files))
	if len(fs) != 2 || fs[0].Subject != "shop-db-1" || !strings.Contains(fs[0].Summary, "Docker daemon restarted") || fs[1].Status != check.Unknown {
		t.Fatalf("the container that stays down alerts; the one Docker may restart is 'can't tell yet', got %+v", fs)
	}
	// after a reboot: a container dead for 19 hours (on-failure, exit 3) must not read as fixed while Docker settles
	for k := range files {
		if strings.HasPrefix(k, "/var/lib/docker/") {
			delete(files, k)
		}
	}
	for k, v := range dockFile(3, "shop-api-1", `{"Running":false,"ExitCode":3,"FinishedAt":"`+ts(19*time.Hour)+`"}`, 2, false, "on-failure") {
		files[k] = v
	}
	if got := statuses(runDockDown(fixture(t, files))); got != "unknown" {
		t.Fatalf("fresh daemon, long-dead container: want unknown (never ok), got %s", got)
	}
	delete(files, "/proc/812/stat")
	if got := statuses(runDockDown(fixture(t, files))); got != "unknown" {
		t.Fatalf("daemon down: want unknown, got %s", got)
	}
}
