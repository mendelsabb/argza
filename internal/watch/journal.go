package watch

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Every event the watcher reports is also written to the systemd journal with fields you can filter on:
//
//	journalctl -u argza ARGZA_SEVERITY=critical
//	journalctl MESSAGE_ID=634112b3a2db40bf93609d576a0fe598     (every problem that opened)
//	journalctl -u argza ARGZA_CHECK=SVC-0001 -o json
//
// Outside systemd (containers, a terminal) the same events go to stdout, as JSON with ARGZA_LOG=json.

// MessageIDs are fixed forever, one per kind of event (documented in README).
var MessageIDs = map[string]string{
	"new":        "634112b3a2db40bf93609d576a0fe598",
	"worse":      "888e1248bbb144b695e5356899ac2dbc",
	"again":      "8d1469fc2a074f3d864379c5b1958d4d",
	"resolved":   "a45787e80bcf4bcd895c9470cfd0e34e",
	"reminder":   "4e80be8fee5749bb94477cfa3ec40f42",
	"digest":     "8b6051be88784e60a1aaea6fc7e30589",
	"morning":    "d768e59a0b3a41f18a2289ad60b7e601",
	"suppressed": "49162f8001c14741b4458f7e0ed4c72b",
	"started":    "88c9ed2908a2473ea96e546942c1b77e",
}

var journal struct {
	once sync.Once
	conn *net.UnixConn
}

func journalConn() *net.UnixConn {
	journal.once.Do(func() {
		if os.Getenv("JOURNAL_STREAM") == "" && os.Getenv("INVOCATION_ID") == "" {
			return // not started by systemd
		}
		c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: "/run/systemd/journal/socket", Net: "unixgram"})
		if err == nil {
			journal.conn = c
		}
	})
	return journal.conn
}

func field(v string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(v) }

// logEvent records one event. Host text is already single-line and redacted (Event.Text).
func logEvent(e Event) {
	prio := map[string]int{"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}[string(e.Finding.Severity)]
	if prio == 0 || e.Kind == "resolved" || e.Kind == "digest" || e.Kind == "morning" || e.Kind == "started" {
		prio = 6
	}
	msg := oneLine(e.Text())
	fields := map[string]string{
		"MESSAGE": msg, "PRIORITY": fmt.Sprint(prio), "MESSAGE_ID": MessageIDs[e.Kind],
		"SYSLOG_IDENTIFIER": "argza", "ARGZA_EVENT": e.Kind, "ARGZA_CHECK": e.Finding.ID,
		"ARGZA_SUBJECT": e.Finding.Subject, "ARGZA_SEVERITY": string(e.Finding.Severity),
	}
	if c := journalConn(); c != nil {
		var b strings.Builder
		for k, v := range fields {
			if v != "" {
				b.WriteString(k + "=" + field(v) + "\n")
			}
		}
		if _, err := c.Write([]byte(b.String())); err == nil {
			return
		}
	}
	if os.Getenv("ARGZA_LOG") == "json" {
		fields["time"] = e.At.UTC().Format(time.RFC3339)
		b, _ := json.Marshal(fields)
		fmt.Fprintln(os.Stdout, string(b))
		return
	}
	logf("%s", msg)
}
