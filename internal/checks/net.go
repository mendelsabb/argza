package checks

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

// dockerAPIFix returns plain, concrete steps to close the Docker TCP API. When argza
// can read it, the steps name the exact file that opens the port (the "hosts" setting
// in daemon.json, or a -H tcp:// on the dockerd service line) instead of making the
// reader hunt for it. It never edits those files itself: a bad daemon.json or unit
// stops Docker from starting, so the change is the operator's to make and check.
func dockerAPIFix(h *host.Host) []string {
	confirm := "# then re-run 'sudo argza scan' to confirm it's closed"
	if b, err := h.ReadFile("/etc/docker/daemon.json"); err == nil {
		var cfg struct {
			Hosts []string `json:"hosts"`
		}
		if json.Unmarshal(b, &cfg) == nil {
			for _, bind := range cfg.Hosts {
				if strings.Contains(bind, "tcp://") {
					return []string{
						`# the API is opened by the "hosts" setting in /etc/docker/daemon.json`,
						`# delete the "tcp://..." entry from that list (keep "unix:///var/run/docker.sock"), then:`,
						"sudo systemctl restart docker",
						confirm,
					}
				}
			}
		}
	}
	units := []string{"/etc/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service", "/lib/systemd/system/docker.service"}
	units = append(units, h.Glob("/etc/systemd/system/docker.service.d/*.conf")...)
	for _, u := range units {
		lines, err := h.SystemLines(u)
		if err != nil {
			continue
		}
		for _, ln := range lines {
			if strings.Contains(ln, "ExecStart") && strings.Contains(ln, "tcp://") {
				return []string{
					"# the API is opened here: " + u,
					"#   (a dockerd line with  -H tcp://0.0.0.0:2375  on it)",
					"# delete the  -H tcp://...  part from that line, then:",
					"sudo systemctl daemon-reload && sudo systemctl restart docker",
					confirm,
				}
			}
		}
	}
	return []string{
		"# find where the TCP port is set, in one of these two places:",
		`#   1. the "hosts" list in /etc/docker/daemon.json (an entry starting tcp://)`,
		"#   2. a  -H tcp://  on the dockerd line:  run  systemctl cat docker",
		"# remove it there, then:",
		"sudo systemctl daemon-reload && sudo systemctl restart docker",
		confirm,
	}
}

var netDB = check.Check{ID: "NET-0001", Title: "Database or internal service reachable from the network", Category: "security"}
var netDocker = check.Check{ID: "NET-0002", Title: "Docker API open on the network", Category: "security"}

var riskyPorts = map[int]string{
	3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch/OpenSearch",
	11211: "Memcached", 5984: "CouchDB", 9042: "Cassandra", 8086: "InfluxDB", 2379: "etcd",
	15672: "RabbitMQ management", 5672: "RabbitMQ", 9300: "Elasticsearch transport", 7474: "Neo4j",
	9100: "node_exporter (server metrics)", 111: "rpcbind (portmapper)",
	// seen in real incidents we studied
	8983: "Solr", 9000: "PHP-FPM, MinIO or Portainer (port 9000)", 6800: "aria2 RPC", 11434: "Ollama (AI model API)",
}

// dataStores hold data bots can wipe or ransom; the other risky ports leak information or give control.
var dataStores = map[int]bool{3306: true, 5432: true, 6379: true, 27017: true, 9200: true, 11211: true, 5984: true,
	9042: true, 8086: true, 2379: true, 9300: true, 7474: true, 8983: true}

func init() {
	netDB.Run = runNetDB
	netDocker.Run = runNetDocker
	check.Register(netDB)
	check.Register(netDocker)
}

type listener struct {
	ip   net.IP
	port int
	uid  int // owner of the socket (column 8 of /proc/net/tcp)
}

// listeners parses /proc/net/tcp{,6}: world-readable, no root needed.
func listeners(h *host.Host) ([]listener, error) {
	var out []listener
	read := 0
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		lines, err := h.Lines(p)
		if err != nil {
			continue
		}
		read++
		for _, l := range lines {
			f := strings.Fields(l)
			if len(f) < 4 || f[0] == "sl" || f[3] != "0A" { // header line; 0A = LISTEN
				continue
			}
			addr, portHex, ok := strings.Cut(f[1], ":")
			if !ok {
				continue
			}
			port, err := strconv.ParseUint(portHex, 16, 16)
			if err != nil {
				continue
			}
			ip := procIP(addr)
			if ip == nil {
				continue
			}
			uid := -1
			if len(f) > 7 {
				uid, _ = strconv.Atoi(f[7])
			}
			out = append(out, listener{ip, int(port), uid})
		}
	}
	if read == 0 {
		return nil, fmt.Errorf("no /proc/net/tcp")
	}
	return out, nil
}

// procIP decodes the kernel's hex address: each 32-bit word is in host (little-endian) byte order.
func procIP(s string) net.IP {
	b, err := hex.DecodeString(s)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return nil
	}
	ip := make(net.IP, len(b))
	for i := 0; i < len(b); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	if len(ip) == 16 {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return ip
}

func exposure(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return ""
	case ip.IsUnspecified():
		return "all interfaces"
	case ip.IsPrivate():
		return "private network"
	}
	return "public address"
}

func dockerInstalled(h *host.Host) bool {
	return h.Exists("/usr/bin/dockerd") || h.Exists("/usr/sbin/dockerd") || h.Exists("/etc/docker")
}

func runNetDB(h *host.Host) []check.Finding {
	ls, err := listeners(h)
	if err != nil {
		return []check.Finding{netDB.Unknown("cannot read /proc/net/tcp")}
	}
	type hit struct {
		port  int
		name  string
		addr  []string
		worst string
	}
	hits := map[int]*hit{}
	for _, l := range ls {
		name, risky := riskyPorts[l.port]
		ex := exposure(l.ip)
		if !risky || ex == "" {
			continue
		}
		x := hits[l.port]
		if x == nil {
			x = &hit{port: l.port, name: name}
			hits[l.port] = x
		}
		x.addr = append(x.addr, l.ip.String())
		if ex != "private network" {
			x.worst = ex
		} else if x.worst == "" {
			x.worst = ex
		}
	}
	if len(hits) == 0 {
		return []check.Finding{netDB.Ok("no database, cache or search port listens beyond localhost")}
	}
	ports := make([]int, 0, len(hits))
	for p := range hits {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	docker := dockerInstalled(h)
	var out []check.Finding
	for _, p := range ports {
		x := hits[p]
		st, sev := check.Fail, check.Critical
		if x.worst == "private network" {
			st, sev = check.Warn, check.Medium
		}
		f := netDB.Base(st, sev)
		f.Subject = strconv.Itoa(p)
		f.Confidence = "medium" // a cloud firewall may still block it; we can't see that from inside
		f.Summary = fmt.Sprintf("%s port %d listens on %s (%s)", x.name, p, x.worst, strings.Join(uniq(x.addr), ", "))
		f.Evidence = map[string]string{"port": strconv.Itoa(p), "service": x.name, "bind": strings.Join(uniq(x.addr), ",")}
		f.Why = fmt.Sprintf("Bots scan the whole internet for open %s ports within hours, then wipe or ransom the "+
			"data or install crypto miners. A database should only listen on localhost or a private network.", x.name)
		if !dataStores[p] {
			if sev == check.Critical {
				f.Severity = check.High
			}
			f.Why = fmt.Sprintf("%s should not face the internet: scanners find it within hours and use it to map "+
				"the server or attack it. Keep it on localhost or a private network.", x.name)
		}
		f.Fix = &check.Fix{Commands: []string{
			fmt.Sprintf("sudo ss -tlnp 'sport = :%d'   # find which process owns the port", p),
			"# bind the service to 127.0.0.1 (or a private IP) in its config, require a password, and restart it",
		}, Verify: fmt.Sprintf("ss -tln 'sport = :%d'   # should show 127.0.0.1 only", p)}
		if p == 111 {
			f.Fix = &check.Fix{Commands: []string{
				"sudo systemctl disable --now rpcbind.socket rpcbind.service   # only if this server doesn't use NFS",
			}, Verify: "ss -tln 'sport = :111'   # should show nothing",
				Undo: "sudo systemctl enable --now rpcbind.socket"}
		}
		if docker {
			f.Why += " Docker is installed: if this port comes from a container, Docker publishes it past ufw/firewalld rules."
			f.Fix.Commands = append(f.Fix.Commands,
				fmt.Sprintf(`# Docker: publish as "127.0.0.1:%d:%d" in compose, or remove ports: and use an internal network`, p, p))
		}
		f.References = []string{"https://docs.docker.com/engine/network/packet-filtering-firewalls/"}
		out = append(out, f)
	}
	return out
}

func runNetDocker(h *host.Host) []check.Finding {
	ls, err := listeners(h)
	if err != nil {
		return []check.Finding{netDocker.Unknown("cannot read /proc/net/tcp")}
	}
	for _, l := range ls {
		if (l.port == 2375 || l.port == 2376) && exposure(l.ip) != "" {
			sev := check.Critical
			if l.port == 2376 {
				sev = check.High // TLS port; still a remote root door if certs leak
			}
			f := netDocker.Base(check.Fail, sev)
			f.Subject = strconv.Itoa(l.port)
			where := l.ip.String()
			if l.ip.IsUnspecified() { // 0.0.0.0 or :: — reads as ":::2375", which people take for a typo
				where = "all network interfaces"
			}
			f.Summary = fmt.Sprintf("the Docker API is reachable over the network: port %d, bound to %s", l.port, where)
			f.Evidence = map[string]string{"port": strconv.Itoa(l.port), "bind": l.ip.String()}
			f.Why = "Anyone who reaches the Docker API can start a container that mounts / and owns the whole host. " +
				"Attackers mass-scan for port 2375."
			f.Fix = &check.Fix{Investigate: true, Commands: dockerAPIFix(h),
				Verify: "ss -tln | grep -E ':237[56]' || echo closed"}
			return []check.Finding{f}
		}
	}
	return []check.Finding{netDocker.Ok("Docker API is not exposed over TCP")}
}
