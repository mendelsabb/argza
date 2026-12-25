package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func certPEM(t *testing.T, cn string, left time.Duration) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-80 * 24 * time.Hour), NotAfter: time.Now().Add(left)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The lab found this: every Let's Encrypt cert.pem was treated as a secret, skipped, and the check said "pass".
func TestLetsEncryptCertExpiringIsCaught(t *testing.T) {
	h := fixture(t, map[string]string{
		"/etc/letsencrypt/live/shop.example/cert.pem":    certPEM(t, "shop.example", 4*24*time.Hour),
		"/etc/letsencrypt/live/shop.example/privkey.pem": "-----BEGIN PRIVATE KEY-----\nhunter2-super-secret\n-----END PRIVATE KEY-----\n",
		"/etc/letsencrypt/live/api.example/cert.pem":     certPEM(t, "api.example", 60*24*time.Hour),
	})
	fs := runTLS(h)
	if len(fs) != 1 || fs[0].Status != check.Fail || !strings.Contains(fs[0].Summary, "shop.example") {
		t.Fatalf("want the 4-day certificate caught, got %+v", fs)
	}
}

func TestTLSNeverPassesWithoutReadingACert(t *testing.T) {
	h := fixture(t, map[string]string{"/etc/letsencrypt/live/x/cert.pem": "not a certificate\n"})
	if got := statuses(runTLS(h)); got != "unknown" {
		t.Fatalf("0 certificates parsed must not be a pass, got %s", got)
	}
	ok := fixture(t, map[string]string{"/etc/letsencrypt/live/x/cert.pem": certPEM(t, "x", 60*24*time.Hour)})
	if fs := runTLS(ok); fs[0].Status != check.Pass || !strings.Contains(fs[0].Summary, "1 certificates checked") {
		t.Fatalf("got %+v", fs)
	}
}

func TestPublicPEMButKeysStaySecret(t *testing.T) {
	for _, p := range []string{"/etc/letsencrypt/live/a/cert.pem", "/etc/letsencrypt/live/a/fullchain.pem",
		"/etc/letsencrypt/archive/a/chain3.pem", "/etc/ssl/certs/ca-certificates.pem"} {
		if host.IsSecretPath(p) {
			t.Errorf("%s is public", p)
		}
	}
	for _, p := range []string{"/etc/letsencrypt/live/a/privkey.pem", "/etc/haproxy/site.pem", "/etc/ssl/private/server-key.pem",
		"/etc/nginx/cert-key.pem", "/etc/ssl/certs/server.key"} {
		if !host.IsSecretPath(p) {
			t.Errorf("%s must stay secret", p)
		}
	}
}

// Postgres in Docker has no /var/lib/postgresql on the host, but its process shows in /proc.
func TestBackupsSeeADatabaseInAContainer(t *testing.T) {
	h := fixture(t, map[string]string{
		"/proc/200/stat": "200 (postgres) S 1 200 200 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0\n",
		"/etc/crontab":   "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
	})
	got := runBackups(h)
	if len(got) != 1 || got[0].Status != check.Warn || !strings.Contains(got[0].Summary, "PostgreSQL") {
		t.Fatalf("containerised postgres with no backup job must warn: %+v", got)
	}
	h = fixture(t, map[string]string{"/etc/crontab": "\n"})
	if got := runBackups(h); got[0].Status != check.Skipped {
		t.Fatalf("no database: skipped, got %+v", got)
	}
}
