package checks

import (
	"strings"
	"testing"

	"github.com/mendelsabb/argza/internal/check"
)

// A cloud box running a trading bot: wallet, cloud creds and .env must be caught when world-readable;
// a plain config and a correctly-locked-down (600) credential must not.
func TestSecReadableWalletAndCloudCreds(t *testing.T) {
	h := fixture(t, map[string]string{
		"/home/trader/.aws/credentials": "[default]\naws_secret_access_key=AKIA...\n", // path-scoped, 644
		"/home/trader/wallet.dat":       "x",                                          // crypto wallet, 644
		"/home/trader/keystore/UTC--2024-01-02T03-04-05Z--0123456789abcdef0123456789abcdef01234567": "x", // geth keystore
		"/home/trader/app/.env":         "API_TOKEN=secret", // 644
		"/home/trader/app/config.yaml":  "port: 8080",       // not a secret
		"/home/trader/.kube/config#600": "apiVersion: v1",   // secret but correctly 600
		"/etc/passwd":                   "root:x:0:0::/root:/bin/bash\n",
	})
	var flagged []string
	for _, f := range runSecReadable(h) {
		if f.Status == check.Fail {
			flagged = append(flagged, f.Subject)
		}
	}
	s := strings.Join(flagged, " ; ")
	for _, want := range []string{".aws/credentials", "wallet.dat", "UTC--", "/.env "} {
		if !strings.Contains(s, want) {
			t.Fatalf("want %q flagged, got: %v", want, flagged)
		}
	}
	if strings.Contains(s, "config.yaml") || strings.Contains(s, ".kube/config") {
		t.Fatalf("false positive among: %v", flagged)
	}
}
