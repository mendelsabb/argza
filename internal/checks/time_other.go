//go:build !linux

package checks

import (
	"github.com/mendelsabb/argza/internal/check"
	"github.com/mendelsabb/argza/internal/host"
)

func runTimeSync(*host.Host) []check.Finding { return []check.Finding{timeSync.Skip("Linux only")} }
