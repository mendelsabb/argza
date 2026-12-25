//go:build !linux

package watch

import "github.com/mendelsabb/argza/internal/host"

type fileWatch struct{ events chan string }

func newFileWatch(*host.Host) *fileWatch { return &fileWatch{events: make(chan string)} }

func (w *fileWatch) ensure() {}

func lowerPriority() {}
