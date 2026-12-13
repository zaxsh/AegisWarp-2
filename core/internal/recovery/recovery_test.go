//go:build windows

package recovery

import (
	"context"
	"errors"
	"testing"
)

func TestExecuteRequiresElevationGracefully(t *testing.T) {
	if IsElevated() {
		t.Skip("running elevated; skipping unprivileged elevation-hint check")
	}
	rep, err := Execute(context.Background(), t.TempDir(), "", false)
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired when unprivileged, got %v", err)
	}
	if rep.Elevated {
		t.Fatal("expected report.Elevated=false")
	}
}
