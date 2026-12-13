//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/recovery"
)

func TestFormatStatusLineIncludesReconnectAndZeroRTTDash(t *testing.T) {
	next := time.Now().UTC().Add(12 * time.Second)
	line := formatStatusLine(fsm.StatusSnapshot{
		State:                   fsm.StateFailover,
		Mode:                    config.ModeSmartHybrid,
		RTTMs:                   0,
		ReconnectAttempt:        3,
		ReconnectNextAttemptUTC: &next,
	})
	if !strings.Contains(line, "RTT=--") {
		t.Fatalf("expected RTT=-- for zero RTT, got %q", line)
	}
	if !strings.Contains(line, "Reconnect=3 RetryIn=") {
		t.Fatalf("expected Reconnect=3 RetryIn=Xs in %q", line)
	}
}

func TestCLIProcessExitCodes(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "aegiswarp-core-test.exe")
	build := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	runBin := func(args ...string) (int, string) {
		cmd := exec.Command(binPath, args...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		t.Fatalf("exec failed unexpectedly: %v", err)
		return -1, ""
	}

	// 1. --help -> exit 0
	if code, _ := runBin("--help"); code != ExitOK {
		t.Fatalf("--help exit=%d want=%d", code, ExitOK)
	}

	// 2. --cli --help -> exit 0
	if code, _ := runBin("--cli", "--help"); code != ExitOK {
		t.Fatalf("--cli --help exit=%d want=%d", code, ExitOK)
	}

	// 3. Invalid top-level arg -> exit 2
	if code, _ := runBin("--nonexistent-flag"); code != ExitUsage {
		t.Fatalf("bad flag exit=%d want=%d", code, ExitUsage)
	}

	// 4. Invalid CLI subcommand -> exit 2
	if code, _ := runBin("--cli", "bogus-subcmd"); code != ExitUsage {
		t.Fatalf("bad CLI subcmd exit=%d want=%d", code, ExitUsage)
	}

	// 5. Invalid mode argument -> exit 2
	if code, _ := runBin("--cli", "mode", "InvalidMode"); code != ExitUsage {
		t.Fatalf("bad mode exit=%d want=%d", code, ExitUsage)
	}

	// 6. Unprivileged --restore-internet -> exit 5 with elevation hint (zero crash!)
	if !recovery.IsElevated() {
		code, out := runBin("--restore-internet")
		if code != ExitElevationRequired {
			t.Fatalf("unprivileged --restore-internet exit=%d want=%d output=%q", code, ExitElevationRequired, out)
		}
		if !strings.Contains(strings.ToLower(out), "elevation") && !strings.Contains(strings.ToLower(out), "administrator") {
			t.Fatalf("expected elevation hint in output, got %q", out)
		}

		// 7. Unprivileged --install-service / --start-service / --uninstall-service -> exit 5 cleanly!
		for _, flag := range []string{"--install-service", "--start-service", "--uninstall-service"} {
			c, o := runBin(flag)
			if c != ExitElevationRequired {
				t.Fatalf("unprivileged %s exit=%d want=%d output=%q", flag, c, ExitElevationRequired, o)
			}
		}
	}
}

func TestServiceCommandLineFormattingPreservesSpaces(t *testing.T) {
	exeWithSpaces := `C:\Program Files\AegisWarp -2\App\aegiswarp-core.exe`

	binPath := formatServiceBinPath(exeWithSpaces)
	wantBin := `"C:\Program Files\AegisWarp -2\App\aegiswarp-core.exe" --service`
	if binPath != wantBin {
		t.Fatalf("formatServiceBinPath = %q, want %q", binPath, wantBin)
	}

	taskCmd := formatBootTaskCmdLine(BootRecoveryTaskName, exeWithSpaces)
	wantTaskPart := `/TR "\"C:\Program Files\AegisWarp -2\App\aegiswarp-core.exe\" --restore-internet --boot-cleanup"`
	if !strings.Contains(taskCmd, wantTaskPart) {
		t.Fatalf("formatBootTaskCmdLine = %q, missing %q", taskCmd, wantTaskPart)
	}
}
