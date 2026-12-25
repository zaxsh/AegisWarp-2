//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/recovery"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceDisplayName   = "AegisWarp-2 Protection Service"
	ServiceDescription   = "AegisWarp-2 Transparent L3 Wintun, Encrypted DNS, DPI-Bypass, and WireGuard/WARP Service"
	BootRecoveryTaskName = "AegisWarp2BootRecovery"
)

func formatServiceBinPath(exePath string) string {
	return fmt.Sprintf(`"%s" --service`, exePath)
}

func formatBootTaskCreateCmdLine(taskName, xmlPath string) string {
	return fmt.Sprintf(`schtasks.exe /Create /TN "%s" /XML "%s" /F`, taskName, xmlPath)
}

func buildBootRecoveryTaskXML(exePath string) string {
	var escaped bytes.Buffer
	_ = xml.EscapeText(&escaped, []byte(exePath))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AegisWarp-2 boot-time stale state safety-net cleanup (runs only if service is not active).</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--restore-internet --boot-cleanup</Arguments>
    </Exec>
  </Actions>
</Task>
`, escaped.String())
}

func encodeUTF16LEWithBOM(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(u16)*2)
	buf[0], buf[1] = 0xFF, 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[2+i*2:], v)
	}
	return buf
}

type taskXMLDocument struct {
	Principals struct {
		Principal []struct {
			UserId   string `xml:"UserId"`
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
		DisallowStartIfOnBatteries string `xml:"DisallowStartIfOnBatteries"`
		StopIfGoingOnBatteries     string `xml:"StopIfGoingOnBatteries"`
		StartWhenAvailable         string `xml:"StartWhenAvailable"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func decodeTaskXMLBytes(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u16 := make([]uint16, (len(raw)-2)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func validateBootRecoveryTaskXML(rawXML string, expectedExe string) error {
	// schtasks /Query /XML often declares encoding="UTF-16" even when stdout is redirected as narrow bytes.
	normalized := strings.Replace(rawXML, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	normalized = strings.Replace(normalized, `encoding='UTF-16'`, `encoding="UTF-8"`, 1)
	var doc taskXMLDocument
	if err := xml.Unmarshal([]byte(normalized), &doc); err != nil {
		return fmt.Errorf("parse scheduled task XML: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Settings.DisallowStartIfOnBatteries), "false") {
		return fmt.Errorf("DisallowStartIfOnBatteries=%q want \"false\"", doc.Settings.DisallowStartIfOnBatteries)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Settings.StopIfGoingOnBatteries), "false") {
		return fmt.Errorf("StopIfGoingOnBatteries=%q want \"false\"", doc.Settings.StopIfGoingOnBatteries)
	}
	// Windows Task Scheduler omits <StartWhenAvailable> on /Query /XML export when it is at its
	// schema default ("false"); fail only if explicitly set to anything other than "false".
	if swa := strings.TrimSpace(doc.Settings.StartWhenAvailable); swa != "" && !strings.EqualFold(swa, "false") {
		return fmt.Errorf("StartWhenAvailable=%q want \"false\" (or omitted schema default)", doc.Settings.StartWhenAvailable)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Settings.MultipleInstancesPolicy), "IgnoreNew") {
		return fmt.Errorf("MultipleInstancesPolicy=%q want \"IgnoreNew\"", doc.Settings.MultipleInstancesPolicy)
	}
	if len(doc.Principals.Principal) == 0 {
		return errors.New("scheduled task XML missing Principal")
	}
	p := doc.Principals.Principal[0]
	if !strings.EqualFold(strings.TrimSpace(p.UserId), "S-1-5-18") {
		return fmt.Errorf("Principal UserId=%q want \"S-1-5-18\"", p.UserId)
	}
	if !strings.EqualFold(strings.TrimSpace(p.RunLevel), "HighestAvailable") {
		return fmt.Errorf("Principal RunLevel=%q want \"HighestAvailable\"", p.RunLevel)
	}
	if len(doc.Actions.Exec) == 0 {
		return errors.New("scheduled task XML missing Exec action")
	}
	act := doc.Actions.Exec[0]
	if strings.TrimSpace(act.Arguments) != "--restore-internet --boot-cleanup" {
		return fmt.Errorf("Exec Arguments=%q want \"--restore-internet --boot-cleanup\"", act.Arguments)
	}
	if expectedExe != "" {
		gotCmd := strings.Trim(strings.TrimSpace(act.Command), `"`)
		if !strings.EqualFold(filepath.Clean(gotCmd), filepath.Clean(expectedExe)) {
			return fmt.Errorf("Exec Command=%q want %q", act.Command, expectedExe)
		}
	}
	return nil
}

func writeStatusFile(path, message string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	_ = os.WriteFile(path, []byte(strings.TrimSpace(message)), 0o600)
}

func runInstallService(args []string) int {
	startNow := false
	statusFile := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--start":
			startNow = true
		case "--status-file":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "Missing value for --status-file")
				return ExitUsage
			}
			i++
			statusFile = args[i]
		case "--help", "-h":
			fmt.Println("Usage: aegiswarp-core.exe --install-service [--start] [--status-file <path>]")
			return ExitOK
		default:
			fmt.Fprintf(os.Stderr, "Unknown --install-service argument: %s\n", args[i])
			return ExitUsage
		}
	}

	if !recovery.IsElevated() {
		msg := "Administrator elevation is required to install AegisWarp2Service."
		writeStatusFile(statusFile, msg)
		fmt.Fprintln(os.Stderr, "ERROR: "+msg)
		return ExitElevationRequired
	}

	if err := installAndConfigureService(startNow); err != nil {
		writeStatusFile(statusFile, err.Error())
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return ExitError
	}

	msg := "AegisWarp2Service installed successfully."
	if startNow {
		msg = "AegisWarp2Service installed and running."
	}
	writeStatusFile(statusFile, "OK: "+msg)
	fmt.Println(msg)
	return ExitOK
}

func runStartService(args []string) int {
	statusFile := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--status-file":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "Missing value for --status-file")
				return ExitUsage
			}
			i++
			statusFile = args[i]
		case "--help", "-h":
			fmt.Println("Usage: aegiswarp-core.exe --start-service [--status-file <path>]")
			return ExitOK
		default:
			fmt.Fprintf(os.Stderr, "Unknown --start-service argument: %s\n", args[i])
			return ExitUsage
		}
	}

	if !recovery.IsElevated() {
		msg := "Administrator elevation is required to start AegisWarp2Service."
		writeStatusFile(statusFile, msg)
		fmt.Fprintln(os.Stderr, "ERROR: "+msg)
		return ExitElevationRequired
	}

	if err := ensureServiceRunning(); err != nil {
		writeStatusFile(statusFile, err.Error())
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return ExitError
	}

	msg := "AegisWarp2Service is running."
	writeStatusFile(statusFile, "OK: "+msg)
	fmt.Println(msg)
	return ExitOK
}

func runUninstallService(args []string) int {
	restoreInternet := false
	statusFile := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--restore-internet":
			restoreInternet = true
		case "--status-file":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "Missing value for --status-file")
				return ExitUsage
			}
			i++
			statusFile = args[i]
		case "--help", "-h":
			fmt.Println("Usage: aegiswarp-core.exe --uninstall-service [--restore-internet] [--status-file <path>]")
			return ExitOK
		default:
			fmt.Fprintf(os.Stderr, "Unknown --uninstall-service argument: %s\n", args[i])
			return ExitUsage
		}
	}

	if !recovery.IsElevated() {
		msg := "Administrator elevation is required to uninstall AegisWarp2Service."
		writeStatusFile(statusFile, msg)
		fmt.Fprintln(os.Stderr, "ERROR: "+msg)
		return ExitElevationRequired
	}

	if err := uninstallService(restoreInternet); err != nil {
		writeStatusFile(statusFile, err.Error())
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		return ExitError
	}

	msg := "AegisWarp2Service uninstalled cleanly."
	writeStatusFile(statusFile, "OK: "+msg)
	fmt.Println(msg)
	return ExitOK
}

func ensureServiceRunning() error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("resolve absolute executable path: %w", err)
	}
	wantBinPath := formatServiceBinPath(absExe)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		// Service does not exist yet -> install and start it cleanly.
		m.Disconnect()
		return installAndConfigureService(true)
	}

	cfg, cfgErr := s.Config()
	if cfgErr != nil || !strings.EqualFold(strings.TrimSpace(cfg.BinaryPathName), wantBinPath) {
		// Service points at an outdated or different path -> reinstall cleanly.
		_ = s.Close()
		m.Disconnect()
		return installAndConfigureService(true)
	}
	defer s.Close()

	// Ensure existing installations upgraded via --start-service also receive hardened boot task XML.
	if err := ensureBootRecoveryTaskCurrent(absExe); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: could not verify/update %s task: %v\n", BootRecoveryTaskName, err)
	}

	st, err := s.Query()
	if err == nil && st.State == svc.Running {
		return nil
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start %s: %w", ServiceName, err)
	}
	return waitForServiceState(s, svc.Running, 15*time.Second)
}

func installAndConfigureService(startNow bool) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("resolve absolute executable path: %w", err)
	}
	binPath := formatServiceBinPath(absExe)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	// Stop & delete any existing registration cleanly (handling SERVICE_MARKED_FOR_DELETE).
	if existing, openErr := m.OpenService(ServiceName); openErr == nil {
		if st, qErr := existing.Query(); qErr == nil && st.State != svc.Stopped {
			_, _ = existing.Control(svc.Stop)
			_ = waitForServiceState(existing, svc.Stopped, 20*time.Second)
		}
		_ = existing.Delete()
		_ = existing.Close()

		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			probe, pErr := m.OpenService(ServiceName)
			if pErr != nil {
				break
			}
			_ = probe.Close()
			time.Sleep(350 * time.Millisecond)
		}
	}

	cfg := mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartAutomatic,
		ErrorControl:   mgr.ErrorNormal,
		BinaryPathName: binPath,
		DisplayName:    ServiceDisplayName,
		Description:    ServiceDescription,
	}

	s, err := m.CreateService(ServiceName, absExe, cfg, "--service")
	if err != nil {
		return fmt.Errorf("CreateService(%s): %w", ServiceName, err)
	}
	defer s.Close()

	// Ensure exact quoted ImagePath ("<absExe>" --service) even when path has no spaces.
	if existingCfg, cErr := s.Config(); cErr == nil {
		if existingCfg.BinaryPathName != binPath {
			existingCfg.BinaryPathName = binPath
			existingCfg.DisplayName = ServiceDisplayName
			existingCfg.Description = ServiceDescription
			existingCfg.StartType = mgr.StartAutomatic
			if uErr := s.UpdateConfig(existingCfg); uErr != nil {
				return fmt.Errorf("UpdateConfig(%s): %w", ServiceName, uErr)
			}
		}
	}

	// Configure SCM failure recovery: 5s / 15s / 60s restart, 24h (86400s) reset, non-crash enabled.
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("SetRecoveryActions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("SetRecoveryActionsOnNonCrashFailures: %w", err)
	}

	// Register ONSTART SYSTEM boot recovery scheduled task via raw Win32 command line
	// (immune to path-with-spaces escaping quirks).
	if err := registerBootRecoveryTask(absExe); err != nil {
		return err
	}

	if startNow {
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("start %s: %w", ServiceName, err)
		}
		if err := waitForServiceState(s, svc.Running, 15*time.Second); err != nil {
			return fmt.Errorf("service did not reach Running state: %w", err)
		}
	}
	return nil
}

func ensureBootRecoveryTaskCurrent(absExe string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/TN", BootRecoveryTaskName, "/XML").Output()
	if err == nil {
		if vErr := validateBootRecoveryTaskXML(decodeTaskXMLBytes(out), absExe); vErr == nil {
			return nil
		}
	}
	return registerBootRecoveryTask(absExe)
}

func registerBootRecoveryTask(absExe string) error {
	xmlContent := buildBootRecoveryTaskXML(absExe)
	tmpFile, err := os.CreateTemp("", "aegiswarp-boot-task-*.xml")
	if err != nil {
		return fmt.Errorf("create temp task XML: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(encodeUTF16LEWithBOM(xmlContent)); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp task XML: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp task XML: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "schtasks.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: formatBootTaskCreateCmdLine(BootRecoveryTaskName, tmpPath),
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("register %s scheduled task: %w (%s)", BootRecoveryTaskName, err, strings.TrimSpace(string(out)))
	}

	verifyOut, vErr := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/TN", BootRecoveryTaskName, "/XML").CombinedOutput()
	if vErr != nil {
		return fmt.Errorf("query %s scheduled task XML for verification: %w (%s)", BootRecoveryTaskName, vErr, strings.TrimSpace(string(verifyOut)))
	}
	if err := validateBootRecoveryTaskXML(decodeTaskXMLBytes(verifyOut), absExe); err != nil {
		return fmt.Errorf("verify %s scheduled task XML: %w", BootRecoveryTaskName, err)
	}
	return nil
}

func uninstallService(restoreInternet bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	if existing, openErr := m.OpenService(ServiceName); openErr == nil {
		if st, qErr := existing.Query(); qErr == nil && st.State != svc.Stopped {
			_, _ = existing.Control(svc.Stop)
			_ = waitForServiceState(existing, svc.Stopped, 20*time.Second)
		}
		if delErr := existing.Delete(); delErr != nil {
			_ = existing.Close()
			return fmt.Errorf("delete %s: %w", ServiceName, delErr)
		}
		_ = existing.Close()
	}

	// Remove scheduled task (ignore if already absent).
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "schtasks.exe", "/Delete", "/TN", BootRecoveryTaskName, "/F").Run()

	if restoreInternet {
		_, err := recovery.Execute(context.Background(), config.DataDir(true), "", false)
		return err
	}
	return nil
}

func waitForServiceState(s *mgr.Service, desired svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == desired {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("timed out waiting for service state %d: %w", desired, err)
	}
	return fmt.Errorf("timed out waiting for state %d (current state=%d)", desired, st.State)
}
