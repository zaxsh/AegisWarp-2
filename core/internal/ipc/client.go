//go:build windows

package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
)

var ErrServiceUnreachable = errors.New("AegisWarp2Service IPC pipe unreachable")

// Client communicates with aegiswarp-core over the Windows Named Pipe.
type Client struct {
	pipeName   string
	httpClient *http.Client
}

func NewClient(pipeName string) *Client {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	dialPipe := func(ctx context.Context, _, _ string) (net.Conn, error) {
		timeout := 3 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		conn, err := winio.DialPipe(pipeName, &timeout)
		if err != nil {
			return nil, fmt.Errorf("%w (%s): %v", ErrServiceUnreachable, pipeName, err)
		}
		return conn, nil
	}
	return &Client{
		pipeName: pipeName,
		httpClient: &http.Client{
			Transport: &http.Transport{
				DialContext:       dialPipe,
				DisableKeepAlives: false,
			},
			// Per-request timeout is controlled by ctx so long operations (e.g. blocklist feed updates) don't abort at 15s.
			Timeout: 0,
		},
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://aegiswarp.pipe"+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrServiceUnreachable) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrServiceUnreachable, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("IPC HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (fsm.StatusSnapshot, error) {
	var out fsm.StatusSnapshot
	err := c.doJSON(ctx, http.MethodGet, "/v1/status", nil, &out)
	return out, err
}

func (c *Client) Connect(ctx context.Context) (fsm.StatusSnapshot, error) {
	var out fsm.StatusSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/v1/connect", nil, &out)
	return out, err
}

func (c *Client) Disconnect(ctx context.Context) (fsm.StatusSnapshot, error) {
	var out fsm.StatusSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/v1/disconnect", nil, &out)
	return out, err
}

func (c *Client) SetMode(ctx context.Context, mode config.OperatingMode) (fsm.StatusSnapshot, error) {
	var out fsm.StatusSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/v1/mode", map[string]any{"mode": mode}, &out)
	return out, err
}

func (c *Client) Settings(ctx context.Context) (config.Settings, error) {
	var out config.Settings
	err := c.doJSON(ctx, http.MethodGet, "/v1/settings", nil, &out)
	return out, err
}

func (c *Client) UpdateSettings(ctx context.Context, s config.Settings) (config.Settings, error) {
	var out config.Settings
	err := c.doJSON(ctx, http.MethodPut, "/v1/settings", s, &out)
	return out, err
}

func (c *Client) Domains(ctx context.Context) ([]router.DomainRecord, error) {
	var out []router.DomainRecord
	err := c.doJSON(ctx, http.MethodGet, "/v1/domains", nil, &out)
	return out, err
}

func (c *Client) SetDomainOverride(ctx context.Context, domain string, route router.RouteDecision) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/domains/override", map[string]any{
		"domain": domain,
		"route":  route,
	}, nil)
}

func (c *Client) WipeDomainCache(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/domains/cache", nil, nil)
}

func (c *Client) UpdateNetShield(ctx context.Context) (dns.UpdateResult, error) {
	var out dns.UpdateResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/netshield/update", nil, &out)
	return out, err
}

func (c *Client) Logs(ctx context.Context) ([]logging.Entry, error) {
	var out []logging.Entry
	err := c.doJSON(ctx, http.MethodGet, "/v1/logs", nil, &out)
	return out, err
}

func (c *Client) RestoreInternet(ctx context.Context) (fsm.StatusSnapshot, error) {
	var out fsm.StatusSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/v1/restore-internet", nil, &out)
	return out, err
}

func (c *Client) Doctor(ctx context.Context) (doctor.Report, error) {
	var out doctor.Report
	err := c.doJSON(ctx, http.MethodGet, "/v1/doctor", nil, &out)
	return out, err
}

// StreamEvents subscribes to GET /v1/events (SSE) over the Named Pipe until ctx cancels.
func (c *Client) StreamEvents(ctx context.Context, onSnapshot func(fsm.StatusSnapshot)) error {
	streamClient := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   0, // Streaming connection
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://aegiswarp.pipe/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := streamClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrServiceUnreachable, err)
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var snap fsm.StatusSnapshot
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &snap) == nil {
			onSnapshot(snap)
		}
	}
	return scanner.Err()
}
