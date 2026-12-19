package ddns

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
)

type fakeRunner struct {
	out []byte
	err error
}

func (f fakeRunner) Run(context.Context, string, ...string) error                      { return f.err }
func (f fakeRunner) Output(context.Context, string, ...string) ([]byte, error)         { return f.out, f.err }
func (f fakeRunner) RunWithStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	return f.out, f.err
}
func (f fakeRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

func TestDuckDNSProviderResponsesAndRedaction(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domains") != "myhost" || r.URL.Query().Get("ipv6") != "2001:db8::1" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte("OK\n\n2001:db8::1\nUPDATED\n"))
		case 1:
			_, _ = w.Write([]byte("OK\n\n2001:db8::1\nNOCHANGE\n"))
		case 2:
			_, _ = w.Write([]byte("KO"))
		case 3:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
		}
	}))
	defer srv.Close()

	p := &DuckDNSProvider{BaseURL: srv.URL, HTTPClient: srv.Client()}
	req := UpdateRequest{Domains: []string{"myhost"}, Token: "super-secret-token", IPv6: "2001:db8::1"}

	// UPDATED
	res, err := p.Update(context.Background(), req)
	if err != nil || !res.Changed {
		t.Fatalf("UPDATED case: res=%+v err=%v", res, err)
	}

	// NOCHANGE
	mode.Store(1)
	res, err = p.Update(context.Background(), req)
	if err != nil || res.Changed {
		t.Fatalf("NOCHANGE case: res=%+v err=%v", res, err)
	}

	// KO -> ErrAuthRejected
	mode.Store(2)
	_, err = p.Update(context.Background(), req)
	if !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("KO case: want ErrAuthRejected, got %v", err)
	}

	// HTTP error
	mode.Store(3)
	if _, err := p.Update(context.Background(), req); err == nil {
		t.Fatal("expected error for HTTP 502")
	}

	// Network failure must NOT leak token in error message!
	srv.Close()
	_, err = p.Update(context.Background(), req)
	if err == nil {
		t.Fatal("expected network error after closing server")
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatalf("token leaked into error string: %v", err)
	}
}

func TestTokenResolverBackends(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. systemd credential ($CREDENTIALS_DIRECTORY)
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "duckdns-token"), []byte("cred-secret\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	r := NewTokenResolver(config.TokenConfig{Credential: "duckdns-token"}, fakeRunner{}, logger)
	tok, err := r.Resolve(context.Background())
	if err != nil || tok != "cred-secret" {
		t.Fatalf("credential resolve = (%q, %v)", tok, err)
	}

	// 2. env
	t.Setenv("TEST_DDNS_TOKEN", "env-secret")
	r = NewTokenResolver(config.TokenConfig{Env: "TEST_DDNS_TOKEN"}, fakeRunner{}, logger)
	tok, err = r.Resolve(context.Background())
	if err != nil || tok != "env-secret" {
		t.Fatalf("env resolve = (%q, %v)", tok, err)
	}

	// 3. file
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = NewTokenResolver(config.TokenConfig{File: tokFile}, fakeRunner{}, logger)
	tok, err = r.Resolve(context.Background())
	if err != nil || tok != "file-secret" {
		t.Fatalf("file resolve = (%q, %v)", tok, err)
	}

	// 4. command with multiline regex (pass style)
	r = NewTokenResolver(config.TokenConfig{
		Command:      []string{"pass", "show", "duckdns"},
		CommandRegex: `(?m)^token:\s*(.+)$`,
	}, fakeRunner{out: []byte("password123\nurl: duckdns.org\ntoken: pass-secret\n")}, logger)
	tok, err = r.Resolve(context.Background())
	if err != nil || tok != "pass-secret" {
		t.Fatalf("command regex resolve = (%q, %v)", tok, err)
	}
}

type fakeSelector struct {
	addrs netwatch.AddressSet
}

func (s *fakeSelector) Select(string, string, bool) (netwatch.AddressSet, error) { return s.addrs, nil }

type fakeWatcher struct {
	ch chan struct{}
}

func (w *fakeWatcher) Watch(context.Context, string, time.Duration) (<-chan struct{}, error) {
	return w.ch, nil
}

func TestDaemonSIGHUPAndDeduplication(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			_, _ = w.Write([]byte("OK\n\n2001:db8::1\nUPDATED\n"))
			return
		}
		_, _ = w.Write([]byte("OK\n\n2001:db8::1\nNOCHANGE\n"))
	}))
	defer srv.Close()

	t.Setenv("TEST_DAEMON_TOK", "tok-1")
	cfg := config.Default().DDNS
	cfg.Enabled = true
	cfg.Domains = []string{"myhost"}
	cfg.RefreshInterval = "1h"
	cfg.RetryInterval = "5s"
	cfg.Token.Env = "TEST_DAEMON_TOK"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provider := &DuckDNSProvider{BaseURL: srv.URL, HTTPClient: srv.Client()}
	resolver := NewTokenResolver(cfg.Token, fakeRunner{}, logger)
	sel := &fakeSelector{addrs: netwatch.AddressSet{IPv6: "2001:db8::1"}}
	watch := &fakeWatcher{ch: make(chan struct{}, 4)}

	d := NewDaemon(cfg, "ipv6", provider, resolver, sel, watch, logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sighup := make(chan os.Signal, 1)

	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, sighup) }()

	// Wait for initial sync.
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 initial call, got %d", calls.Load())
	}

	// Same address event should be skipped (no HTTP call).
	watch.ch <- struct{}{}
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("unchanged address event should not trigger HTTP call, got %d", calls.Load())
	}

	// SIGHUP should clear token cache and force a sync.
	sighup <- syscall.SIGHUP
	deadline = time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("SIGHUP should trigger forced sync, got %d calls", calls.Load())
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Daemon.Run exited with error: %v", err)
	}
}

func TestDaemonRelayDDNSAndStateFileWatch(t *testing.T) {
	var relayIP atomic.Value
	relayIP.Store("203.0.113.10")

	var lastHostV6 atomic.Value
	var lastRelayV4 atomic.Value
	var relayCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doms := r.URL.Query().Get("domains")
		switch doms {
		case "myhost":
			lastHostV6.Store(r.URL.Query().Get("ipv6"))
			_, _ = w.Write([]byte("OK\n\n2001:db8::1\nUPDATED\n"))
		case "myhost-relay":
			if r.URL.Query().Get("ipv6") != "" {
				t.Errorf("relay ddns request must not send ipv6 param, got %q", r.URL.Query().Get("ipv6"))
			}
			lastRelayV4.Store(r.URL.Query().Get("ip"))
			relayCalls.Add(1)
			_, _ = w.Write([]byte("OK\n" + r.URL.Query().Get("ip") + "\n\nUPDATED\n"))
		default:
			t.Errorf("unexpected domain query: %s", r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "relays.json")
	if err := os.WriteFile(stateFile, []byte(`{"active_relay":"vps1"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_RELAY_DAEMON_TOK", "tok-relay")
	cfg := config.Default().DDNS
	cfg.Enabled = true
	cfg.Domains = []string{"myhost"}
	cfg.RelayDomains = []string{"myhost-relay"}
	cfg.RefreshInterval = "1h"
	cfg.RetryInterval = "5s"
	cfg.Token.Env = "TEST_RELAY_DAEMON_TOK"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provider := &DuckDNSProvider{BaseURL: srv.URL, HTTPClient: srv.Client()}
	resolver := NewTokenResolver(cfg.Token, fakeRunner{}, logger)
	sel := &fakeSelector{addrs: netwatch.AddressSet{IPv6: "2001:db8::1"}}
	watch := &fakeWatcher{ch: make(chan struct{}, 4)}

	d := NewDaemon(cfg, "ipv6", provider, resolver, sel, watch, logger)
	d.SetRelayStatePath(stateFile)
	d.SetRelayPollInterval(25 * time.Millisecond)
	d.SetRelayTargets(func() ([]RelayTarget, error) {
		return []RelayTarget{{
			Name:    "active",
			Domains: []string{"myhost-relay"},
			IPv4:    relayIP.Load().(string),
		}}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sighup := make(chan os.Signal, 1)

	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, sighup) }()

	deadline := time.Now().Add(2 * time.Second)
	for relayCalls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := lastRelayV4.Load(); got != "203.0.113.10" {
		t.Fatalf("initial relay IPv4 = %v, want 203.0.113.10", got)
	}
	if got := lastHostV6.Load(); got != "2001:db8::1" {
		t.Fatalf("initial host IPv6 = %v, want 2001:db8::1", got)
	}

	// Simulate relay rotation updating relays.json on disk.
	relayIP.Store("198.51.100.20")
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(stateFile, []byte(`{"active_relay":"upcloud","ipv4":"198.51.100.20"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for relayCalls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := lastRelayV4.Load(); got != "198.51.100.20" {
		t.Fatalf("rotated relay IPv4 = %v, want 198.51.100.20", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Daemon.Run exited with error: %v", err)
	}
}

func TestRunRelaysOnceSkipsTokenWhenNoTargets(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	cfg := config.Default().DDNS
	cfg.Enabled = true
	cfg.Token.Credential = "missing-cred"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := NewDaemon(cfg, "ipv4", NewDuckDNSProvider(), NewTokenResolver(cfg.Token, fakeRunner{}, logger), nil, nil, logger)
	d.SetRelayTargets(func() ([]RelayTarget, error) { return nil, nil })

	out, err := d.RunRelaysOnce(context.Background(), true)
	if err != nil || len(out) != 0 {
		t.Fatalf("RunRelaysOnce with empty targets should not fail on missing token: out=%+v err=%v", out, err)
	}
}

func TestDaemonRelayIPv6DualAndChangeDetection(t *testing.T) {
	type reqRec struct {
		domains string
		ip      string
		ipv6    string
	}
	var (
		mu   sync.Mutex
		reqs []reqRec
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		reqs = append(reqs, reqRec{
			domains: q.Get("domains"),
			ip:      q.Get("ip"),
			ipv6:    q.Get("ipv6"),
		})
		mu.Unlock()
		_, _ = w.Write([]byte("OK\n" + q.Get("ip") + "\n" + q.Get("ipv6") + "\nUPDATED\n"))
	}))
	defer srv.Close()

	t.Setenv("TEST_V6_DUAL_TOK", "tok-v6-dual")
	cfg := config.Default().DDNS
	cfg.Enabled = true
	cfg.Token.Env = "TEST_V6_DUAL_TOK"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provider := &DuckDNSProvider{BaseURL: srv.URL, HTTPClient: srv.Client()}
	resolver := NewTokenResolver(cfg.Token, fakeRunner{}, logger)

	v6Addr := "2001:db8::10"
	dualV4 := "203.0.113.10"
	dualV6 := "2001:db8::20"

	d := NewDaemon(cfg, "ipv4", provider, resolver, nil, nil, logger)
	d.SetRelayTargets(func() ([]RelayTarget, error) {
		return []RelayTarget{
			{Name: "v6only", Domains: []string{"myhost-v6"}, IPv6: v6Addr},
			{Name: "dual1", Domains: []string{"myhost-dual"}, IPv4: dualV4, IPv6: dualV6},
		}, nil
	})

	// 1. Initial sync pushes IPv6-only and dual-stack relay records.
	outcomes, err := d.RunRelaysOnce(context.Background(), false)
	if err != nil || len(outcomes) != 2 {
		t.Fatalf("initial RunRelaysOnce = (%+v, %v)", outcomes, err)
	}
	if outcomes[0].Skipped || !outcomes[0].Updated || outcomes[1].Skipped || !outcomes[1].Updated {
		t.Fatalf("expected both targets updated on initial sync: %+v", outcomes)
	}
	mu.Lock()
	if len(reqs) != 2 ||
		reqs[0] != (reqRec{domains: "myhost-v6", ip: "", ipv6: "2001:db8::10"}) ||
		reqs[1] != (reqRec{domains: "myhost-dual", ip: "203.0.113.10", ipv6: "2001:db8::20"}) {
		mu.Unlock()
		t.Fatalf("unexpected initial requests: %+v", reqs)
	}
	mu.Unlock()

	// 2. Unchanged IPs must be skipped with no extra HTTP requests.
	outcomes, err = d.RunRelaysOnce(context.Background(), false)
	if err != nil || len(outcomes) != 2 || !outcomes[0].Skipped || !outcomes[1].Skipped {
		t.Fatalf("unchanged RunRelaysOnce = (%+v, %v)", outcomes, err)
	}
	mu.Lock()
	if len(reqs) != 2 {
		mu.Unlock()
		t.Fatalf("expected no HTTP calls when unchanged, got %d", len(reqs))
	}
	mu.Unlock()

	// 3. Changing only IPv6 (keeping dual IPv4 identical) must trigger updates on both targets.
	v6Addr = "2001:db8::11"
	dualV6 = "2001:db8::21"
	outcomes, err = d.RunRelaysOnce(context.Background(), false)
	if err != nil || len(outcomes) != 2 || outcomes[0].Skipped || outcomes[1].Skipped {
		t.Fatalf("IPv6-changed RunRelaysOnce = (%+v, %v)", outcomes, err)
	}
	mu.Lock()
	if len(reqs) != 4 ||
		reqs[2] != (reqRec{domains: "myhost-v6", ip: "", ipv6: "2001:db8::11"}) ||
		reqs[3] != (reqRec{domains: "myhost-dual", ip: "203.0.113.10", ipv6: "2001:db8::21"}) {
		mu.Unlock()
		t.Fatalf("unexpected post-change requests: %+v", reqs)
	}
	mu.Unlock()
}

func TestDaemonRunRelayOnly(t *testing.T) {
	var relayV6 atomic.Value
	relayV6.Store("2001:db8::100")

	var lastSentV6 atomic.Value
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domains") != "myhost-relay" {
			t.Errorf("unexpected domains query: %s", r.URL.RawQuery)
		}
		lastSentV6.Store(r.URL.Query().Get("ipv6"))
		calls.Add(1)
		_, _ = w.Write([]byte("OK\n\n" + r.URL.Query().Get("ipv6") + "\nUPDATED\n"))
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "relays.json")
	if err := os.WriteFile(stateFile, []byte(`{"active_relay":"v6only"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_RELAY_ONLY_TOK", "tok-relay-only")
	cfg := config.Default().DDNS
	cfg.Enabled = true
	cfg.Domains = nil
	cfg.RelayDomains = []string{"myhost-relay"}
	cfg.RefreshInterval = "1h"
	cfg.RetryInterval = "5s"
	cfg.Token.Env = "TEST_RELAY_ONLY_TOK"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provider := &DuckDNSProvider{BaseURL: srv.URL, HTTPClient: srv.Client()}
	resolver := NewTokenResolver(cfg.Token, fakeRunner{}, logger)

	// Nil selector and watcher must be safe in relay-only mode.
	d := NewDaemon(cfg, "ipv4", provider, resolver, nil, nil, logger)
	d.SetRelayStatePath(stateFile)
	d.SetRelayPollInterval(25 * time.Millisecond)
	d.SetRelayTargets(func() ([]RelayTarget, error) {
		return []RelayTarget{{
			Name:    "v6only",
			Domains: []string{"myhost-relay"},
			IPv6:    relayV6.Load().(string),
		}}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sighup := make(chan os.Signal, 1)

	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, sighup) }()

	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := lastSentV6.Load(); got != "2001:db8::100" {
		t.Fatalf("initial relay-only IPv6 = %v, want 2001:db8::100", got)
	}

	// Update relay state file to trigger a relay-only resync.
	relayV6.Store("2001:db8::200")
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(stateFile, []byte(`{"active_relay":"v6only","rotated":true}`), 0o644); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := lastSentV6.Load(); got != "2001:db8::200" {
		t.Fatalf("updated relay-only IPv6 = %v, want 2001:db8::200", got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("relay-only Daemon.Run exited with error: %v", err)
	}
}

type captureCmdRunner struct {
	fakeRunner
	lastName string
	lastArgs []string
}

func (c *captureCmdRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	c.lastName = name
	c.lastArgs = append([]string(nil), args...)
	return c.out, c.err
}

func TestTokenResolverSystemdCredsDecryptFallback(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	tmp := t.TempDir()
	credName := "awg-manager.ddns-token"
	credPath := filepath.Join(tmp, credName)
	if err := os.WriteFile(credPath, []byte("encrypted-blob"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &captureCmdRunner{fakeRunner: fakeRunner{out: []byte("  decrypted-tok  \n")}}
	r := NewTokenResolver(config.TokenConfig{Credential: credName}, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.credstoreDirs = []string{tmp}

	tok, err := r.Resolve(context.Background())
	if err != nil {
		t.Fatalf("Resolve fallback failed: %v", err)
	}
	if tok != "decrypted-tok" {
		t.Fatalf("tok = %q, want decrypted-tok", tok)
	}
	wantArgs := []string{"decrypt", "--name=" + credName, credPath, "-"}
	if runner.lastName != "systemd-creds" || strings.Join(runner.lastArgs, " ") != strings.Join(wantArgs, " ") {
		t.Fatalf("unexpected command: %s %v", runner.lastName, runner.lastArgs)
	}

	// Nil runner fails cleanly without panicking.
	rNil := NewTokenResolver(config.TokenConfig{Credential: credName}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rNil.credstoreDirs = []string{tmp}
	if _, err := rNil.Resolve(context.Background()); err == nil || !strings.Contains(err.Error(), "no command runner") {
		t.Fatalf("expected clean nil-runner error, got %v", err)
	}

	// Missing credential errors cleanly.
	rMissing := NewTokenResolver(config.TokenConfig{Credential: "missing-cred"}, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rMissing.credstoreDirs = []string{tmp}
	if _, err := rMissing.Resolve(context.Background()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing credential error, got %v", err)
	}

	// When CREDENTIALS_DIRECTORY is set but lacks a custom credential name, fall back to credstoreDirs.
	emptyCredsDir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", emptyCredsDir)
	tok, err = r.Resolve(context.Background())
	if err != nil || tok != "decrypted-tok" {
		t.Fatalf("expected CREDENTIALS_DIRECTORY ENOENT fallback to succeed, got (%q, %v)", tok, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	// Permission denied on credstore dir is surfaced instead of misreported as "not found".
	if os.Geteuid() != 0 {
		lockedDir := filepath.Join(tmp, "locked")
		if err := os.MkdirAll(lockedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockedDir, credName), []byte("enc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })
		rPerm := NewTokenResolver(config.TokenConfig{Credential: credName}, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
		rPerm.credstoreDirs = []string{lockedDir}
		if _, err := rPerm.Resolve(context.Background()); err == nil || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected os.ErrPermission on locked credstore dir, got %v", err)
		}
	}
}
