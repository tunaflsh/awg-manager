package host

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
	"github.com/tunaflsh/awg-manager/internal/state"
)

type mockRunner struct {
	calls   []string
	handler func(name string, args []string) ([]byte, error)
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) error {
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	if m.handler != nil {
		_, err := m.handler(name, args)
		return err
	}
	return nil
}

func (m *mockRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	if m.handler != nil {
		return m.handler(name, args)
	}
	return nil, nil
}

func (m *mockRunner) RunWithStdin(_ context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	if m.handler != nil {
		return m.handler(name, args)
	}
	return nil, nil
}

func (m *mockRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

type mockInspector struct {
	info awg.InterfaceInfo
}

func (m mockInspector) Inspect(string) (awg.InterfaceInfo, error) { return m.info, nil }

type mockSelector struct {
	set netwatch.AddressSet
}

func (m mockSelector) Select(string, string, bool) (netwatch.AddressSet, error) { return m.set, nil }

func TestApplyFirewallUsesConfiguredPortAndIdempotent(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenPort = 51999
	cfg.Server.Interface = "awg1"
	cfg.Host.FirewallZone = "public"

	r1 := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			if name == "firewall-cmd" && strings.Contains(strings.Join(args, " "), "--query-") {
				return nil, errors.New("no")
			}
			return nil, nil
		},
	}
	out, err := ApplyFirewall(context.Background(), r1, &cfg, false)
	if err != nil {
		t.Fatalf("ApplyFirewall failed: %v", err)
	}
	if out.Status != "changed" {
		t.Fatalf("status = %s, want changed", out.Status)
	}
	joined := strings.Join(r1.calls, "\n")
	if !strings.Contains(joined, "--add-port=51999/udp") || !strings.Contains(joined, "--add-interface=awg1") || !strings.Contains(joined, "--reload") {
		t.Fatalf("unexpected firewalld calls:\n%s", joined)
	}

	r2 := &mockRunner{}
	out2, err := ApplyFirewall(context.Background(), r2, &cfg, false)
	if err != nil || out2.Status != "ok" {
		t.Fatalf("second run = (%+v, %v), want ok", out2, err)
	}
	for _, c := range r2.calls {
		if strings.Contains(c, "--add-") || strings.Contains(c, "--reload") {
			t.Fatalf("unexpected mutating call on idempotent run: %s", c)
		}
	}
}

func TestApplyAndCheckIPv6Token(t *testing.T) {
	tokCfg := config.IPv6TokenConfig{
		Enabled:   true,
		Interface: "wlan0",
		Token:     "1234:5678:9abc:def0",
	}
	runner := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "NAME,DEVICE"):
				return []byte(`Home\:WiFi:wlan0` + "\n"), nil
			case strings.Contains(joined, "ipv6.addr-gen-mode"):
				return []byte("default\n"), nil
			case strings.Contains(joined, "ipv6.token"):
				return []byte("--\n"), nil
			}
			return nil, nil
		},
	}
	out, err := ApplyIPv6Token(context.Background(), runner, tokCfg, false)
	if err != nil {
		t.Fatalf("ApplyIPv6Token failed: %v", err)
	}
	if out.Status != "changed" {
		t.Fatalf("status = %s, want changed", out.Status)
	}
	joined := strings.Join(runner.calls, "\n")
	if !strings.Contains(joined, "Home:WiFi ipv6.addr-gen-mode eui64 ipv6.token ::1234:5678:9abc:def0") {
		t.Fatalf("unexpected nmcli modify call:\n%s", joined)
	}

	// CheckIPv6Token passes when mode and escaped token match.
	matchedRunner := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "NAME,DEVICE"):
				return []byte("Home:wlan0\n"), nil
			case strings.Contains(joined, "ipv6.addr-gen-mode"):
				return []byte("eui64\n"), nil
			case strings.Contains(joined, "ipv6.token"):
				return []byte(`\:\:1234\:5678\:9abc\:def0` + "\n"), nil
			}
			return nil, nil
		},
	}
	chk := CheckIPv6Token(context.Background(), matchedRunner, tokCfg)
	if chk.Status != "pass" {
		t.Fatalf("CheckIPv6Token = %+v, want pass", chk)
	}
}

func TestSetupDryRunAndDoctor(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Server.Endpoint = "vpn.example.org"
	cfg.Server.StateDir = filepath.Join(tmp, "state")
	cfg.Server.AWGDir = filepath.Join(tmp, "awg")
	cfg.Obfuscation.Seed = "test-seed"
	cfg.DDNS.Enabled = true
	cfg.DDNS.Domains = []string{"myhost"}
	cfg.DDNS.Token.Env = "DOCTOR_TEST_TOK"
	t.Setenv("DOCTOR_TEST_TOK", "secret")

	procV4 := filepath.Join(tmp, "ip_forward")
	if err := os.WriteFile(procV4, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := &mockRunner{}
	insp := mockInspector{
		info: awg.InterfaceInfo{
			MTU:      1280,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		},
	}
	store := state.NewStore(cfg.Server.StateDir)

	outcomes, err := Setup(context.Background(), runner, insp, &cfg, store, SetupOptions{DryRun: true})
	if err != nil {
		t.Fatalf("Setup dry-run failed: %v", err)
	}
	if len(outcomes) != 3 {
		t.Fatalf("expected 3 setup outcomes (ipv6-token, firewall, awg-sync), got %d: %+v", len(outcomes), outcomes)
	}

	checks := Doctor(context.Background(), runner, insp, mockSelector{set: netwatch.AddressSet{IPv6: "2001:db8::1"}}, &cfg, store, DoctorOptions{
		ProcIPForwardV4: procV4,
	})
	if len(checks) < 7 {
		t.Fatalf("expected >=7 doctor checks, got %d", len(checks))
	}
}
