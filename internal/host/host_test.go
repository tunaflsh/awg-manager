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

func TestApplyFirewallNamedServiceZoneAndPolicy(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenPort = 51999
	cfg.Server.Interface = "awg1"
	cfg.Host.FirewallZone = "public"

	// 1. Packaged service/zone/policy exist: custom listen_port=51999, legacy awg1 in public,
	// stale awg0 in awg-manager, wrong policy target and missing rules.
	r1 := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if name != "firewall-cmd" {
				return nil, nil
			}
			switch {
			case strings.Contains(joined, "--get-ports"):
				return []byte("51820/udp\n"), nil
			case strings.Contains(joined, "--zone=awg-manager --list-interfaces"):
				return []byte("awg0\n"), nil
			case strings.Contains(joined, "--zone=public --query-interface=awg1"):
				return nil, nil // legacy interface still in host zone
			case strings.Contains(joined, "--policy=awg-manager-forward --get-target"):
				return []byte("default\n"), nil
			case strings.Contains(joined, "--query-"):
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
	wantCalls := []string{
		"--service=awg-manager --remove-port=51820/udp",
		"--service=awg-manager --add-port=51999/udp",
		"--zone=public --add-service=awg-manager",
		"--zone=public --remove-interface=awg1",
		"--zone=awg-manager --change-interface=awg1",
		"--zone=awg-manager --remove-interface=awg0",
		"--policy=awg-manager-forward --set-target=ACCEPT",
		"--policy=awg-manager-forward --add-ingress-zone=awg-manager",
		"--policy=awg-manager-forward --add-egress-zone=ANY",
		"--policy=awg-manager-forward --add-masquerade",
		"--reload",
	}
	for _, rule := range firewalldPolicyRichRules {
		wantCalls = append(wantCalls, "--policy=awg-manager-forward --add-rich-rule="+rule)
	}
	for _, want := range wantCalls {
		if !strings.Contains(joined, want) {
			t.Fatalf("firewalld calls missing %q:\n%s", want, joined)
		}
	}
	for _, forbidden := range []string{
		"--zone=public --add-port=",
		"--zone=public --add-masquerade",
		"--zone=public --add-interface=",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("firewalld calls must not contain %q:\n%s", forbidden, joined)
		}
	}

	// 2. Idempotent second run: service, hostZone, awg-manager zone, and policy all match -> zero mutating calls.
	r2 := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if name != "firewall-cmd" {
				return nil, nil
			}
			switch {
			case strings.Contains(joined, "--get-ports"):
				return []byte("51999/udp\n"), nil
			case strings.Contains(joined, "--zone=awg-manager --list-interfaces"):
				return []byte("awg1\n"), nil
			case strings.Contains(joined, "--zone=public --query-interface=awg1"):
				return nil, errors.New("not in public")
			case strings.Contains(joined, "--policy=awg-manager-forward --get-target"):
				return []byte("ACCEPT\n"), nil
			}
			return nil, nil
		},
	}
	out2, err := ApplyFirewall(context.Background(), r2, &cfg, false)
	if err != nil || out2.Status != "ok" {
		t.Fatalf("second run = (%+v, %v), want ok", out2, err)
	}
	for _, c := range r2.calls {
		if strings.Contains(c, "--add-") || strings.Contains(c, "--remove-") || strings.Contains(c, "--change-interface") || strings.Contains(c, "--set-") || strings.Contains(c, "--new-") || strings.Contains(c, "--reload") {
			t.Fatalf("unexpected mutating call on idempotent run: %s", c)
		}
	}

	// 3. Doctor CheckFirewall passes when everything matches.
	if chk := CheckFirewall(context.Background(), r2, &cfg); chk.Status != "pass" {
		t.Fatalf("CheckFirewall = %+v, want pass", chk)
	}

	// 4. Doctor CheckFirewall warns when interface is still in host zone or policy rules/target/masquerade are missing.
	rDrift := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if name != "firewall-cmd" {
				return nil, nil
			}
			switch {
			case strings.Contains(joined, "--get-ports"):
				return []byte("51999/udp\n"), nil
			case strings.Contains(joined, "--zone=public --query-interface=awg1"):
				return nil, nil // legacy interface still in public
			case strings.Contains(joined, "--policy=awg-manager-forward --get-target"):
				return []byte("default\n"), nil
			case strings.Contains(joined, "--query-masquerade"), strings.Contains(joined, "--query-rich-rule="):
				return nil, errors.New("missing")
			}
			return nil, nil
		},
	}
	chkDrift := CheckFirewall(context.Background(), rDrift, &cfg)
	if chkDrift.Status != "warn" {
		t.Fatalf("CheckFirewall drift status = %s, want warn (%+v)", chkDrift.Status, chkDrift)
	}
	for _, want := range []string{"still in zone public", "target=\"default\"", "missing masquerade", "missing 8 rich rule(s)"} {
		if !strings.Contains(chkDrift.Detail, want) {
			t.Fatalf("CheckFirewall drift detail missing %q: %s", want, chkDrift.Detail)
		}
	}

	// 5. Creating service, zone, and policy from scratch when none exist.
	rFresh := &mockRunner{
		handler: func(name string, args []string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if name == "firewall-cmd" {
				if strings.Contains(joined, "--info-") || strings.Contains(joined, "--query-") || strings.Contains(joined, "--get-") {
					return nil, errors.New("missing")
				}
			}
			return nil, nil
		},
	}
	outFresh, err := ApplyFirewall(context.Background(), rFresh, &cfg, false)
	if err != nil || outFresh.Status != "changed" {
		t.Fatalf("fresh ApplyFirewall = (%+v, %v), want changed", outFresh, err)
	}
	freshJoined := strings.Join(rFresh.calls, "\n")
	for _, want := range []string{
		"--new-service=awg-manager",
		"--new-zone=awg-manager",
		"--new-policy=awg-manager-forward",
		"--zone=awg-manager --change-interface=awg1",
		"--policy=awg-manager-forward --set-target=ACCEPT",
		"--policy=awg-manager-forward --add-masquerade",
		"--reload",
	} {
		if !strings.Contains(freshJoined, want) {
			t.Fatalf("fresh firewalld calls missing %q:\n%s", want, freshJoined)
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
	t.Setenv("DOCTOR_RELAY_TOK", "relay-secret")
	cfg.Relays = map[string]config.RelayConfig{
		"upcloud": {
			Provider: "upcloud",
			Zone:     "se-sto1",
			Token:    config.TokenConfig{Env: "DOCTOR_RELAY_TOK"},
		},
	}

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
	if len(checks) < 8 {
		t.Fatalf("expected >=8 doctor checks, got %d", len(checks))
	}
	foundRelayTok := false
	for _, c := range checks {
		if c.Name == "relay-token:upcloud" && c.Status == "pass" {
			foundRelayTok = true
		}
	}
	if !foundRelayTok {
		t.Fatalf("expected passing relay-token:upcloud check in %+v", checks)
	}
}
