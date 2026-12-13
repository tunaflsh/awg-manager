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

func TestApplySysctlRespectsPackagedFileAndIdempotency(t *testing.T) {
	tmp := t.TempDir()
	procV4 := filepath.Join(tmp, "ip_forward")
	if err := os.WriteFile(procV4, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	usrLib := filepath.Join(tmp, "usr-lib-30.conf")
	if err := os.WriteFile(usrLib, []byte("net.ipv4.ip_forward = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := SysctlPaths{
		EtcFile:    filepath.Join(tmp, "etc-30.conf"),
		UsrLibFile: usrLib,
		ProcV4:     procV4,
	}

	runner := &mockRunner{}
	cfg := config.Default().Host
	out, err := ApplySysctl(context.Background(), runner, cfg, paths, false)
	if err != nil {
		t.Fatalf("ApplySysctl failed: %v", err)
	}
	if out.Status != "ok" {
		t.Fatalf("status = %s, want ok (packaged file satisfies)", out.Status)
	}
	if _, err := os.Stat(paths.EtcFile); !os.IsNotExist(err) {
		t.Fatal("must not duplicate /usr/lib sysctl into /etc")
	}
	if len(runner.calls) != 0 {
		t.Fatalf("expected 0 commands, got %v", runner.calls)
	}
}

func TestApplyFirewallUsesConfiguredPortAndIdempotent(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ListenPort = 51999
	cfg.Server.Interface = "awg1"
	cfg.Host.FirewallZone = "public"

	// First run: none of the rules exist yet.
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

	// Second run: all queries succeed -> zero mutating calls.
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

func TestApplyIPv6TokenAndEscapedConnectionName(t *testing.T) {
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
}

func TestRenderDDNSUnitWithCredentialAndUserScope(t *testing.T) {
	sysUnit := RenderDDNSUnit(DDNSUnitOptions{
		BinaryPath: "/usr/bin/awg-manager",
		ConfigPath: "/etc/awg-manager/config.toml",
		Scope:      "system",
		Domains:    []string{"myhost"},
		Token:      config.TokenConfig{Credential: "duckdns-token"},
	})
	for _, want := range []string{
		"ExecStart=/usr/bin/awg-manager ddns run --config /etc/awg-manager/config.toml",
		"LoadCredentialEncrypted=duckdns-token:/etc/credstore.encrypted/duckdns-token",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(sysUnit, want) {
			t.Fatalf("system unit missing %q:\n%s", want, sysUnit)
		}
	}

	userUnit := RenderDDNSUnit(DDNSUnitOptions{
		BinaryPath: "/usr/bin/awg-manager",
		ConfigPath: "/home/alice/.config/awg-manager/config.toml",
		Scope:      "user",
		Domains:    []string{"myhost"},
		Token:      config.TokenConfig{Command: []string{"pass", "show", "duckdns"}},
	})
	if strings.Contains(userUnit, "LoadCredentialEncrypted") || !strings.Contains(userUnit, "WantedBy=default.target") {
		t.Fatalf("unexpected user unit:\n%s", userUnit)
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

	outcomes, err := Setup(context.Background(), runner, insp, &cfg, store, SetupOptions{
		ConfigPath:   filepath.Join(tmp, "config.toml"),
		BinaryPath:   "/usr/bin/awg-manager",
		DryRun:       true,
		SysctlPaths:  SysctlPaths{EtcFile: filepath.Join(tmp, "30.conf"), UsrLibFile: filepath.Join(tmp, "none"), ProcV4: procV4},
		SystemdPaths: SystemdPaths{SystemEtcDir: filepath.Join(tmp, "etc-sys"), SystemUsrLibDir: filepath.Join(tmp, "usr-sys")},
	})
	if err != nil {
		t.Fatalf("Setup dry-run failed: %v", err)
	}
	if len(outcomes) < 5 {
		t.Fatalf("expected >=5 setup outcomes, got %d", len(outcomes))
	}

	checks := Doctor(context.Background(), runner, insp, mockSelector{set: netwatch.AddressSet{IPv6: "2001:db8::1"}}, &cfg, store, DoctorOptions{
		SysctlPaths: SysctlPaths{ProcV4: procV4},
	})
	if len(checks) < 6 {
		t.Fatalf("expected >=6 doctor checks, got %d", len(checks))
	}
}
