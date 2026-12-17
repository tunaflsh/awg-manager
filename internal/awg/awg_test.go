package awg

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/state"
)

type fakeRunner struct {
	calls    []string
	stdin    string
	isActive bool
	dumpOut  []byte
	dumpErr  error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) error {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
		if !f.isActive {
			return errors.New("inactive")
		}
	}
	return nil
}

func (f *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return f.dumpOut, f.dumpErr
}

func (f *fakeRunner) RunWithStdin(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		f.stdin = string(b)
	}
	return nil, nil
}

func (f *fakeRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

type fakeInspector struct {
	info InterfaceInfo
	err  error
}

func (f fakeInspector) Inspect(_ string) (InterfaceInfo, error) { return f.info, f.err }

func testFixture(t *testing.T) (*config.Config, *state.State, obfuscation.Params) {
	t.Helper()
	cfg := config.Default()
	cfg.Server.Endpoint = "2001:db8::1"
	cfg.Server.ListenPort = 51900
	cfg.Server.AWGDir = filepath.Join(t.TempDir(), "amneziawg")
	cfg.Obfuscation.Seed = "test-seed"
	params, err := obfuscation.Derive(cfg.Obfuscation)
	if err != nil {
		t.Fatal(err)
	}
	st := &state.State{
		Version: state.CurrentVersion,
		Server:  state.ServerKeys{PrivateKey: "SRVPRIV", PublicKey: "SRVPUB"},
		Peers: []state.Peer{
			{Name: "active", IP: "10.9.0.10", PrivateKey: "P1PRIV", PublicKey: "P1PUB", PresharedKey: "P1PSK", Comment: "my phone"},
			{Name: "revoked", IP: "10.9.0.11", PrivateKey: "P2PRIV", PublicKey: "P2PUB", Disabled: true},
		},
	}
	return &cfg, st, params
}

func TestRenderServerStrippedAndClient(t *testing.T) {
	cfg, st, params := testFixture(t)

	full, err := RenderServerConfig(cfg, st, params)
	if err != nil {
		t.Fatalf("RenderServerConfig failed: %v", err)
	}
	for _, want := range []string{"PrivateKey = SRVPRIV", "Address = 10.9.0.1/24", "ListenPort = 51900", "MTU = 1280", "PublicKey = P1PUB", "PresharedKey = P1PSK", "AllowedIPs = 10.9.0.10/32"} {
		if !strings.Contains(full, want) {
			t.Fatalf("server config missing %q:\n%s", want, full)
		}
	}
	if strings.Contains(full, "P2PUB") {
		t.Fatalf("disabled peer should not appear in server config:\n%s", full)
	}

	stripped, err := RenderStrippedConfig(cfg, st, params)
	if err != nil {
		t.Fatalf("RenderStrippedConfig failed: %v", err)
	}
	if strings.Contains(stripped, "Address =") || strings.Contains(stripped, "MTU =") {
		t.Fatalf("stripped config must omit Address and MTU:\n%s", stripped)
	}
	if !strings.Contains(stripped, "ListenPort = 51900") || !strings.Contains(stripped, "PublicKey = P1PUB") {
		t.Fatalf("stripped config missing core fields:\n%s", stripped)
	}

	client, err := RenderClientConfig(cfg, st, st.Peers[0], params, "")
	if err != nil {
		t.Fatalf("RenderClientConfig failed: %v", err)
	}
	// Literal IPv6 endpoint must be bracketed!
	for _, want := range []string{"PrivateKey = P1PRIV", "Address = 10.9.0.10/24", "DNS = 9.9.9.9", "PublicKey = SRVPUB", "PresharedKey = P1PSK", "Endpoint = [2001:db8::1]:51900", "PersistentKeepalive = 25"} {
		if !strings.Contains(client, want) {
			t.Fatalf("client config missing %q:\n%s", want, client)
		}
	}
}

func TestSyncHotReloadVsRestartAndDryRun(t *testing.T) {
	cfg, st, params := testFixture(t)

	// Hot-sync path: active service + matching IP and MTU.
	runner := &fakeRunner{isActive: true}
	insp := fakeInspector{
		info: InterfaceInfo{
			MTU:      1280,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		},
	}
	res, err := Sync(context.Background(), runner, insp, cfg, st, params, SyncOptions{})
	if err != nil {
		t.Fatalf("hot Sync failed: %v", err)
	}
	if res.Action != ActionSyncconf {
		t.Fatalf("action = %s, want syncconf", res.Action)
	}
	if !strings.Contains(runner.stdin, "PublicKey = P1PUB") {
		t.Fatalf("syncconf stdin missing peer config: %q", runner.stdin)
	}
	info, err := os.Stat(res.ConfigPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config file stat/perm invalid: info=%v err=%v", info, err)
	}

	// Restart path: MTU mismatch.
	runner2 := &fakeRunner{isActive: true}
	insp2 := fakeInspector{
		info: InterfaceInfo{
			MTU:      1420,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")},
		},
	}
	res2, err := Sync(context.Background(), runner2, insp2, cfg, st, params, SyncOptions{})
	if err != nil {
		t.Fatalf("restart Sync failed: %v", err)
	}
	if res2.Action != ActionRestart {
		t.Fatalf("action = %s, want restart", res2.Action)
	}

	// Dry-run writes nothing.
	cfg.Server.AWGDir = filepath.Join(t.TempDir(), "dry")
	runner3 := &fakeRunner{isActive: false}
	res3, err := Sync(context.Background(), runner3, insp2, cfg, st, params, SyncOptions{DryRun: true})
	if err != nil {
		t.Fatalf("dry-run Sync failed: %v", err)
	}
	if !res3.DryRun || res3.Action != ActionRestart {
		t.Fatalf("unexpected dry-run result: %+v", res3)
	}
	if _, err := os.Stat(res3.ConfigPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write config file")
	}
}

func TestParseDump(t *testing.T) {
	raw := "SRVPRIV\tSRVPUB\t51820\toff\n" +
		"P1PUB\tP1PSK\t[2001:db8::2]:44123\t10.9.0.10/32\t1700000000\t1024\t2048\t25\n" +
		"P2PUB\t(none)\t(none)\t10.9.0.11/32\t0\t0\t0\toff\n"

	got := ParseDump([]byte(raw))
	if len(got) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(got))
	}
	p1 := got["P1PUB"]
	if p1.Endpoint != "[2001:db8::2]:44123" || p1.RxBytes != 1024 || p1.TxBytes != 2048 || p1.LatestHandshake.Unix() != 1700000000 || p1.PersistentKeepalive != 25 {
		t.Fatalf("unexpected p1 runtime: %+v", p1)
	}
	p2 := got["P2PUB"]
	if p2.Endpoint != "" || !p2.LatestHandshake.IsZero() {
		t.Fatalf("unexpected p2 runtime: %+v", p2)
	}
}
