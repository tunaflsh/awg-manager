package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
)

type cliFakeRunner struct{}

func (cliFakeRunner) Run(context.Context, string, ...string) error                      { return nil }
func (cliFakeRunner) Output(context.Context, string, ...string) ([]byte, error)         { return nil, nil }
func (cliFakeRunner) RunWithStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	return nil, nil
}
func (cliFakeRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

type cliFakeInspector struct{}

func (cliFakeInspector) Inspect(string) (awg.InterfaceInfo, error) { return awg.InterfaceInfo{}, nil }

type cliFakeSelector struct{}

func (cliFakeSelector) Select(string, string, bool) (netwatch.AddressSet, error) {
	return netwatch.AddressSet{IPv6: "2001:db8::cafe"}, nil
}

type cliFakeWatcher struct{}

func (cliFakeWatcher) Watch(context.Context, string, time.Duration) (<-chan struct{}, error) {
	ch := make(chan struct{})
	close(ch)
	return ch, nil
}

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout:    &stdout,
		Stderr:    &stderr,
		Runner:    cliFakeRunner{},
		Inspector: cliFakeInspector{},
		Selector:  cliFakeSelector{},
		Watcher:   cliFakeWatcher{},
	}
	cmd := NewRootCmd(app)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return stdout.String(), err
}

func TestCLIEndToEndWorkflow(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	stateDir := filepath.Join(tmp, "state")
	awgDir := filepath.Join(tmp, "awg")

	// 1. seed works with NO config file present.
	out, err := runCLI(t, "seed")
	if err != nil || !strings.HasPrefix(out, `seed = "`) {
		t.Fatalf("seed failed: out=%q err=%v", out, err)
	}

	// 2. init creates a valid config.toml.
	out, err = runCLI(t, "init", "--config", cfgPath, "--endpoint", "vpn.example.test", "--state-dir", stateDir, "--awg-dir", awgDir, "--ddns-domain", "myhost")
	if err != nil || !strings.Contains(out, cfgPath) {
		t.Fatalf("init failed: out=%q err=%v", out, err)
	}

	// 3. params derives valid obfuscation config.
	out, err = runCLI(t, "params", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "S1 = ") || !strings.Contains(out, "H4 = ") {
		t.Fatalf("params failed: out=%q err=%v", out, err)
	}

	// 4. peer add / ls / conf / qr / disable / enable / rm.
	out, err = runCLI(t, "peer", "add", "phone", "--no-sync", "--comment", "pixel", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "added phone (10.9.0.") {
		t.Fatalf("peer add failed: out=%q err=%v", out, err)
	}

	out, err = runCLI(t, "peer", "ls", "--json", "--config", cfgPath)
	if err != nil {
		t.Fatalf("peer ls --json failed: %v", err)
	}
	var rows []peerListRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 || rows[0].Name != "phone" {
		t.Fatalf("unexpected peer ls JSON: out=%s err=%v", out, err)
	}

	out, err = runCLI(t, "peer", "conf", "phone", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "Endpoint = vpn.example.test:51820") || !strings.Contains(out, "PresharedKey = ") {
		t.Fatalf("peer conf failed: out=%q err=%v", out, err)
	}

	pngPath := filepath.Join(tmp, "phone.png")
	if _, err := runCLI(t, "peer", "qr", "phone", "--png", "--output", pngPath, "--config", cfgPath); err != nil {
		t.Fatalf("peer qr --png failed: %v", err)
	}
	info, err := os.Stat(pngPath)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Fatalf("invalid png output: info=%v err=%v", info, err)
	}

	if _, err := runCLI(t, "peer", "disable", "phone", "--no-sync", "--config", cfgPath); err != nil {
		t.Fatalf("peer disable failed: %v", err)
	}
	if _, err := runCLI(t, "peer", "enable", "phone", "--no-sync", "--config", cfgPath); err != nil {
		t.Fatalf("peer enable failed: %v", err)
	}
	if _, err := runCLI(t, "peer", "rm", "phone", "--no-sync", "--config", cfgPath); err != nil {
		t.Fatalf("peer rm failed: %v", err)
	}

	// 5. ddns status & unit work cleanly.
	out, err = runCLI(t, "ddns", "status", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "2001:db8::cafe") || !strings.Contains(out, "systemd credential") {
		t.Fatalf("ddns status failed: out=%q err=%v", out, err)
	}

	out, err = runCLI(t, "ddns", "unit", "--system", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "LoadCredentialEncrypted=duckdns-token:/etc/credstore.encrypted/duckdns-token") {
		t.Fatalf("ddns unit --system failed: out=%q err=%v", out, err)
	}

	// 6. sync --dry-run succeeds without root.
	out, err = runCLI(t, "sync", "--dry-run", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "dry-run:") {
		t.Fatalf("sync --dry-run failed: out=%q err=%v", out, err)
	}
}
