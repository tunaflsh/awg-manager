package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/ddns"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
	"github.com/tunaflsh/awg-manager/internal/relay"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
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
	out, err = runCLI(t, "init", "--config", cfgPath, "--endpoint", "vpn.example.test", "--endpoint-family", "ipv6", "--state-dir", stateDir, "--awg-dir", awgDir, "--ddns-domain", "myhost")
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

	// 5. ddns status works cleanly and prints config_file.
	out, err = runCLI(t, "ddns", "status", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "config_file:") || !strings.Contains(out, cfgPath) || !strings.Contains(out, "2001:db8::cafe") || !strings.Contains(out, "systemd credential") {
		t.Fatalf("ddns status failed: out=%q err=%v", out, err)
	}
	outJSON, err := runCLI(t, "ddns", "status", "--json", "--config", cfgPath)
	if err != nil {
		t.Fatalf("ddns status --json failed: %v", err)
	}
	var stMap map[string]any
	if err := json.Unmarshal([]byte(outJSON), &stMap); err != nil || stMap["config_file"] != cfgPath {
		t.Fatalf("expected config_file=%q in ddns status JSON, got %s (err=%v)", cfgPath, outJSON, err)
	}

	// 6. sync --dry-run and setup --dry-run succeed without root.
	out, err = runCLI(t, "sync", "--dry-run", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "dry-run:") {
		t.Fatalf("sync --dry-run failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "setup", "--dry-run", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "awg-sync") {
		t.Fatalf("setup --dry-run failed: out=%q err=%v", out, err)
	}

	// 7. Relay config, peer --relay/--port/--endpoint, relay ls/setup --dry-run/diff.
	relaySnippet := `
[relays.vps1]
endpoint = "203.0.113.10"
ports = [51820, 443]
listen_family = "ipv4"
remote_family = "ipv6"
ssh = "root@2001:db8::10"
`
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(relaySnippet); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	if _, err := runCLI(t, "peer", "add", "laptop", "--no-sync", "--config", cfgPath); err != nil {
		t.Fatalf("peer add laptop failed: %v", err)
	}
	out, err = runCLI(t, "peer", "conf", "laptop", "--relay", "vps1", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "Endpoint = 203.0.113.10:51820") {
		t.Fatalf("peer conf --relay failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "peer", "conf", "laptop", "--relay", "vps1", "--port", "443", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "Endpoint = 203.0.113.10:443") {
		t.Fatalf("peer conf --relay --port failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "peer", "conf", "laptop", "--endpoint", "203.0.113.9:443", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "Endpoint = 203.0.113.9:443") {
		t.Fatalf("peer conf --endpoint failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "peer", "conf", "laptop", "--endpoint", "[2001:db8::1]", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "Endpoint = [2001:db8::1]:51820") {
		t.Fatalf("peer conf --endpoint bracketed IPv6 failed: out=%q err=%v", out, err)
	}

	out, err = runCLI(t, "relay", "ls", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "vps1") || !strings.Contains(out, "51820,443") {
		t.Fatalf("relay ls failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "relay", "setup", "vps1", "--dry-run", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "root@2001:db8::10") || !strings.Contains(out, "/etc/realm/config.toml") {
		t.Fatalf("relay setup --dry-run failed: out=%q err=%v", out, err)
	}
	out, err = runCLI(t, "relay", "diff", "vps1", "--config", cfgPath)
	if err != nil || !strings.Contains(out, "[MISSING] /etc/realm/config.toml") || !strings.Contains(out, "awg-manager relay setup vps1") {
		t.Fatalf("relay diff failed: out=%q err=%v", out, err)
	}

	// Regression: writing -o into an existing dir with special mode (like /tmp 1777) must not chmod it.
	stickyDir := filepath.Join(tmp, "sticky")
	if err := os.Mkdir(stickyDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickyDir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(stickyDir)
	if err != nil {
		t.Fatal(err)
	}
	outConf := filepath.Join(stickyDir, "laptop.conf")
	if _, err := runCLI(t, "peer", "conf", "laptop", "-o", outConf, "--config", cfgPath); err != nil {
		t.Fatalf("peer conf -o failed: %v", err)
	}
	afterInfo, err := os.Stat(stickyDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode() != beforeInfo.Mode() {
		t.Fatalf("peer conf -o modified parent dir mode: before=%v after=%v", beforeInfo.Mode(), afterInfo.Mode())
	}
}

type fakeDDNSProvider struct {
	reqs []ddns.UpdateRequest
}

func (f *fakeDDNSProvider) Name() string { return "duckdns" }
func (f *fakeDDNSProvider) Update(_ context.Context, req ddns.UpdateRequest) (ddns.UpdateResult, error) {
	f.reqs = append(f.reqs, req)
	return ddns.UpdateResult{Changed: true, Summary: "OK UPDATED"}, nil
}

type fakeCLICloudProvider struct {
	inst    relay.ManagedInstance
	deleted []string
}

func (p *fakeCLICloudProvider) Name() string { return "upcloud" }
func (p *fakeCLICloudProvider) CreateServer(_ context.Context, _ sysutil.Runner, req relay.CreateServerRequest) (relay.ManagedInstance, error) {
	out := p.inst
	out.Name = req.RelayName
	out.Zone = req.Zone
	return out, nil
}
func (p *fakeCLICloudProvider) DisableFirewall(context.Context, sysutil.Runner, string) error {
	return nil
}
func (p *fakeCLICloudProvider) DeleteServer(_ context.Context, _ sysutil.Runner, serverID string) error {
	p.deleted = append(p.deleted, serverID)
	return nil
}

type cleanDiffRunner struct {
	cliFakeRunner
	diffOut []byte
}

func (r cleanDiffRunner) RunWithStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	return r.diffOut, nil
}

func TestCLIRelayRotationAndDDNSWorkflow(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	stateDir := filepath.Join(tmp, "state")
	awgDir := filepath.Join(tmp, "awg")
	relayStatePath := filepath.Join(tmp, "relays.json")
	t.Setenv("TEST_CLI_DUCKDNS_TOKEN", "cli-secret")

	cfgContent := fmt.Sprintf(`[server]
interface = "awg0"
subnet = "10.9.0.0/24"
listen_port = 51820
mtu = 1280
endpoint = "myhost.duckdns.org"
endpoint_family = "ipv6"
state_dir = %q
awg_dir = %q
relay_state_file = %q

[obfuscation]
seed = "0123456789abcdef0123456789abcdef"

[ddns]
enabled = true
provider = "duckdns"
domains = ["myhost"]
relay_domains = ["myhost-relay"]
relay_default = "vps1"
[ddns.token]
env = "TEST_CLI_DUCKDNS_TOKEN"

[relays.vps1]
endpoint = "203.0.113.10"
ports = [51820, 443]
listen_family = "ipv4"
remote_family = "ipv6"
ssh = "root@2001:db8::10"

[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
ports = [51820, 443]
listen_family = "ipv4"
remote_family = "ipv6"
ssh_public_key = "/tmp/id_ed25519.pub"
ssh_identity = "/tmp/id_ed25519"
`, stateDir, awgDir, relayStatePath)

	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	desiredFiles, err := relay.RenderFiles(relay.Options{
		RemoteHost:   "myhost.duckdns.org",
		RemotePort:   51820,
		Ports:        []int{51820, 443},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	})
	if err != nil {
		t.Fatal(err)
	}
	var diffOut strings.Builder
	for _, f := range desiredFiles {
		fmt.Fprintf(&diffOut, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	diffOut.WriteString("REALM_VER:Realm 2.9.6\nSVC:realm.service:active\nSVC:nftables.service:active\nSVC:realm-ddns-watch.timer:active\n")

	ddnsProv := &fakeDDNSProvider{}
	cloudProv := &fakeCLICloudProvider{
		inst: relay.ManagedInstance{
			Provider: "upcloud",
			ServerID: "uc-uuid-99",
			IPv4:     "198.51.100.20",
			IPv6:     "2001:db8::20",
		},
	}

	exec := func(args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		app := &App{
			Stdout:        &stdout,
			Stderr:        &stderr,
			Runner:        cleanDiffRunner{diffOut: []byte(diffOut.String())},
			Inspector:     cliFakeInspector{},
			Selector:      cliFakeSelector{},
			Watcher:       cliFakeWatcher{},
			DDNSProvider:  ddnsProv,
			RelayProvider: cloudProv,
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append(args, "--config", cfgPath))
		err := cmd.ExecuteContext(context.Background())
		return stdout.String(), err
	}

	// 1. peer conf --relay ddns points to myhost-relay.duckdns.org:51820
	if _, err := exec("peer", "add", "phone", "--no-sync"); err != nil {
		t.Fatalf("peer add failed: %v", err)
	}
	out, err := exec("peer", "conf", "phone", "--relay", "ddns")
	if err != nil || !strings.Contains(out, "Endpoint = myhost-relay.duckdns.org:51820") {
		t.Fatalf("peer conf --relay ddns failed: out=%q err=%v", out, err)
	}

	// 2. ddns once --dry-run does not call provider; live --relay-only publishes vps1 IPv4 (A record only)
	out, err = exec("ddns", "once", "--relay-only", "--dry-run")
	if err != nil || !strings.Contains(out, "203.0.113.10") || len(ddnsProv.reqs) != 0 {
		t.Fatalf("ddns once --relay-only --dry-run failed: out=%q reqs=%d err=%v", out, len(ddnsProv.reqs), err)
	}
	out, err = exec("ddns", "once", "--relay-only")
	if err != nil || !strings.Contains(out, "203.0.113.10") {
		t.Fatalf("ddns once --relay-only failed: out=%q err=%v", out, err)
	}
	if len(ddnsProv.reqs) != 1 || ddnsProv.reqs[0].IPv4 != "203.0.113.10" || ddnsProv.reqs[0].IPv6 != "" {
		t.Fatalf("unexpected relay ddns req: %+v", ddnsProv.reqs)
	}

	// 3. relay rotate upcloud --dry-run previews steps cleanly
	out, err = exec("relay", "rotate", "upcloud", "--zone", "fi-hel1", "--dry-run")
	if err != nil || !strings.Contains(out, "fi-hel1") || !strings.Contains(out, "myhost-relay") {
		t.Fatalf("relay rotate --dry-run failed: out=%q err=%v", out, err)
	}

	// 4. relay rotate upcloud creates VM, sets active_relay=upcloud, and publishes 198.51.100.20 to DuckDNS
	out, err = exec("relay", "rotate", "upcloud", "--zone", "se-sto1")
	if err != nil || !strings.Contains(out, "198.51.100.20") {
		t.Fatalf("relay rotate upcloud failed: out=%q err=%v", out, err)
	}
	if last := ddnsProv.reqs[len(ddnsProv.reqs)-1]; last.IPv4 != "198.51.100.20" || last.Domains[0] != "myhost-relay" {
		t.Fatalf("unexpected post-rotate ddns req: %+v", last)
	}

	// 5. peer conf --relay active picks up live upcloud IPv4
	out, err = exec("peer", "conf", "phone", "--relay", "active")
	if err != nil || !strings.Contains(out, "Endpoint = 198.51.100.20:51820") {
		t.Fatalf("peer conf --relay active failed: out=%q err=%v", out, err)
	}

	// 6. relay down upcloud destroys VM and falls back DuckDNS to vps1 (203.0.113.10)
	out, err = exec("relay", "down", "upcloud")
	if err != nil || !strings.Contains(out, "deleted upcloud") || !strings.Contains(out, "active relay: vps1") {
		t.Fatalf("relay down upcloud failed: out=%q err=%v", out, err)
	}
	if len(cloudProv.deleted) != 1 || cloudProv.deleted[0] != "uc-uuid-99" {
		t.Fatalf("expected uc-uuid-99 deleted, got %v", cloudProv.deleted)
	}
	if last := ddnsProv.reqs[len(ddnsProv.reqs)-1]; last.IPv4 != "203.0.113.10" {
		t.Fatalf("expected fallback ddns publish to 203.0.113.10, got %+v", last)
	}
}

func TestCLIRelayFamiliesUseLsAndAdhocSSH(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	stateDir := filepath.Join(tmp, "state")
	awgDir := filepath.Join(tmp, "awg")
	relayStatePath := filepath.Join(tmp, "relays.json")
	t.Setenv("TEST_CLI_FAM_TOK", "cli-fam-secret")

	cfgContent := fmt.Sprintf(`[server]
interface = "awg0"
subnet = "10.9.0.0/24"
listen_port = 51820
mtu = 1280
endpoint = "myhost.duckdns.org"
endpoint_family = "dual"
state_dir = %q
awg_dir = %q
relay_state_file = %q

[obfuscation]
seed = "0123456789abcdef0123456789abcdef"

[ddns]
enabled = true
provider = "duckdns"
domains = ["myhost"]
relay_domains = ["myhost-relay"]
relay_default = "dual1"
[ddns.token]
env = "TEST_CLI_FAM_TOK"

[relays.dual1]
endpoint = "203.0.113.10"
endpoint_ipv6 = "2001:db8::10"
ports = [51820, 443]
listen_family = "dual"
remote_family = "ipv6"
ssh = "root@2001:db8::10"

[relays.v6only]
endpoint_ipv6 = "2001:db8::99"
ports = [51820]
listen_family = "ipv6"
remote_family = "ipv4"
ddns_domains = ["myhost-v6"]

[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
ports = [51820]
listen_family = "ipv4"
remote_family = "ipv6"
ssh_public_key = "/tmp/id_ed25519.pub"
ssh_identity = "/tmp/id_ed25519"
`, stateDir, awgDir, relayStatePath)

	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	desiredV6, err := relay.RenderFiles(relay.Options{
		RemoteHost:   "myhost.duckdns.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "ipv6",
		RemoteFamily: "ipv6",
	})
	if err != nil {
		t.Fatal(err)
	}
	var diffOutV6 strings.Builder
	for _, f := range desiredV6 {
		fmt.Fprintf(&diffOutV6, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	diffOutV6.WriteString("REALM_VER:Realm 2.9.6\nSVC:realm.service:active\nSVC:nftables.service:active\nSVC:realm-ddns-watch.timer:active\n")

	ddnsProv := &fakeDDNSProvider{}
	cloudProv := &fakeCLICloudProvider{
		inst: relay.ManagedInstance{
			Provider: "upcloud",
			ServerID: "uc-v6-1",
			IPv4:     "198.51.100.50",
			IPv6:     "2001:db8::50",
		},
	}

	exec := func(args ...string) (string, error) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		app := &App{
			Stdout:        &stdout,
			Stderr:        &stderr,
			Runner:        cleanDiffRunner{diffOut: []byte(diffOutV6.String())},
			Inspector:     cliFakeInspector{},
			Selector:      cliFakeSelector{},
			Watcher:       cliFakeWatcher{},
			DDNSProvider:  ddnsProv,
			RelayProvider: cloudProv,
		}
		cmd := NewRootCmd(app)
		cmd.SetArgs(append(args, "--config", cfgPath))
		err := cmd.ExecuteContext(context.Background())
		return stdout.String(), err
	}

	// 1. relay ls shows FAMILY column, dual-stack endpoints, and JSON endpoint_ipv6.
	out, err := exec("relay", "ls")
	if err != nil {
		t.Fatalf("relay ls failed: %v", err)
	}
	for _, want := range []string{"FAMILY", "dual->v6", "v6->v4", "203.0.113.10, 2001:db8::10", "2001:db8::99"} {
		if !strings.Contains(out, want) {
			t.Errorf("relay ls missing %q:\n%s", want, out)
		}
	}
	outJSON, err := exec("relay", "ls", "--json")
	if err != nil {
		t.Fatalf("relay ls --json failed: %v", err)
	}
	var rows []relayListRow
	if err := json.Unmarshal([]byte(outJSON), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("unmarshal relay ls --json failed: err=%v out=%s", err, outJSON)
	}
	rowByName := map[string]relayListRow{}
	for _, r := range rows {
		rowByName[r.Name] = r
	}
	if rowByName["dual1"].Endpoint != "203.0.113.10" || rowByName["dual1"].EndpointIPv6 != "2001:db8::10" {
		t.Fatalf("unexpected dual1 row: %+v", rowByName["dual1"])
	}
	if rowByName["v6only"].Endpoint != "2001:db8::99" || rowByName["v6only"].EndpointIPv6 != "2001:db8::99" {
		t.Fatalf("unexpected v6only row: %+v", rowByName["v6only"])
	}

	// 2. peer conf --relay with IPv6 and dual relays.
	if _, err := exec("peer", "add", "phone", "--no-sync"); err != nil {
		t.Fatalf("peer add failed: %v", err)
	}
	out, err = exec("peer", "conf", "phone", "--relay", "v6only")
	if err != nil || !strings.Contains(out, "Endpoint = [2001:db8::99]:51820") {
		t.Fatalf("peer conf --relay v6only failed: out=%q err=%v", out, err)
	}
	out, err = exec("peer", "conf", "phone", "--relay", "dual1")
	if err != nil || !strings.Contains(out, "Endpoint = 203.0.113.10:51820") {
		t.Fatalf("peer conf --relay dual1 failed: out=%q err=%v", out, err)
	}

	// 3. Ad-hoc --ssh defaults to ipv4 -> server.endpoint_family (dual).
	out, err = exec("relay", "setup", "--ssh", "root@2001:db8::1", "--dry-run")
	if err != nil || !strings.Contains(out, "family=v4->dual") {
		t.Fatalf("expected ad-hoc --ssh default family=v4->dual, got out=%q err=%v", out, err)
	}

	// 4. ddns once --relay-only --dry-run --json must omit "domains".
	out, err = exec("ddns", "once", "--relay-only", "--dry-run", "--json")
	if err != nil {
		t.Fatalf("ddns once --relay-only --dry-run --json failed: %v", err)
	}
	var dryDDNS map[string]any
	if err := json.Unmarshal([]byte(out), &dryDDNS); err != nil {
		t.Fatalf("unmarshal ddns dry-run json: %v (%s)", err, out)
	}
	if _, exists := dryDDNS["domains"]; exists {
		t.Fatalf("ddns once --relay-only --dry-run --json should omit domains, got %s", out)
	}

	// 5. relay use --dry-run previews DDNS targets without mutating state or calling provider.
	out, err = exec("relay", "use", "v6only", "--dry-run")
	if err != nil {
		t.Fatalf("relay use --dry-run failed: %v", err)
	}
	if !strings.Contains(out, "v6only (2001:db8::99)") || !strings.Contains(out, "myhost-relay") || !strings.Contains(out, "myhost-v6") {
		t.Fatalf("unexpected relay use --dry-run output:\n%s", out)
	}
	if len(ddnsProv.reqs) != 0 {
		t.Fatalf("relay use --dry-run should not call DDNS provider, got %d reqs", len(ddnsProv.reqs))
	}
	st, err := relay.NewStateStore(relayStatePath).Load()
	if err != nil || st.ActiveRelay != "" {
		t.Fatalf("relay use --dry-run should not mutate state: st=%+v err=%v", st, err)
	}

	// 6. relay use live switches active_relay and publishes matching DDNS records.
	out, err = exec("relay", "use", "v6only")
	if err != nil {
		t.Fatalf("relay use v6only failed: %v", err)
	}
	if !strings.Contains(out, "active relay: v6only (2001:db8::99)") {
		t.Fatalf("unexpected relay use output:\n%s", out)
	}
	st, err = relay.NewStateStore(relayStatePath).Load()
	if err != nil || st.ActiveRelay != "v6only" {
		t.Fatalf("relay use did not persist active_relay=v6only: st=%+v err=%v", st, err)
	}
	if len(ddnsProv.reqs) != 2 || ddnsProv.reqs[0].IPv6 != "2001:db8::99" || ddnsProv.reqs[0].IPv4 != "" {
		t.Fatalf("unexpected relay use DDNS requests: %+v", ddnsProv.reqs)
	}

	// 7. relay rotate with --listen-family ipv6 override propagates ipv6 into immediate DDNS publication.
	ddnsProv.reqs = nil
	out, err = exec("relay", "rotate", "upcloud", "--listen-family", "ipv6")
	if err != nil {
		t.Fatalf("relay rotate --listen-family ipv6 failed: %v", err)
	}
	if len(ddnsProv.reqs) < 1 || ddnsProv.reqs[0].Domains[0] != "myhost-relay" || ddnsProv.reqs[0].IPv6 != "2001:db8::50" || ddnsProv.reqs[0].IPv4 != "" {
		t.Fatalf("expected --listen-family ipv6 override to publish IPv6-only to myhost-relay, got %+v (out=%s)", ddnsProv.reqs, out)
	}
}

type envCapturingRunner struct {
	cleanDiffRunner
	gotEnv []string
}

func (e *envCapturingRunner) WithEnv(env ...string) sysutil.Runner {
	e.gotEnv = append(e.gotEnv, env...)
	return e
}

func TestCLIRelayRotateInjectsProviderToken(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	relayStatePath := filepath.Join(tmp, "relays.json")
	t.Setenv("TEST_UC_TOK_SRC", "uc-secret-value")

	cfgContent := fmt.Sprintf(`[server]
endpoint = "myhost.duckdns.org"
endpoint_family = "ipv6"
relay_state_file = %q

[obfuscation]
seed = "0123456789abcdef0123456789abcdef"

[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
listen_family = "ipv4"
ssh_public_key = "/tmp/id_ed25519.pub"
ssh_identity = "/tmp/id_ed25519"
[relays.upcloud.token]
env = "TEST_UC_TOK_SRC"
`, relayStatePath)
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatal(err)
	}

	desired, err := relay.RenderFiles(relay.Options{
		RemoteHost:   "myhost.duckdns.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	})
	if err != nil {
		t.Fatal(err)
	}
	var diffOut strings.Builder
	for _, f := range desired {
		fmt.Fprintf(&diffOut, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	diffOut.WriteString("REALM_VER:Realm 2.9.6\nSVC:realm.service:active\nSVC:nftables.service:active\nSVC:realm-ddns-watch.timer:active\n")

	runner := &envCapturingRunner{cleanDiffRunner: cleanDiffRunner{diffOut: []byte(diffOut.String())}}
	cloudProv := &fakeCLICloudProvider{
		inst: relay.ManagedInstance{
			Provider: "upcloud",
			ServerID: "uc-tok-1",
			IPv4:     "198.51.100.77",
			IPv6:     "2001:db8::77",
		},
	}

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdout:        &stdout,
		Stderr:        &stderr,
		Runner:        runner,
		Inspector:     cliFakeInspector{},
		Selector:      cliFakeSelector{},
		Watcher:       cliFakeWatcher{},
		RelayProvider: cloudProv,
	}
	cmd := NewRootCmd(app)
	cmd.SetArgs([]string{"relay", "rotate", "upcloud", "--config", cfgPath})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("relay rotate failed: %v", err)
	}
	if len(runner.gotEnv) != 1 || runner.gotEnv[0] != "UPCLOUD_TOKEN=uc-secret-value" {
		t.Fatalf("expected UPCLOUD_TOKEN=uc-secret-value injected, got %v", runner.gotEnv)
	}

	// CLI --remote-family override incompatible with server.endpoint_family must fail.
	cmd2 := NewRootCmd(&App{
		Stdout:    &stdout,
		Stderr:    &stderr,
		Runner:    runner,
		Inspector: cliFakeInspector{},
		Selector:  cliFakeSelector{},
		Watcher:   cliFakeWatcher{},
	})
	cmd2.SetArgs([]string{"relay", "setup", "--ssh", "root@2001:db8::1", "--remote-family", "ipv4", "--dry-run", "--config", cfgPath})
	if err := cmd2.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "incompatible with server.endpoint_family") {
		t.Fatalf("expected incompatible --remote-family error, got %v", err)
	}

	// relay down <name>-failed still resolves provider token from parent relay config.
	store := relay.NewStateStore(relayStatePath)
	if err := store.Update(func(s *relay.RuntimeState) error {
		s.Instances["upcloud-failed"] = relay.ManagedInstance{
			Name:     "upcloud",
			Provider: "upcloud",
			ServerID: "uc-fail-1",
			IPv4:     "198.51.100.88",
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runner.gotEnv = nil
	cmd3 := NewRootCmd(&App{
		Stdout:        &stdout,
		Stderr:        &stderr,
		Runner:        runner,
		Inspector:     cliFakeInspector{},
		Selector:      cliFakeSelector{},
		Watcher:       cliFakeWatcher{},
		RelayProvider: cloudProv,
	})
	cmd3.SetArgs([]string{"relay", "down", "upcloud-failed", "--config", cfgPath})
	if err := cmd3.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("relay down upcloud-failed failed: %v", err)
	}
	if len(runner.gotEnv) != 1 || runner.gotEnv[0] != "UPCLOUD_TOKEN=uc-secret-value" {
		t.Fatalf("expected UPCLOUD_TOKEN injected for upcloud-failed down, got %v", runner.gotEnv)
	}
}
