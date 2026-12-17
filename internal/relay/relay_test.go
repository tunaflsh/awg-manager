package relay

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

type fakeRunner struct {
	lastName  string
	lastArgs  []string
	lastStdin string
	out       []byte
	err       error
}

func (f *fakeRunner) Run(context.Context, string, ...string) error { return f.err }
func (f *fakeRunner) Output(context.Context, string, ...string) ([]byte, error) {
	return f.out, f.err
}
func (f *fakeRunner) RunWithStdin(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	f.lastName = name
	f.lastArgs = append([]string(nil), args...)
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		f.lastStdin = string(b)
	}
	return f.out, f.err
}
func (f *fakeRunner) LookPath(file string) (string, error) { return "/usr/bin/" + file, nil }

func TestRenderFilesAndOptions(t *testing.T) {
	files, err := RenderFiles(Options{
		RemoteHost: "vpn.example.org",
		RemotePort: 51820,
		Ports:      []int{51820, 443},
	})
	if err != nil {
		t.Fatalf("RenderFiles failed: %v", err)
	}
	if len(files) != 8 {
		t.Fatalf("expected 8 managed files, got %d", len(files))
	}

	byPath := map[string]ManagedFile{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	realmCfg := byPath["/etc/realm/config.toml"].Content
	for _, want := range []string{
		`mode = "ipv6_only"`,
		`no_tcp = true`,
		`use_udp = true`,
		`udp_timeout = 180`,
		`listen = "0.0.0.0:51820"`,
		`listen = "0.0.0.0:443"`,
		`remote = "vpn.example.org:51820"`,
	} {
		if !strings.Contains(realmCfg, want) {
			t.Errorf("realm config missing %q:\n%s", want, realmCfg)
		}
	}

	nft := byPath["/etc/nftables.conf"].Content
	if !strings.Contains(nft, "udp dport { 51820, 443 } accept") || !strings.Contains(nft, "tcp dport 22 accept") {
		t.Errorf("unexpected nftables.conf:\n%s", nft)
	}

	watch := byPath["/usr/local/sbin/realm-ddns-watch.sh"]
	if watch.Mode != "0755" || !strings.Contains(watch.Content, `HOST="vpn.example.org"`) {
		t.Errorf("unexpected ddns watch script: mode=%s content=%s", watch.Mode, watch.Content)
	}

	// Literal IPv6 remote host must be bracketed in realm config.
	v6Files, err := RenderFiles(Options{
		RemoteHost: "2001:db8::1",
		RemotePort: 51820,
		Ports:      []int{51820},
	})
	if err != nil {
		t.Fatalf("RenderFiles IPv6 failed: %v", err)
	}
	if !strings.Contains(v6Files[0].Content, `remote = "[2001:db8::1]:51820"`) {
		t.Fatalf("expected bracketed IPv6 remote, got:\n%s", v6Files[0].Content)
	}

	// Skipping firewall & ssh hardening omits those two files.
	reduced, err := RenderFiles(Options{
		RemoteHost:       "vpn.example.org",
		RemotePort:       51820,
		SkipSSHHardening: true,
		SkipFirewall:     true,
	})
	if err != nil {
		t.Fatalf("RenderFiles reduced failed: %v", err)
	}
	if len(reduced) != 6 {
		t.Fatalf("expected 6 managed files when skipping ssh+firewall, got %d", len(reduced))
	}
}

func TestSetupDryRunAndExecution(t *testing.T) {
	runner := &fakeRunner{out: []byte("ok\n")}
	opts := SetupOptions{
		Target: TargetOptions{
			SSHTarget:   "root@2001:db8::1",
			SSHIdentity: "/home/u/.ssh/id_ed25519",
			SSHPort:     2222,
		},
		Relay: Options{
			RemoteHost: "vpn.example.org",
			RemotePort: 51820,
			Ports:      []int{51820, 443},
			SSHPort:    2222,
		},
		DryRun: true,
	}

	res, err := Setup(context.Background(), runner, opts)
	if err != nil {
		t.Fatalf("dry-run Setup failed: %v", err)
	}
	if runner.lastName != "" {
		t.Fatalf("expected runner not called during dry-run, got %q", runner.lastName)
	}
	if !res.DryRun || len(res.ManagedFiles) != 8 {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}

	opts.DryRun = false
	res, err = Setup(context.Background(), runner, opts)
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if runner.lastName != "ssh" {
		t.Fatalf("expected ssh invocation, got %q", runner.lastName)
	}
	joinedArgs := strings.Join(runner.lastArgs, " ")
	for _, want := range []string{"-p 2222", "-i /home/u/.ssh/id_ed25519", "root@2001:db8::1", "bash -s"} {
		if !strings.Contains(joinedArgs, want) {
			t.Errorf("ssh args missing %q: %s", want, joinedArgs)
		}
	}
	if !strings.Contains(runner.lastStdin, "write_file") || !strings.Contains(runner.lastStdin, "x86_64-unknown-linux-musl") || !strings.Contains(runner.lastStdin, "DPkg::Lock::Timeout=120") {
		t.Errorf("unexpected setup stdin payload")
	}
}

func TestDiffCleanAndDrifted(t *testing.T) {
	relayOpts := Options{
		RemoteHost: "vpn.example.org",
		RemotePort: 51820,
		Ports:      []int{51820, 443},
	}
	desired, err := RenderFiles(relayOpts)
	if err != nil {
		t.Fatal(err)
	}

	// Build a clean remote probe output matching all desired files.
	var cleanOut strings.Builder
	for _, f := range desired {
		fmt.Fprintf(&cleanOut, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	cleanOut.WriteString("REALM_VER:Realm 2.9.6\n")
	cleanOut.WriteString("SVC:realm.service:active\n")
	cleanOut.WriteString("SVC:nftables.service:active\n")
	cleanOut.WriteString("SVC:realm-ddns-watch.timer:active\n")
	cleanOut.WriteString("RESOLVED_V6:2001:db8::cafe\n")
	cleanOut.WriteString("UDP_LISTEN:0.0.0.0:51820\n")
	cleanOut.WriteString("UDP_LISTEN:0.0.0.0:443\n")

	runner := &fakeRunner{out: []byte(cleanOut.String())}
	res, err := Diff(context.Background(), runner, DiffOptions{
		Target: TargetOptions{SSHTarget: "root@2001:db8::1"},
		Relay:  relayOpts,
	})
	if err != nil {
		t.Fatalf("Diff clean failed: %v", err)
	}
	if res.HasDrift {
		t.Fatalf("expected no drift, got %+v", res)
	}
	if res.Live.RealmVersion != "Realm 2.9.6" || res.Live.ResolvedIPv6 != "2001:db8::cafe" {
		t.Fatalf("unexpected live status: %+v", res.Live)
	}

	// Now simulate one changed file and one missing file.
	var driftedOut strings.Builder
	for i, f := range desired {
		switch i {
		case 0:
			modified := strings.Replace(f.Content, "udp_timeout = 180", "udp_timeout = 30", 1)
			fmt.Fprintf(&driftedOut, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(modified)))
		case 1:
			fmt.Fprintf(&driftedOut, "FILE_MISSING:%s\n", f.Path)
		default:
			fmt.Fprintf(&driftedOut, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
		}
	}
	driftedOut.WriteString("REALM_VER:Realm 2.9.6\n")
	driftedOut.WriteString("SVC:realm.service:active\n")
	driftedOut.WriteString("SVC:realm-ddns-watch.timer:active\n")

	runner.out = []byte(driftedOut.String())
	res, err = Diff(context.Background(), runner, DiffOptions{
		Target: TargetOptions{SSHTarget: "root@2001:db8::1"},
		Relay:  relayOpts,
	})
	if err != nil {
		t.Fatalf("Diff drifted failed: %v", err)
	}
	if !res.HasDrift {
		t.Fatalf("expected drift to be detected")
	}
	if res.Files[0].Status != "changed" || !strings.Contains(res.Files[0].Diff, "-udp_timeout = 30") || !strings.Contains(res.Files[0].Diff, "+udp_timeout = 180") {
		t.Fatalf("unexpected diff for changed file: %+v", res.Files[0])
	}
	if res.Files[1].Status != "missing" || !strings.Contains(res.Files[1].Diff, "+[Unit]") {
		t.Fatalf("unexpected diff for missing file: %+v", res.Files[1])
	}

	// Inactive nftables.service must trigger drift when firewall is not skipped.
	nftInactive := strings.Replace(cleanOut.String(), "SVC:nftables.service:active", "SVC:nftables.service:inactive", 1)
	runner.out = []byte(nftInactive)
	res, err = Diff(context.Background(), runner, DiffOptions{
		Target: TargetOptions{SSHTarget: "root@2001:db8::1"},
		Relay:  relayOpts,
	})
	if err != nil || !res.HasDrift {
		t.Fatalf("expected drift when nftables.service is inactive: res=%+v err=%v", res, err)
	}
}

func TestParseUpCloudServerJSONWithSpinnerPrefix(t *testing.T) {
	raw := []byte("✓ Creating server awg-relay-sto 83 s\n" + `{
		"uuid": "00000000-0000-4000-8000-000000000001",
		"hostname": "awg-relay-sto",
		"zone": "se-sto1",
		"plan": "STARTER-1xCPU-1GB",
		"ip_addresses": [
			{"access": "public", "address": "198.51.100.57", "family": "IPv4"},
			{"access": "public", "address": "2001:db8:1::1", "family": "IPv6"}
		]
	}`)
	inst, err := parseUpCloudServerJSON(raw, CreateServerRequest{RelayName: "upcloud", OS: "Debian GNU/Linux 12 (Bookworm)"})
	if err != nil {
		t.Fatalf("parseUpCloudServerJSON failed: %v", err)
	}
	if inst.ServerID != "00000000-0000-4000-8000-000000000001" || inst.IPv4 != "198.51.100.57" || inst.IPv6 != "2001:db8:1::1" {
		t.Fatalf("unexpected instance: %+v", inst)
	}
	if got := inst.PreferredSSHTarget(); got != "root@2001:db8:1::1" {
		t.Fatalf("PreferredSSHTarget = %q", got)
	}
}

type fakeCloudProvider struct {
	nextInst   ManagedInstance
	createErr  error
	fwErr      error
	deleteErr  error
	fwDisabled []string
	deleted    []string
}

func (p *fakeCloudProvider) Name() string { return "upcloud" }
func (p *fakeCloudProvider) CreateServer(_ context.Context, _ sysutil.Runner, req CreateServerRequest) (ManagedInstance, error) {
	if p.createErr != nil {
		return ManagedInstance{}, p.createErr
	}
	inst := p.nextInst
	if inst.Name == "" {
		inst.Name = req.RelayName
	}
	if inst.Zone == "" {
		inst.Zone = req.Zone
	}
	return inst, nil
}
func (p *fakeCloudProvider) DisableFirewall(_ context.Context, _ sysutil.Runner, serverID string) error {
	p.fwDisabled = append(p.fwDisabled, serverID)
	return p.fwErr
}
func (p *fakeCloudProvider) DeleteServer(_ context.Context, _ sysutil.Runner, serverID string) error {
	p.deleted = append(p.deleted, serverID)
	return p.deleteErr
}

func cleanDiffOutputForTest(t *testing.T, opts Options) []byte {
	t.Helper()
	files, err := RenderFiles(opts)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range files {
		fmt.Fprintf(&b, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	b.WriteString("REALM_VER:Realm 2.9.6\n")
	b.WriteString("SVC:realm.service:active\n")
	b.WriteString("SVC:nftables.service:active\n")
	b.WriteString("SVC:realm-ddns-watch.timer:active\n")
	b.WriteString("RESOLVED_V6:2001:db8::cafe\n")
	return []byte(b.String())
}

func TestRotateCutoverRollbackAndDown(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "relays.json"))
	relayOpts := Options{
		RemoteHost: "myhost.duckdns.org",
		RemotePort: 51820,
		Ports:      []int{51820, 443},
	}
	rCfg := config.RelayConfig{
		Provider:     "upcloud",
		Zone:         "se-sto1",
		SSHPublicKey: "/tmp/id_ed25519.pub",
		SSHIdentity:  "/tmp/id_ed25519",
	}

	// Seed an old instance to verify cutover destroys it after verifying the new VM.
	if err := store.Update(func(s *RuntimeState) error {
		s.ActiveRelay = "upcloud"
		s.Instances["upcloud"] = ManagedInstance{
			Name:     "upcloud",
			Provider: "upcloud",
			ServerID: "old-uuid-1",
			Zone:     "se-sto1",
			IPv4:     "198.51.100.1",
			IPv6:     "2001:db8::old",
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	runner := &fakeRunner{out: cleanDiffOutputForTest(t, relayOpts)}
	prov := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "new-uuid-2",
			Zone:     "fi-hel1",
			IPv4:     "203.0.113.2",
			IPv6:     "2001:db8::new",
		},
	}

	res, err := Rotate(context.Background(), runner, RotateOptions{
		RelayName:       "upcloud",
		RelayCfg:        rCfg,
		RelayOpts:       relayOpts,
		StateStore:      store,
		Zone:            "fi-hel1",
		SSHWaitTimeout:  time.Second,
		SSHWaitInterval: time.Millisecond,
		Provider:        prov,
	})
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if !res.PreviousDeleted || res.ActiveEndpoint != "203.0.113.2" {
		t.Fatalf("unexpected Rotate result: %+v", res)
	}
	if len(prov.fwDisabled) != 1 || prov.fwDisabled[0] != "new-uuid-2" {
		t.Fatalf("expected firewall disabled on new-uuid-2, got %v", prov.fwDisabled)
	}
	if len(prov.deleted) != 1 || prov.deleted[0] != "old-uuid-1" {
		t.Fatalf("expected old-uuid-1 deleted after cutover, got %v", prov.deleted)
	}

	// Verify rollback deletes failed new VM and preserves working new-uuid-2.
	failProv := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "failed-uuid-3",
			IPv4:     "203.0.113.3",
			IPv6:     "2001:db8::fail",
		},
		fwErr: errors.New("TRIAL_FIREWALL"),
	}
	if _, err := Rotate(context.Background(), runner, RotateOptions{
		RelayName:  "upcloud",
		RelayCfg:   rCfg,
		RelayOpts:  relayOpts,
		StateStore: store,
		Provider:   failProv,
	}); err == nil {
		t.Fatalf("expected Rotate to fail when DisableFirewall fails")
	}
	if len(failProv.deleted) != 1 || failProv.deleted[0] != "failed-uuid-3" {
		t.Fatalf("expected failed-uuid-3 to be rolled back, got %v", failProv.deleted)
	}
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Instances["upcloud"].ServerID != "new-uuid-2" {
		t.Fatalf("rollback corrupted existing state: %+v", st)
	}

	// Down destroys new-uuid-2 and falls back active_relay to vps1.
	downProv := &fakeCloudProvider{}
	downRes, err := Down(context.Background(), runner, DownOptions{
		RelayName:     "upcloud",
		FallbackRelay: "vps1",
		StateStore:    store,
		Provider:      downProv,
	})
	if err != nil {
		t.Fatalf("Down failed: %v", err)
	}
	if !downRes.ActiveChanged || downRes.ActiveRelay != "vps1" || len(downProv.deleted) != 1 || downProv.deleted[0] != "new-uuid-2" {
		t.Fatalf("unexpected Down result: %+v deleted=%v", downRes, downProv.deleted)
	}
}

func TestAutoDefaultRelayAndSilentSkipWhenEmpty(t *testing.T) {
	// 1. Sole static relay alongside a cloud relay auto-defaults without relay_default.
	cfgOneStatic := &config.Config{
		DDNS: config.DDNSConfig{RelayDomains: []string{"myhost-relay"}},
		Relays: map[string]config.RelayConfig{
			"vps1":    {Endpoint: "203.0.113.10"},
			"upcloud": {Provider: "upcloud", Zone: "se-sto1"},
		},
	}
	if got := DefaultRelayName(cfgOneStatic); got != "vps1" {
		t.Fatalf("DefaultRelayName = %q, want vps1", got)
	}
	targets, err := ResolveDDNSTargets(cfgOneStatic, &RuntimeState{})
	if err != nil || len(targets) != 1 || targets[0].RelayName != "vps1" || targets[0].IPv4 != "203.0.113.10" {
		t.Fatalf("ResolveDDNSTargets sole static = (%+v, %v)", targets, err)
	}

	// 2. Only cloud relay (stopped) with no relay_default silently skips relay_domains (no error).
	cfgCloudOnly := &config.Config{
		DDNS: config.DDNSConfig{RelayDomains: []string{"myhost-relay"}},
		Relays: map[string]config.RelayConfig{
			"upcloud": {Provider: "upcloud", Zone: "se-sto1"},
		},
	}
	targets, err = ResolveDDNSTargets(cfgCloudOnly, &RuntimeState{})
	if err != nil || len(targets) != 0 {
		t.Fatalf("ResolveDDNSTargets cloud-only stopped = (%+v, %v), want empty nil err", targets, err)
	}

	// 3. Multiple static relays with no relay_default and empty state silently skips until chosen.
	cfgTwoStatic := &config.Config{
		DDNS: config.DDNSConfig{RelayDomains: []string{"myhost-relay"}},
		Relays: map[string]config.RelayConfig{
			"vps1": {Endpoint: "203.0.113.10"},
			"vps2": {Endpoint: "203.0.113.20"},
		},
	}
	targets, err = ResolveDDNSTargets(cfgTwoStatic, &RuntimeState{})
	if err != nil || len(targets) != 0 {
		t.Fatalf("ResolveDDNSTargets ambiguous static = (%+v, %v), want empty nil err", targets, err)
	}
}
