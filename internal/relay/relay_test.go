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
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820, 443},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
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

	// Literal IPv6 remote host must be bracketed in realm config and skip dig in ddns watcher.
	v6Files, err := RenderFiles(Options{
		RemoteHost:   "2001:db8::1",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	})
	if err != nil {
		t.Fatalf("RenderFiles IPv6 failed: %v", err)
	}
	if !strings.Contains(v6Files[0].Content, `remote = "[2001:db8::1]:51820"`) {
		t.Fatalf("expected bracketed IPv6 remote, got:\n%s", v6Files[0].Content)
	}
	if strings.Contains(v6Files[2].Content, "dig ") {
		t.Fatalf("literal IP remote should not run dig in ddns watcher:\n%s", v6Files[2].Content)
	}

	// IPv6-only listener -> IPv4-only remote.
	v6ToV4, err := RenderFiles(Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{443},
		ListenFamily: "ipv6",
		RemoteFamily: "ipv4",
	})
	if err != nil {
		t.Fatalf("RenderFiles v6->v4 failed: %v", err)
	}
	for _, want := range []string{`mode = "ipv4_only"`, `ipv6_only = true`, `listen = "[::]:443"`} {
		if !strings.Contains(v6ToV4[0].Content, want) {
			t.Errorf("v6->v4 realm config missing %q:\n%s", want, v6ToV4[0].Content)
		}
	}
	if !strings.Contains(v6ToV4[2].Content, `FAMILY="ipv4"`) {
		t.Errorf("v6->v4 ddns watcher missing FAMILY=\"ipv4\":\n%s", v6ToV4[2].Content)
	}

	// Dual-stack listener -> dual-stack remote.
	dualFiles, err := RenderFiles(Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "dual",
		RemoteFamily: "dual",
	})
	if err != nil {
		t.Fatalf("RenderFiles dual->dual failed: %v", err)
	}
	for _, want := range []string{`mode = "ipv4_and_ipv6"`, `ipv6_only = false`, `listen = "[::]:51820"`} {
		if !strings.Contains(dualFiles[0].Content, want) {
			t.Errorf("dual->dual realm config missing %q:\n%s", want, dualFiles[0].Content)
		}
	}

	// Omitting listen_family or remote_family defaults both to "ipv4".
	defFam, err := (Options{RemoteHost: "vpn.example.org", RemotePort: 51820}).Validate()
	if err != nil {
		t.Fatalf("expected omitted families to default cleanly: %v", err)
	}
	if defFam.ListenFamily != "ipv4" || defFam.RemoteFamily != "ipv4" {
		t.Fatalf("expected ipv4 defaults, got listen=%q remote=%q", defFam.ListenFamily, defFam.RemoteFamily)
	}
	// Literal-IP remote host mismatching RemoteFamily must fail validation.
	if _, err := (Options{RemoteHost: "198.51.100.1", RemotePort: 51820, ListenFamily: "ipv4", RemoteFamily: "ipv6"}).Validate(); err == nil || !strings.Contains(err.Error(), "is an IPv4 address") {
		t.Fatalf("expected IPv4/ipv6 remote_family mismatch error, got %v", err)
	}
	if _, err := (Options{RemoteHost: "2001:db8::1", RemotePort: 51820, ListenFamily: "ipv4", RemoteFamily: "ipv4"}).Validate(); err == nil || !strings.Contains(err.Error(), "is an IPv6 address") {
		t.Fatalf("expected IPv6/ipv4 remote_family mismatch error, got %v", err)
	}
	// Dual RemoteFamily accepts either literal IPv4 or literal IPv6.
	if _, err := (Options{RemoteHost: "198.51.100.1", RemotePort: 51820, ListenFamily: "dual", RemoteFamily: "dual"}).Validate(); err != nil {
		t.Fatalf("dual remote_family with literal IPv4 failed: %v", err)
	}
	if _, err := (Options{RemoteHost: "2001:db8::1", RemotePort: 51820, ListenFamily: "dual", RemoteFamily: "dual"}).Validate(); err != nil {
		t.Fatalf("dual remote_family with literal IPv6 failed: %v", err)
	}

	// Skipping firewall & ssh hardening omits those two files.
	reduced, err := RenderFiles(Options{
		RemoteHost:       "vpn.example.org",
		RemotePort:       51820,
		ListenFamily:     "ipv4",
		RemoteFamily:     "ipv6",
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
			RemoteHost:   "vpn.example.org",
			RemotePort:   51820,
			Ports:        []int{51820, 443},
			ListenFamily: "ipv4",
			RemoteFamily: "ipv6",
			SSHPort:      2222,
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
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820, 443},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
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
	cleanOut.WriteString("RESOLVED_REMOTE:2001:db8::cafe\n")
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
	if res.Live.RealmVersion != "Realm 2.9.6" || res.Live.ResolvedRemote != "2001:db8::cafe" {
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
	b.WriteString("RESOLVED_REMOTE:2001:db8::cafe\n")
	return []byte(b.String())
}

func TestRotateCutoverRollbackAndDown(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "relays.json"))
	relayOpts := Options{
		RemoteHost:   "myhost.duckdns.org",
		RemotePort:   51820,
		Ports:        []int{51820, 443},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	}
	rCfg := config.RelayConfig{
		Provider:     "upcloud",
		Zone:         "se-sto1",
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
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
			"vps1":    {Endpoint: "203.0.113.10", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
			"upcloud": {Provider: "upcloud", Zone: "se-sto1", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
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
			"upcloud": {Provider: "upcloud", Zone: "se-sto1", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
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
			"vps1": {Endpoint: "203.0.113.10", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
			"vps2": {Endpoint: "203.0.113.20", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
		},
	}
	targets, err = ResolveDDNSTargets(cfgTwoStatic, &RuntimeState{})
	if err != nil || len(targets) != 0 {
		t.Fatalf("ResolveDDNSTargets ambiguous static = (%+v, %v), want empty nil err", targets, err)
	}

	// 4. IPv6-only and dual-stack relay DDNS resolution.
	cfgFamilies := &config.Config{
		DDNS: config.DDNSConfig{RelayDomains: []string{"myhost-relay"}, RelayDefault: "dual1"},
		Relays: map[string]config.RelayConfig{
			"dual1": {
				Endpoint:     "203.0.113.10",
				EndpointIPv6: "2001:db8::10",
				ListenFamily: "dual",
				RemoteFamily: "ipv6",
			},
			"v6only": {
				Endpoint:     "2001:db8::60",
				ListenFamily: "ipv6",
				RemoteFamily: "ipv4",
				DDNSDomains:  []string{"myhost-v6"},
			},
		},
	}
	targets, err = ResolveDDNSTargets(cfgFamilies, &RuntimeState{})
	if err != nil || len(targets) != 2 {
		t.Fatalf("ResolveDDNSTargets families = (%+v, %v), want 2 targets", targets, err)
	}
	if targets[0].IPv4 != "203.0.113.10" || targets[0].IPv6 != "2001:db8::10" {
		t.Fatalf("dual target = %+v", targets[0])
	}
	if targets[1].IPv4 != "" || targets[1].IPv6 != "2001:db8::60" {
		t.Fatalf("v6only target = %+v", targets[1])
	}

	// 5. Running cloud relay missing the IP required by its listen_family must error (not silently skip).
	cfgCloudV4 := &config.Config{
		DDNS: config.DDNSConfig{RelayDomains: []string{"myhost-relay"}},
		Relays: map[string]config.RelayConfig{
			"upcloud": {Provider: "upcloud", Zone: "se-sto1", ListenFamily: "ipv4", RemoteFamily: "ipv6"},
		},
	}
	stRunningV6Only := &RuntimeState{
		ActiveRelay: "upcloud",
		Instances: map[string]ManagedInstance{
			"upcloud": {Name: "upcloud", Provider: "upcloud", ServerID: "u1", IPv6: "2001:db8::1"},
		},
	}
	if _, err := ResolveDDNSTargets(cfgCloudV4, stRunningV6Only); err == nil || !strings.Contains(err.Error(), "running but has no ipv4 address") {
		t.Fatalf("expected error for running cloud relay missing ipv4 on relay_domains, got %v", err)
	}

	cfgCloudPerRelay := &config.Config{
		Relays: map[string]config.RelayConfig{
			"upcloud": {Provider: "upcloud", Zone: "se-sto1", ListenFamily: "ipv6", RemoteFamily: "ipv4", DDNSDomains: []string{"myhost-uc"}},
		},
	}
	stRunningV4Only := &RuntimeState{
		Instances: map[string]ManagedInstance{
			"upcloud": {Name: "upcloud", Provider: "upcloud", ServerID: "u2", IPv4: "203.0.113.5"},
		},
	}
	if _, err := ResolveDDNSTargets(cfgCloudPerRelay, stRunningV4Only); err == nil || !strings.Contains(err.Error(), "running but has no ipv6 address") {
		t.Fatalf("expected error for running cloud relay missing ipv6 on per-relay ddns_domains, got %v", err)
	}
	// Stopped cloud relay with per-relay ddns_domains still silently skips.
	if got, err := ResolveDDNSTargets(cfgCloudPerRelay, &RuntimeState{}); err != nil || len(got) != 0 {
		t.Fatalf("expected stopped cloud relay to silently skip, got (%+v, %v)", got, err)
	}
}

func TestDiffDualResolvedRemoteAndSetupSkipFirewall(t *testing.T) {
	dualOpts := Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "dual",
		RemoteFamily: "dual",
	}
	files, err := RenderFiles(dualOpts)
	if err != nil {
		t.Fatalf("RenderFiles dual failed: %v", err)
	}
	var watchScript string
	for _, f := range files {
		if f.Path == "/usr/local/sbin/realm-ddns-watch.sh" {
			watchScript = f.Content
			break
		}
	}
	for _, want := range []string{`FAMILY="dual"`, `V6=$(resolve_record AAAA`, `V4=$(resolve_record A`, `CURRENT="${V6}|${V4}"`} {
		if !strings.Contains(watchScript, want) {
			t.Errorf("dual ddns watch script missing %q:\n%s", want, watchScript)
		}
	}

	var out strings.Builder
	for _, f := range files {
		fmt.Fprintf(&out, "FILE_OK:%s:%s\n", f.Path, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}
	out.WriteString("REALM_VER:Realm 2.9.6\n")
	out.WriteString("SVC:realm.service:active\n")
	out.WriteString("SVC:nftables.service:active\n")
	out.WriteString("SVC:realm-ddns-watch.timer:active\n")
	out.WriteString("RESOLVED_REMOTE:2001:db8::1|198.51.100.1\n")

	runner := &fakeRunner{out: []byte(out.String())}
	res, err := Diff(context.Background(), runner, DiffOptions{
		Target: TargetOptions{SSHTarget: "root@2001:db8::10"},
		Relay:  dualOpts,
	})
	if err != nil {
		t.Fatalf("Diff dual failed: %v", err)
	}
	if res.HasDrift || res.Live.ResolvedRemote != "2001:db8::1|198.51.100.1" {
		t.Fatalf("unexpected dual diff result: hasDrift=%v live=%+v", res.HasDrift, res.Live)
	}

	// BuildSetupPayload omits nftables.service from systemctl is-active when SkipFirewall is true.
	payloadNoFW, _, err := BuildSetupPayload(Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		ListenFamily: "dual",
		RemoteFamily: "dual",
		SkipFirewall: true,
	})
	if err != nil {
		t.Fatalf("BuildSetupPayload SkipFirewall failed: %v", err)
	}
	if strings.Contains(payloadNoFW, "nftables.service") {
		t.Fatalf("BuildSetupPayload with SkipFirewall should not reference nftables.service:\n%s", payloadNoFW)
	}
	payloadWithFW, _, err := BuildSetupPayload(dualOpts)
	if err != nil {
		t.Fatalf("BuildSetupPayload with firewall failed: %v", err)
	}
	if !strings.Contains(payloadWithFW, "systemctl is-active realm.service nftables.service realm-ddns-watch.timer") {
		t.Fatalf("BuildSetupPayload without SkipFirewall missing nftables.service check")
	}
}

func TestEffectiveEndpointAndSSHTargetFamilies(t *testing.T) {
	cfg := &config.Config{
		Relays: map[string]config.RelayConfig{
			"v6both": {
				Endpoint:     "203.0.113.10",
				EndpointIPv6: "2001:db8::10",
				ListenFamily: "ipv6",
				RemoteFamily: "ipv4",
			},
			"v6only": {
				EndpointIPv6: "2001:db8::99",
				ListenFamily: "ipv6",
				RemoteFamily: "ipv4",
			},
			"dual1": {
				Endpoint:     "203.0.113.20",
				EndpointIPv6: "2001:db8::20",
				ListenFamily: "dual",
				RemoteFamily: "ipv6",
				SSH:          "ops@2001:db8::20",
			},
			"cloudv6": {
				Provider:     "upcloud",
				ListenFamily: "ipv6",
				RemoteFamily: "ipv6",
			},
			"clouddual": {
				Provider:     "upcloud",
				ListenFamily: "dual",
				RemoteFamily: "dual",
			},
		},
	}
	st := &RuntimeState{
		Instances: map[string]ManagedInstance{
			"cloudv6": {
				Name:     "cloudv6",
				Provider: "upcloud",
				ServerID: "id-v6",
				IPv4:     "198.51.100.10",
				IPv6:     "2001:db8::100",
			},
			"clouddual": {
				Name:     "clouddual",
				Provider: "upcloud",
				ServerID: "id-dual",
				IPv4:     "198.51.100.20",
				IPv6:     "2001:db8::200",
			},
		},
	}

	if got := EffectiveEndpoint(cfg, st, "v6both"); got != "2001:db8::10" {
		t.Errorf("EffectiveEndpoint(v6both) = %q, want 2001:db8::10", got)
	}
	if got := EffectiveSSHTarget(cfg, st, "v6both"); got != "root@203.0.113.10" {
		t.Errorf("EffectiveSSHTarget(v6both) = %q, want root@203.0.113.10", got)
	}
	if got := EffectiveEndpoint(cfg, st, "v6only"); got != "2001:db8::99" {
		t.Errorf("EffectiveEndpoint(v6only) = %q, want 2001:db8::99", got)
	}
	if got := EffectiveSSHTarget(cfg, st, "v6only"); got != "root@2001:db8::99" {
		t.Errorf("EffectiveSSHTarget(v6only) = %q, want root@2001:db8::99", got)
	}
	if got := EffectiveEndpoint(cfg, st, "dual1"); got != "203.0.113.20" {
		t.Errorf("EffectiveEndpoint(dual1) = %q, want 203.0.113.20", got)
	}
	if got := EffectiveSSHTarget(cfg, st, "dual1"); got != "ops@2001:db8::20" {
		t.Errorf("EffectiveSSHTarget(dual1) = %q, want ops@2001:db8::20", got)
	}
	if got := EffectiveEndpoint(cfg, st, "cloudv6"); got != "2001:db8::100" {
		t.Errorf("EffectiveEndpoint(cloudv6) = %q, want 2001:db8::100", got)
	}
	if got := EffectiveSSHTarget(cfg, st, "cloudv6"); got != "root@2001:db8::100" {
		t.Errorf("EffectiveSSHTarget(cloudv6) = %q, want root@2001:db8::100", got)
	}
	if got := EffectiveEndpoint(cfg, st, "clouddual"); got != "198.51.100.20" {
		t.Errorf("EffectiveEndpoint(clouddual) = %q, want 198.51.100.20", got)
	}
	if got := EffectiveSSHTarget(cfg, st, "clouddual"); got != "root@2001:db8::200" {
		t.Errorf("EffectiveSSHTarget(clouddual) = %q, want root@2001:db8::200", got)
	}
}

func TestRotateStaticAndIPv6DualAndMissingFamilyRollback(t *testing.T) {
	store := NewStateStore(filepath.Join(t.TempDir(), "relays.json"))

	// 1. Static relay rotation respects validatedRelay.ListenFamily override (dry-run and live).
	staticCfg := config.RelayConfig{
		Endpoint:     "203.0.113.10",
		EndpointIPv6: "2001:db8::10",
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	}
	staticDry, err := Rotate(context.Background(), &fakeRunner{}, RotateOptions{
		RelayName: "vps1",
		RelayCfg:  staticCfg,
		RelayOpts: Options{
			RemoteHost:   "vpn.example.org",
			RemotePort:   51820,
			ListenFamily: "ipv6", // override
			RemoteFamily: "ipv6",
		},
		StateStore: store,
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("static dry-run Rotate failed: %v", err)
	}
	if staticDry.ActiveEndpoint != "2001:db8::10" {
		t.Fatalf("static dry-run with ipv6 override ActiveEndpoint = %q, want 2001:db8::10", staticDry.ActiveEndpoint)
	}

	staticLive, err := Rotate(context.Background(), &fakeRunner{}, RotateOptions{
		RelayName: "vps1",
		RelayCfg:  staticCfg,
		RelayOpts: Options{
			RemoteHost:   "vpn.example.org",
			RemotePort:   51820,
			ListenFamily: "ipv4",
			RemoteFamily: "ipv6",
		},
		StateStore: store,
	})
	if err != nil {
		t.Fatalf("static live Rotate failed: %v", err)
	}
	if staticLive.ActiveEndpoint != "203.0.113.10" {
		t.Fatalf("static live ActiveEndpoint = %q, want 203.0.113.10", staticLive.ActiveEndpoint)
	}
	st, err := store.Load()
	if err != nil || st.ActiveRelay != "vps1" {
		t.Fatalf("static Rotate did not persist active_relay: st=%+v err=%v", st, err)
	}

	// 2. Cloud IPv6-only rotation + dry-run step formatting.
	v6Opts := Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "ipv6",
		RemoteFamily: "ipv4",
	}
	cloudCfg := config.RelayConfig{
		Provider:     "upcloud",
		Zone:         "se-sto1",
		ListenFamily: "ipv6",
		RemoteFamily: "ipv4",
		SSHPublicKey: "/tmp/id_ed25519.pub",
		SSHIdentity:  "/tmp/id_ed25519",
	}
	dryRes, err := Rotate(context.Background(), &fakeRunner{}, RotateOptions{
		RelayName:  "ucv6",
		RelayCfg:   cloudCfg,
		RelayOpts:  v6Opts,
		StateStore: store,
		DryRun:     true,
		Provider:   &fakeCloudProvider{},
	})
	if err != nil {
		t.Fatalf("cloud v6 dry-run failed: %v", err)
	}
	joinedDry := strings.Join(dryRes.PlannedSteps, "\n")
	if !strings.Contains(joinedDry, "root@<NEW_IP>") || !strings.Contains(joinedDry, "family=v6->v4") {
		t.Fatalf("unexpected cloud dry-run steps:\n%s", joinedDry)
	}

	runnerV6 := &fakeRunner{out: cleanDiffOutputForTest(t, v6Opts)}
	provV6 := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "v6-uuid-1",
			Zone:     "se-sto1",
			IPv6:     "2001:db8::66",
		},
	}
	v6Res, err := Rotate(context.Background(), runnerV6, RotateOptions{
		RelayName:       "ucv6",
		RelayCfg:        cloudCfg,
		RelayOpts:       v6Opts,
		StateStore:      store,
		SSHWaitTimeout:  time.Second,
		SSHWaitInterval: time.Millisecond,
		Provider:        provV6,
	})
	if err != nil {
		t.Fatalf("cloud v6 Rotate failed: %v", err)
	}
	if v6Res.ActiveEndpoint != "2001:db8::66" {
		t.Fatalf("cloud v6 ActiveEndpoint = %q, want 2001:db8::66", v6Res.ActiveEndpoint)
	}

	// 3. Cloud dual-stack rotation succeeds and replaces previous IPv6-only VM.
	dualOpts := Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "dual",
		RemoteFamily: "dual",
	}
	runnerDual := &fakeRunner{out: cleanDiffOutputForTest(t, dualOpts)}
	provDual := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "dual-uuid-2",
			Zone:     "fi-hel1",
			IPv4:     "198.51.100.40",
			IPv6:     "2001:db8::40",
		},
	}
	dualRes, err := Rotate(context.Background(), runnerDual, RotateOptions{
		RelayName:       "ucv6",
		RelayCfg:        cloudCfg,
		RelayOpts:       dualOpts,
		StateStore:      store,
		SSHWaitTimeout:  time.Second,
		SSHWaitInterval: time.Millisecond,
		Provider:        provDual,
	})
	if err != nil {
		t.Fatalf("cloud dual Rotate failed: %v", err)
	}
	if dualRes.ActiveEndpoint != "198.51.100.40" || !dualRes.PreviousDeleted {
		t.Fatalf("unexpected cloud dual Rotate result: %+v", dualRes)
	}
	if len(provDual.deleted) != 1 || provDual.deleted[0] != "v6-uuid-1" {
		t.Fatalf("expected previous v6-uuid-1 deleted, got %v", provDual.deleted)
	}

	// 4. Created VM missing IPv4 when listen_family="ipv4" must fail and roll back (not fall back to IPv6).
	v4Opts := Options{
		RemoteHost:   "vpn.example.org",
		RemotePort:   51820,
		Ports:        []int{51820},
		ListenFamily: "ipv4",
		RemoteFamily: "ipv6",
	}
	provMissingV4 := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "bad-no-v4",
			Zone:     "se-sto1",
			IPv6:     "2001:db8::bad",
		},
	}
	if _, err := Rotate(context.Background(), &fakeRunner{out: cleanDiffOutputForTest(t, v4Opts)}, RotateOptions{
		RelayName:  "ucv6",
		RelayCfg:   cloudCfg,
		RelayOpts:  v4Opts,
		StateStore: store,
		Provider:   provMissingV4,
	}); err == nil || !strings.Contains(err.Error(), "no public IPv4") {
		t.Fatalf("expected failure when created VM lacks IPv4, got %v", err)
	}
	if len(provMissingV4.deleted) != 1 || provMissingV4.deleted[0] != "bad-no-v4" {
		t.Fatalf("expected bad-no-v4 rolled back, got %v", provMissingV4.deleted)
	}
	st, err = store.Load()
	if err != nil || st.Instances["ucv6"].ServerID != "dual-uuid-2" {
		t.Fatalf("failed VM corrupted existing state: %+v err=%v", st, err)
	}

	// 5. Created VM missing IPv6 when listen_family="ipv6" must fail and roll back.
	provMissingV6 := &fakeCloudProvider{
		nextInst: ManagedInstance{
			Provider: "upcloud",
			ServerID: "bad-no-v6",
			Zone:     "se-sto1",
			IPv4:     "198.51.100.99",
		},
	}
	if _, err := Rotate(context.Background(), runnerV6, RotateOptions{
		RelayName:  "ucv6",
		RelayCfg:   cloudCfg,
		RelayOpts:  v6Opts,
		StateStore: store,
		Provider:   provMissingV6,
	}); err == nil || !strings.Contains(err.Error(), "no public IPv6") {
		t.Fatalf("expected failure when created VM lacks IPv6, got %v", err)
	}
	if len(provMissingV6.deleted) != 1 || provMissingV6.deleted[0] != "bad-no-v6" {
		t.Fatalf("expected bad-no-v6 rolled back, got %v", provMissingV6.deleted)
	}
}

func TestPreferredSSHTargetForFamilyAndPersistedListenFamily(t *testing.T) {
	inst := ManagedInstance{
		Name:         "upcloud",
		Provider:     "upcloud",
		ServerID:     "dual-ssh-1",
		IPv4:         "198.51.100.10",
		IPv6:         "2001:db8::10",
		ListenFamily: "ipv6",
	}
	if got := inst.PreferredSSHTargetForFamily("ipv4"); got != "root@198.51.100.10" {
		t.Fatalf("PreferredSSHTargetForFamily(ipv4) = %q, want root@198.51.100.10", got)
	}
	if got := inst.PreferredSSHTargetForFamily("ipv6"); got != "root@2001:db8::10" {
		t.Fatalf("PreferredSSHTargetForFamily(ipv6) = %q, want root@2001:db8::10", got)
	}
	if got := inst.PreferredSSHTargetForFamily("dual"); got != "root@2001:db8::10" {
		t.Fatalf("PreferredSSHTargetForFamily(dual) = %q, want root@2001:db8::10", got)
	}

	// Persisted ManagedInstance.ListenFamily overrides config.toml for EffectiveDDNSAddrs & EffectiveEndpoint.
	cfg := &config.Config{
		Server: config.ServerConfig{Endpoint: "vpn.example.org", EndpointFamily: "ipv4", ListenPort: 51820},
		Relays: map[string]config.RelayConfig{
			"upcloud": {Provider: "upcloud", ListenFamily: "ipv4"},
		},
	}
	st := &RuntimeState{
		ActiveRelay: "upcloud",
		Instances:   map[string]ManagedInstance{"upcloud": inst},
	}
	v4, v6, ok := EffectiveDDNSAddrs(cfg, st, "upcloud")
	if !ok || v4 != "" || v6 != "2001:db8::10" {
		t.Fatalf("EffectiveDDNSAddrs with persisted listen_family=ipv6 = (%q, %q, %v)", v4, v6, ok)
	}
	if ep := EffectiveEndpoint(cfg, st, "upcloud"); ep != "2001:db8::10" {
		t.Fatalf("EffectiveEndpoint with persisted listen_family=ipv6 = %q, want 2001:db8::10", ep)
	}
	if sshTarget := EffectiveSSHTarget(cfg, st, "upcloud"); sshTarget != "root@198.51.100.10" {
		t.Fatalf("EffectiveSSHTarget with endpoint_family=ipv4 = %q, want root@198.51.100.10", sshTarget)
	}
}
