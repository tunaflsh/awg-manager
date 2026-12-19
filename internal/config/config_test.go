package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidMinimalAndTemplate(t *testing.T) {
	tmpl := RenderTemplate(TemplateOptions{
		Endpoint: "vpn.example.org",
		Seed:     "0123456789abcdef0123456789abcdef",
	})
	cfg, err := Parse([]byte(tmpl))
	if err != nil {
		t.Fatalf("Parse(RenderTemplate) failed: %v", err)
	}
	if cfg.Server.Interface != "awg0" || cfg.Server.ListenPort != 51820 {
		t.Fatalf("unexpected defaults: %+v", cfg.Server)
	}
	if !cfg.ClientDefaults.UsePSK() {
		t.Fatalf("expected UsePSK default true")
	}
}

func TestParseValidationErrors(t *testing.T) {
	base := `
[server]
endpoint = "vpn.example.org"
[obfuscation]
seed = "deadbeef"
`
	cases := []struct {
		name    string
		toml    string
		wantSub string
	}{
		{
			name:    "unknown key",
			toml:    "[server]\nendpoint = \"vpn.example.org\"\nlistenport = 1234\n[obfuscation]\nseed = \"deadbeef\"\n",
			wantSub: "unknown config key",
		},
		{
			name:    "endpoint with port",
			toml:    "[server]\nendpoint = \"vpn.example.org:51820\"\n[obfuscation]\nseed = \"abc\"\n",
			wantSub: "without port",
		},
		{
			name:    "server bracketed ipv6",
			toml:    "[server]\nendpoint = \"[2001:db8::1]\"\n[obfuscation]\nseed = \"abc\"\n",
			wantSub: "without brackets",
		},
		{
			name:    "invalid subnet prefix",
			toml:    "[server]\nendpoint = \"vpn.example.org\"\nsubnet = \"10.0.0.0/31\"\n[obfuscation]\nseed = \"deadbeef\"\n",
			wantSub: "between /8 and /30",
		},
		{
			name:    "jmin >= jmax",
			toml:    "[server]\nendpoint = \"vpn.example.org\"\n[obfuscation]\nseed = \"deadbeef\"\njmin = 100\njmax = 100\n",
			wantSub: "strictly less",
		},
		{
			name:    "s1 + 56 == s2 collision",
			toml:    "[server]\nendpoint = \"vpn.example.org\"\n[obfuscation]\nseed = \"deadbeef\"\ns1 = 20\ns2 = 76\n",
			wantSub: "handshake size collision",
		},
		{
			name: "ddns multiple token sources",
			toml: base + `
[ddns]
enabled = true
domains = ["example"]
[ddns.token]
credential = "awg-manager.ddns-token"
env = "DUCKDNS_TOKEN"
`,
			wantSub: "exactly one",
		},
		{
			name: "ddns credential with path separator",
			toml: base + `
[ddns]
enabled = true
domains = ["example"]
[ddns.token]
credential = "../secret"
`,
			wantSub: "plain credential name",
		},
		{
			name: "ipv6 token bad syntax",
			toml: base + `
[host.ipv6_token]
enabled = true
interface = "eth0"
token = "not-an-ipv6"
`,
			wantSub: "not a valid IPv6",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.toml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestExamplesConfigValid(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "examples", "config.toml")); err != nil {
		t.Fatalf("examples/config.toml failed validation: %v", err)
	}
}

func TestParseValidDDNSAndIPv6Token(t *testing.T) {
	raw := `
[server]
endpoint = "2001:db8::1"
endpoint_family = "dual"
subnet = "10.20.0.0/24"
listen_port = 51999

[obfuscation]
seed = "abcdef"

[ddns]
enabled = true
domains = ["host1", "host2"]
[ddns.token]
credential = "awg-manager.ddns-token"

[host.ipv6_token]
enabled = true
interface = "eth0"
token = "1234:5678:9abc:def0"
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := cfg.Host.IPv6Token.NormalizedToken(); got != "::1234:5678:9abc:def0" {
		t.Fatalf("NormalizedToken = %q, want ::1234:5678:9abc:def0", got)
	}
}

func TestResolvePathPrecedence(t *testing.T) {
	tmp := t.TempDir()
	xdgCfg := filepath.Join(tmp, "awg-manager", "config.toml")
	if err := os.MkdirAll(filepath.Dir(xdgCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xdgCfg, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AWG_MANAGER_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", tmp)

	if got, err := ResolvePath("/custom/config.toml"); err != nil || got != "/custom/config.toml" {
		t.Fatalf("explicit ResolvePath = (%q, %v)", got, err)
	}

	t.Setenv("AWG_MANAGER_CONFIG", "/env/config.toml")
	if got, err := ResolvePath(""); err != nil || got != "/env/config.toml" {
		t.Fatalf("env ResolvePath = (%q, %v)", got, err)
	}

	// $XDG_CONFIG_HOME / ~/.config must be ignored even when present.
	t.Setenv("AWG_MANAGER_CONFIG", "")
	if got, err := ResolvePath(""); err == nil && got == xdgCfg {
		t.Fatalf("ResolvePath must ignore user XDG config %s, got %q", xdgCfg, got)
	}

	// ResolveRelayStatePath ignores XDG_STATE_HOME and SUDO_USER, always using <state_dir>/relays.json unless overridden.
	t.Setenv("AWG_MANAGER_RELAY_STATE", "")
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("SUDO_USER", "someuser")
	cfg := Default()
	cfg.Server.StateDir = "/var/lib/awg-manager"
	if got := cfg.ResolveRelayStatePath(); got != "/var/lib/awg-manager/relays.json" {
		t.Fatalf("ResolveRelayStatePath = %q, want /var/lib/awg-manager/relays.json", got)
	}
	cfg.Server.RelayStateFile = "/run/awg/custom-relays.json"
	if got := cfg.ResolveRelayStatePath(); got != "/run/awg/custom-relays.json" {
		t.Fatalf("ResolveRelayStatePath explicit = %q", got)
	}
	t.Setenv(EnvRelayStatePath, "/tmp/env-relays.json")
	if got := cfg.ResolveRelayStatePath(); got != "/tmp/env-relays.json" {
		t.Fatalf("ResolveRelayStatePath env = %q", got)
	}
}

func TestParseRelaysAndValidation(t *testing.T) {
	raw := `
[server]
endpoint = "vpn.example.org"
endpoint_family = "ipv6"
listen_port = 51820

[obfuscation]
seed = "abcdef"

[relays.vps1]
endpoint = "203.0.113.10"
ports = [51820, 443]
listen_family = "ipv4"
remote_family = "ipv6"
ssh = "root@2001:db8::10"
ssh_port = 22
udp_timeout = 180

[relays.backup]
endpoint = "relay2.example.org"
listen_family = "ipv4"
remote_family = "ipv6"
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	names := cfg.RelayNames()
	if len(names) != 2 || names[0] != "backup" || names[1] != "vps1" {
		t.Fatalf("unexpected relay names: %v", names)
	}
	ep, err := cfg.ResolveRelayEndpoint("vps1", 0)
	if err != nil || ep != "203.0.113.10:51820" {
		t.Fatalf("ResolveRelayEndpoint default = (%q, %v)", ep, err)
	}
	ep, err = cfg.ResolveRelayEndpoint("vps1", 443)
	if err != nil || ep != "203.0.113.10:443" {
		t.Fatalf("ResolveRelayEndpoint override = (%q, %v)", ep, err)
	}
	ep, err = cfg.ResolveRelayEndpoint("backup", 0)
	if err != nil || ep != "relay2.example.org:51820" {
		t.Fatalf("ResolveRelayEndpoint fallback port = (%q, %v)", ep, err)
	}
	if _, err := cfg.ResolveRelayEndpoint("nope", 0); err == nil {
		t.Fatalf("expected error for unknown relay")
	}

	badCases := []struct {
		name    string
		snippet string
		want    string
	}{
		{"missing endpoint", "[relays.r1]\nports = [443]\n", "endpoint is required"},
		{"endpoint with port", "[relays.r1]\nendpoint = \"203.0.113.4:443\"\n", "without port"},
		{"duplicate port", "[relays.r1]\nendpoint = \"203.0.113.4\"\nports = [443, 443]\n", "duplicate port"},
		{"bad udp timeout", "[relays.r1]\nendpoint = \"203.0.113.4\"\nudp_timeout = 5\n", "between 10 and 86400"},
		{"unsupported provider", "[relays.r1]\nprovider = \"bogus\"\n", "unsupported"},
		{"reserved relay name active", "[relays.active]\nendpoint = \"203.0.113.4\"\n", "reserved name"},
		{"reserved relay name ddns", "[relays.ddns]\nendpoint = \"203.0.113.4\"\n", "reserved name"},
		{"bad listen_family", "[relays.r1]\nendpoint = \"203.0.113.4\"\nlisten_family = \"ipv5\"\n", "listen_family"},
		{"bad remote_family", "[relays.r1]\nendpoint = \"203.0.113.4\"\nremote_family = \"ipv5\"\n", "remote_family"},
		{"bad endpoint_ipv6", "[relays.r1]\nendpoint = \"203.0.113.4\"\nendpoint_ipv6 = \"203.0.113.5\"\nlisten_family = \"dual\"\n", "endpoint_ipv6"},
		{"relay bracketed ipv6", "[relays.r1]\nendpoint = \"[2001:db8::4]\"\nlisten_family = \"ipv6\"\n", "without brackets"},
		{"ipv4 listen_family with ipv6 endpoint", "[relays.r1]\nendpoint = \"2001:db8::4\"\nlisten_family = \"ipv4\"\n", "is an IPv6 address"},
		{"ipv4 listen_family with only endpoint_ipv6", "[relays.r1]\nendpoint_ipv6 = \"2001:db8::4\"\nlisten_family = \"ipv4\"\n", "only endpoint_ipv6"},
		{"ipv6 listen_family with ipv4 endpoint only", "[relays.r1]\nendpoint = \"203.0.113.4\"\nlisten_family = \"ipv6\"\n", "is an IPv4 address"},
		{"incompatible remote_family vs server.endpoint_family", "[relays.r1]\nendpoint = \"203.0.113.4\"\nremote_family = \"ipv6\"\n", "incompatible with server.endpoint_family"},
		{"removed ddns.ip_family rejected", "[ddns]\nip_family = \"ipv6\"\n", "unknown config key"},
		{"unknown relay_default", "[ddns]\nrelay_default = \"missing\"\n", "does not match"},
		{"duplicate h overrides", "h1 = 100\nh2 = 100\n", "duplicates"},
	}
	base := "[server]\nendpoint = \"vpn.example.org\"\n[obfuscation]\nseed = \"deadbeef\"\n"
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(base + tc.snippet)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseCloudRelayAndRelayDDNS(t *testing.T) {
	raw := `
[server]
endpoint = "myhost.duckdns.org"
endpoint_family = "ipv6"
listen_port = 51820

[obfuscation]
seed = "abcdef"

[ddns]
enabled = true
domains = ["myhost"]
relay_domains = ["myhost-relay"]
relay_default = "vps1"
[ddns.token]
env = "DUCKDNS_TOKEN"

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
ssh_identity = "/home/user/.ssh/id_ed25519"
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	uc := cfg.Relays["upcloud"]
	if uc.EffectivePlan() != "STARTER-1xCPU-1GB" {
		t.Fatalf("EffectivePlan = %q", uc.EffectivePlan())
	}
	if uc.EffectiveOS() != "Debian GNU/Linux 12 (Bookworm)" {
		t.Fatalf("EffectiveOS = %q", uc.EffectiveOS())
	}
	if !uc.ShouldDisableProviderFirewall() {
		t.Fatalf("expected ShouldDisableProviderFirewall default true")
	}
	if uc.EffectiveSSHPublicKey() != "/home/user/.ssh/id_ed25519.pub" {
		t.Fatalf("EffectiveSSHPublicKey = %q", uc.EffectiveSSHPublicKey())
	}
	t.Setenv(EnvRelayStatePath, "/tmp/custom-relays.json")
	if got := cfg.ResolveRelayStatePath(); got != "/tmp/custom-relays.json" {
		t.Fatalf("ResolveRelayStatePath = %q", got)
	}

	// Verify IPv6-only and dual-stack relay family configs and literal-IP mismatch rejection.
	v6Relay := `
[server]
endpoint = "198.51.100.1"
[obfuscation]
seed = "abcdef"
[relays.v6in]
endpoint_ipv6 = "2001:db8::99"
listen_family = "ipv6"
remote_family = "ipv4"
`
	cfgV6, err := Parse([]byte(v6Relay))
	if err != nil {
		t.Fatalf("v6->v4 relay config failed: %v", err)
	}
	if ep, err := cfgV6.ResolveRelayEndpoint("v6in", 0); err != nil || ep != "[2001:db8::99]:51820" {
		t.Fatalf("ResolveRelayEndpoint v6in = (%q, %v)", ep, err)
	}
	mismatch := `
[server]
endpoint = "198.51.100.1"
endpoint_family = "ipv4"
[obfuscation]
seed = "abcdef"
[relays.bad]
endpoint = "203.0.113.10"
listen_family = "ipv4"
remote_family = "ipv6"
`
	if _, err := Parse([]byte(mismatch)); err == nil || !strings.Contains(err.Error(), "is an IPv4 address") {
		t.Fatalf("expected IPv4/ipv6 remote_family mismatch error, got %v", err)
	}

	// Literal IP mismatch on server.endpoint vs server.endpoint_family.
	srvMismatch := `
[server]
endpoint = "2001:db8::1"
[obfuscation]
seed = "abcdef"
`
	if _, err := Parse([]byte(srvMismatch)); err == nil || !strings.Contains(err.Error(), "server.endpoint_family") {
		t.Fatalf("expected server.endpoint_family ipv4 vs IPv6 mismatch error, got %v", err)
	}
	srvMismatchV4 := `
[server]
endpoint = "198.51.100.1"
endpoint_family = "ipv6"
[obfuscation]
seed = "abcdef"
`
	if _, err := Parse([]byte(srvMismatchV4)); err == nil || !strings.Contains(err.Error(), "server.endpoint_family") {
		t.Fatalf("expected server.endpoint_family ipv6 vs IPv4 mismatch error, got %v", err)
	}

	// Defaults: server.endpoint_family = "ipv4", relay listen_family = "ipv4", remote_family inherits server.endpoint_family.
	defaultsRaw := `
[server]
endpoint = "vpn.example.org"
[obfuscation]
seed = "abcdef"
[relays.def]
endpoint = "203.0.113.10"
`
	defCfg, err := Parse([]byte(defaultsRaw))
	if err != nil {
		t.Fatalf("defaults config failed: %v", err)
	}
	if defCfg.Server.EffectiveEndpointFamily() != "ipv4" {
		t.Fatalf("default endpoint_family = %q, want ipv4", defCfg.Server.EffectiveEndpointFamily())
	}
	if defCfg.Relays["def"].EffectiveListenFamily() != "ipv4" || defCfg.Relays["def"].EffectiveRemoteFamily(defCfg.Server.EffectiveEndpointFamily()) != "ipv4" {
		t.Fatalf("unexpected default relay families: %+v", defCfg.Relays["def"])
	}

	// Dual server.endpoint_family allows narrowing remote_family per relay.
	narrowRaw := `
[server]
endpoint = "vpn.example.org"
endpoint_family = "dual"
[obfuscation]
seed = "abcdef"
[relays.inh]
endpoint = "203.0.113.10"
[relays.nar]
endpoint = "203.0.113.11"
remote_family = "ipv6"
`
	narrowCfg, err := Parse([]byte(narrowRaw))
	if err != nil {
		t.Fatalf("dual narrowing config failed: %v", err)
	}
	if got := narrowCfg.Relays["inh"].EffectiveRemoteFamily(narrowCfg.Server.EffectiveEndpointFamily()); got != "dual" {
		t.Fatalf("inh EffectiveRemoteFamily = %q, want dual", got)
	}
	if got := narrowCfg.Relays["nar"].EffectiveRemoteFamily(narrowCfg.Server.EffectiveEndpointFamily()); got != "ipv6" {
		t.Fatalf("nar EffectiveRemoteFamily = %q, want ipv6", got)
	}

	// Case-insensitive provider name and ResolveRelayEndpoint on dual/ipv6 relays.
	mixedCfgRaw := `
[server]
endpoint = "vpn.example.org"
endpoint_family = "dual"
listen_port = 51820
[obfuscation]
seed = "abcdef"
[relays.uc_mixed]
provider = "UpCloud"
zone = "se-sto1"
listen_family = "dual"
remote_family = "ipv6"
[relays.dual1]
endpoint = "203.0.113.10"
endpoint_ipv6 = "2001:db8::10"
listen_family = "dual"
remote_family = "ipv6"
[relays.v6pref]
endpoint = "203.0.113.20"
endpoint_ipv6 = "2001:db8::20"
listen_family = "ipv6"
remote_family = "ipv6"
[relays.v6lit]
endpoint = "2001:db8::60"
listen_family = "ipv6"
remote_family = "ipv6"
`
	mixedCfg, err := Parse([]byte(mixedCfgRaw))
	if err != nil {
		t.Fatalf("mixed provider & dual/ipv6 config failed: %v", err)
	}
	if got := mixedCfg.Relays["uc_mixed"].EffectivePlan(); got != "STARTER-1xCPU-1GB" {
		t.Fatalf("uc_mixed EffectivePlan = %q", got)
	}
	if ep, err := mixedCfg.ResolveRelayEndpoint("dual1", 0); err != nil || ep != "203.0.113.10:51820" {
		t.Fatalf("ResolveRelayEndpoint dual1 = (%q, %v)", ep, err)
	}
	if ep, err := mixedCfg.ResolveRelayEndpoint("v6pref", 443); err != nil || ep != "[2001:db8::20]:443" {
		t.Fatalf("ResolveRelayEndpoint v6pref = (%q, %v)", ep, err)
	}
	if ep, err := mixedCfg.ResolveRelayEndpoint("v6lit", 0); err != nil || ep != "[2001:db8::60]:51820" {
		t.Fatalf("ResolveRelayEndpoint v6lit = (%q, %v)", ep, err)
	}

	// [relays.<name>.token] validation.
	validTokRaw := `
[server]
endpoint = "vpn.example.org"
[obfuscation]
seed = "abcdef"
[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
[relays.upcloud.token]
credential = "awg-manager.upcloud-token"
`
	tokCfg, err := Parse([]byte(validTokRaw))
	if err != nil {
		t.Fatalf("valid relay token config failed: %v", err)
	}
	if !tokCfg.Relays["upcloud"].HasToken() || tokCfg.Relays["upcloud"].Token.Credential != "awg-manager.upcloud-token" {
		t.Fatalf("unexpected relay token: %+v", tokCfg.Relays["upcloud"].Token)
	}
	badMultiTok := validTokRaw + "env = \"UPCLOUD_TOKEN\"\n"
	if _, err := Parse([]byte(badMultiTok)); err == nil || !strings.Contains(err.Error(), "relays.upcloud.token must configure exactly one") {
		t.Fatalf("expected multi-source relay token error, got %v", err)
	}
	badCredPath := strings.ReplaceAll(validTokRaw, "awg-manager.upcloud-token", "../escape")
	if _, err := Parse([]byte(badCredPath)); err == nil || !strings.Contains(err.Error(), "relays.upcloud.token.credential") {
		t.Fatalf("expected invalid relay credential path error, got %v", err)
	}
}
