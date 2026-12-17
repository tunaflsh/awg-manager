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
subnet = "10.20.0.0/24"
listen_port = 51999

[obfuscation]
seed = "abcdef"

[ddns]
enabled = true
domains = ["host1", "host2"]
ip_family = "dual"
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
}

func TestParseRelaysAndValidation(t *testing.T) {
	raw := `
[server]
endpoint = "vpn.example.org"
listen_port = 51820

[obfuscation]
seed = "abcdef"

[relays.vps1]
endpoint = "203.0.113.10"
ports = [51820, 443]
ssh = "root@2001:db8::10"
ssh_port = 22
udp_timeout = 180

[relays.backup]
endpoint = "relay2.example.org"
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
ssh = "root@2001:db8::10"

[relays.upcloud]
provider = "upcloud"
zone = "se-sto1"
ports = [51820, 443]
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
}
