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
	if !cfg.Host.ForwardV4() {
		t.Fatalf("expected ForwardV4 default true")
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
credential = "duckdns-token"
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
service_scope = "system"
[ddns.token]
credential = "duckdns-token"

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
	if got := cfg.DDNS.Token.EffectiveCredentialPath(); got != "/etc/credstore.encrypted/duckdns-token" {
		t.Fatalf("EffectiveCredentialPath = %q", got)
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

	// Explicit always wins.
	if got, err := ResolvePath("/custom/config.toml"); err != nil || got != "/custom/config.toml" {
		t.Fatalf("explicit ResolvePath = (%q, %v)", got, err)
	}

	// Env wins over search paths.
	t.Setenv("AWG_MANAGER_CONFIG", "/env/config.toml")
	if got, err := ResolvePath(""); err != nil || got != "/env/config.toml" {
		t.Fatalf("env ResolvePath = (%q, %v)", got, err)
	}
}
