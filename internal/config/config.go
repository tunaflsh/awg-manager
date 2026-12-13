package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	DefaultSystemConfigPath = "/etc/awg-manager/config.toml"
	EnvConfigPath           = "AWG_MANAGER_CONFIG"
)

var ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

// Config represents the declarative awg-manager TOML configuration.
type Config struct {
	Server         ServerConfig         `toml:"server"`
	ClientDefaults ClientDefaultsConfig `toml:"client_defaults"`
	Obfuscation    ObfuscationConfig    `toml:"obfuscation"`
	DDNS           DDNSConfig           `toml:"ddns"`
	Host           HostConfig           `toml:"host"`
}

// ServerConfig configures the AmneziaWG host interface and directories.
type ServerConfig struct {
	Interface  string `toml:"interface"`
	Subnet     string `toml:"subnet"`
	ListenPort int    `toml:"listen_port"`
	MTU        int    `toml:"mtu"`
	Endpoint   string `toml:"endpoint"`
	StateDir   string `toml:"state_dir"`
	AWGDir     string `toml:"awg_dir"`
}

// ClientDefaultsConfig configures defaults embedded into generated client configs.
type ClientDefaultsConfig struct {
	DNS                 []string `toml:"dns"`
	AllowedIPs          []string `toml:"allowed_ips"`
	PersistentKeepalive int      `toml:"persistent_keepalive"`
	UsePresharedKey     *bool    `toml:"use_preshared_key"`
}

// UsePSK returns whether new peers receive a preshared key by default (true when unset).
func (c ClientDefaultsConfig) UsePSK() bool {
	if c.UsePresharedKey == nil {
		return true
	}
	return *c.UsePresharedKey
}

// ObfuscationConfig configures AmneziaWG junk/header obfuscation parameters.
type ObfuscationConfig struct {
	Seed string `toml:"seed"`
	Jc   int    `toml:"jc"`
	Jmin int    `toml:"jmin"`
	Jmax int    `toml:"jmax"`

	S1 *int `toml:"s1"`
	S2 *int `toml:"s2"`
	H1 *int `toml:"h1"`
	H2 *int `toml:"h2"`
	H3 *int `toml:"h3"`
	H4 *int `toml:"h4"`

	// Optional AmneziaWG 1.5 / 2.0 extensions.
	S3 *int   `toml:"s3"`
	S4 *int   `toml:"s4"`
	I1 string `toml:"i1"`
	I2 string `toml:"i2"`
	I3 string `toml:"i3"`
	I4 string `toml:"i4"`
	I5 string `toml:"i5"`
}

// DDNSConfig configures the built-in dynamic DNS updater daemon.
type DDNSConfig struct {
	Enabled          bool        `toml:"enabled"`
	Provider         string      `toml:"provider"`
	Domains          []string    `toml:"domains"`
	IPFamily         string      `toml:"ip_family"`
	Interface        string      `toml:"interface"`
	PreferStableIPv6 *bool       `toml:"prefer_stable_ipv6"`
	RefreshInterval  string      `toml:"refresh_interval"`
	RetryInterval    string      `toml:"retry_interval"`
	ServiceScope     string      `toml:"service_scope"`
	Token            TokenConfig `toml:"token"`
}

// PreferStable returns whether non-temporary IPv6 addresses are preferred (true when unset).
func (d DDNSConfig) PreferStable() bool {
	if d.PreferStableIPv6 == nil {
		return true
	}
	return *d.PreferStableIPv6
}

// RefreshDuration parses RefreshInterval.
func (d DDNSConfig) RefreshDuration() (time.Duration, error) {
	return time.ParseDuration(d.RefreshInterval)
}

// RetryDuration parses RetryInterval.
func (d DDNSConfig) RetryDuration() (time.Duration, error) {
	return time.ParseDuration(d.RetryInterval)
}

// TokenConfig specifies how the DDNS secret token is loaded.
type TokenConfig struct {
	Credential     string   `toml:"credential"`
	CredentialPath string   `toml:"credential_path"`
	Env            string   `toml:"env"`
	File           string   `toml:"file"`
	Command        []string `toml:"command"`
	CommandRegex   string   `toml:"command_regex"`
}

// EffectiveCredentialPath returns the encrypted credential path for LoadCredentialEncrypted.
func (t TokenConfig) EffectiveCredentialPath() string {
	if t.CredentialPath != "" {
		return t.CredentialPath
	}
	if t.Credential == "" {
		return ""
	}
	return filepath.Join("/etc/credstore.encrypted", t.Credential)
}

// HostConfig configures idempotent host networking/firewall provisioning.
type HostConfig struct {
	Firewall     string          `toml:"firewall"`
	FirewallZone string          `toml:"firewall_zone"`
	IPForwardV4  *bool           `toml:"ip_forward_v4"`
	IPForwardV6  bool            `toml:"ip_forward_v6"`
	IPv6Token    IPv6TokenConfig `toml:"ipv6_token"`
}

// ForwardV4 returns whether net.ipv4.ip_forward should be enabled (true when unset).
func (h HostConfig) ForwardV4() bool {
	if h.IPForwardV4 == nil {
		return true
	}
	return *h.IPForwardV4
}

// IPv6TokenConfig optionally configures a static IPv6 interface ID via NetworkManager.
type IPv6TokenConfig struct {
	Enabled   bool   `toml:"enabled"`
	Interface string `toml:"interface"`
	Token     string `toml:"token"`
}

// NormalizedToken ensures the IPv6 interface token begins with "::".
func (t IPv6TokenConfig) NormalizedToken() string {
	tok := strings.TrimSpace(t.Token)
	if tok == "" {
		return ""
	}
	if !strings.HasPrefix(tok, "::") {
		tok = "::" + strings.TrimLeft(tok, ":")
	}
	return tok
}

// Default returns a Config populated with sensible defaults (excluding deployment-specific endpoint/seed).
func Default() Config {
	t := true
	return Config{
		Server: ServerConfig{
			Interface:  "awg0",
			Subnet:     "10.9.0.0/24",
			ListenPort: 51820,
			MTU:        1280,
			StateDir:   "/var/lib/awg-manager",
			AWGDir:     "/etc/amnezia/amneziawg",
		},
		ClientDefaults: ClientDefaultsConfig{
			DNS:                 []string{"9.9.9.9"},
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: 25,
			UsePresharedKey:     &t,
		},
		Obfuscation: ObfuscationConfig{
			Jc:   2,
			Jmin: 16,
			Jmax: 96,
		},
		DDNS: DDNSConfig{
			Enabled:          false,
			Provider:         "duckdns",
			IPFamily:         "ipv6",
			PreferStableIPv6: &t,
			RefreshInterval:  "1h",
			RetryInterval:    "30s",
			ServiceScope:     "system",
		},
		Host: HostConfig{
			Firewall:     "firewalld",
			FirewallZone: "home",
			IPForwardV4:  &t,
			IPForwardV6:  false,
		},
	}
}

// ResolvePath locates the configuration file using precedence:
// 1. explicit CLI flag
// 2. AWG_MANAGER_CONFIG environment variable
// 3. /etc/awg-manager/config.toml
// 4. $XDG_CONFIG_HOME/awg-manager/config.toml or ~/.config/awg-manager/config.toml
func ResolvePath(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if env := strings.TrimSpace(os.Getenv(EnvConfigPath)); env != "" {
		return env, nil
	}

	candidates := []string{DefaultSystemConfigPath}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "awg-manager", "config.toml"))
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "awg-manager", "config.toml"))
	}

	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("config file not found (searched: %s); run `awg-manager init` or pass --config", strings.Join(candidates, ", "))
}

// Load reads, decodes, and validates a TOML config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes and validates TOML configuration bytes.
func Parse(raw []byte) (*Config, error) {
	cfg := Default()
	md, err := toml.Decode(string(raw), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config TOML: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("unknown config key(s): %s", strings.Join(keys, ", "))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SubnetPrefix parses and returns the masked IPv4 subnet prefix.
func (c *Config) SubnetPrefix() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(c.Server.Subnet)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("server.subnet %q: %w", c.Server.Subnet, err)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("server.subnet %q must be an IPv4 CIDR", c.Server.Subnet)
	}
	return p.Masked(), nil
}

// Validate checks all configuration invariants.
func (c *Config) Validate() error {
	var errs []error
	addErr := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	// [server]
	if !ifaceNameRe.MatchString(c.Server.Interface) {
		addErr("server.interface %q must be 1..15 characters matching [a-zA-Z0-9_=+.-]", c.Server.Interface)
	}
	if p, err := netip.ParsePrefix(c.Server.Subnet); err != nil {
		addErr("server.subnet %q is not a valid CIDR: %v", c.Server.Subnet, err)
	} else if !p.Addr().Is4() {
		addErr("server.subnet %q must be an IPv4 CIDR", c.Server.Subnet)
	} else if p.Bits() < 8 || p.Bits() > 30 {
		addErr("server.subnet %q prefix length must be between /8 and /30", c.Server.Subnet)
	}
	if c.Server.ListenPort < 1 || c.Server.ListenPort > 65535 {
		addErr("server.listen_port %d must be between 1 and 65535", c.Server.ListenPort)
	}
	if c.Server.MTU < 1280 || c.Server.MTU > 9000 {
		addErr("server.mtu %d must be between 1280 and 9000", c.Server.MTU)
	}
	ep := strings.TrimSpace(c.Server.Endpoint)
	if ep == "" {
		addErr("server.endpoint is required")
	} else if strings.ContainsAny(ep, " \t\r\n") {
		addErr("server.endpoint %q must not contain whitespace", ep)
	} else if _, err := netip.ParseAddr(ep); err != nil {
		// Not a bare IP address; ensure user didn't accidentally embed :port.
		if _, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
			addErr("server.endpoint %q must be a hostname or IP without port (use server.listen_port)", ep)
		}
	}
	if strings.TrimSpace(c.Server.StateDir) == "" {
		addErr("server.state_dir is required")
	}
	if strings.TrimSpace(c.Server.AWGDir) == "" {
		addErr("server.awg_dir is required")
	}

	// [client_defaults]
	for _, d := range c.ClientDefaults.DNS {
		if _, err := netip.ParseAddr(strings.TrimSpace(d)); err != nil {
			addErr("client_defaults.dns entry %q is not a valid IP address", d)
		}
	}
	if len(c.ClientDefaults.AllowedIPs) == 0 {
		addErr("client_defaults.allowed_ips must contain at least one CIDR")
	}
	for _, a := range c.ClientDefaults.AllowedIPs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(a)); err != nil {
			addErr("client_defaults.allowed_ips entry %q is not a valid CIDR", a)
		}
	}
	if c.ClientDefaults.PersistentKeepalive < 0 || c.ClientDefaults.PersistentKeepalive > 65535 {
		addErr("client_defaults.persistent_keepalive %d must be between 0 and 65535", c.ClientDefaults.PersistentKeepalive)
	}

	// [obfuscation]
	allExplicit := c.Obfuscation.S1 != nil && c.Obfuscation.S2 != nil &&
		c.Obfuscation.H1 != nil && c.Obfuscation.H2 != nil &&
		c.Obfuscation.H3 != nil && c.Obfuscation.H4 != nil
	if strings.TrimSpace(c.Obfuscation.Seed) == "" && !allExplicit {
		addErr("obfuscation.seed is required unless s1, s2, and h1..h4 are all explicitly set")
	}
	if c.Obfuscation.Jc < 0 || c.Obfuscation.Jc > 128 {
		addErr("obfuscation.jc %d must be between 0 and 128", c.Obfuscation.Jc)
	}
	if c.Obfuscation.Jmin < 0 || c.Obfuscation.Jmin > 1280 {
		addErr("obfuscation.jmin %d must be between 0 and 1280", c.Obfuscation.Jmin)
	}
	if c.Obfuscation.Jmax < 0 || c.Obfuscation.Jmax > 1280 {
		addErr("obfuscation.jmax %d must be between 0 and 1280", c.Obfuscation.Jmax)
	}
	if c.Obfuscation.Jc > 0 && c.Obfuscation.Jmin >= c.Obfuscation.Jmax {
		addErr("obfuscation.jmin (%d) must be strictly less than jmax (%d)", c.Obfuscation.Jmin, c.Obfuscation.Jmax)
	}
	validateS := func(name string, v *int) {
		if v != nil && (*v < 0 || *v > 1132) {
			addErr("obfuscation.%s (%d) must be between 0 and 1132", name, *v)
		}
	}
	validateS("s1", c.Obfuscation.S1)
	validateS("s2", c.Obfuscation.S2)
	validateS("s3", c.Obfuscation.S3)
	validateS("s4", c.Obfuscation.S4)
	if c.Obfuscation.S1 != nil && c.Obfuscation.S2 != nil && *c.Obfuscation.S1+56 == *c.Obfuscation.S2 {
		addErr("obfuscation.s1 + 56 must not equal s2 (handshake size collision)")
	}
	validateH := func(name string, v *int) {
		if v != nil && (*v < 5 || *v > math.MaxInt32) {
			addErr("obfuscation.%s (%d) must be between 5 and %d", name, *v, math.MaxInt32)
		}
	}
	validateH("h1", c.Obfuscation.H1)
	validateH("h2", c.Obfuscation.H2)
	validateH("h3", c.Obfuscation.H3)
	validateH("h4", c.Obfuscation.H4)

	// [ddns]
	if c.DDNS.Enabled {
		if c.DDNS.Provider != "duckdns" {
			addErr("ddns.provider %q is unsupported (supported: duckdns)", c.DDNS.Provider)
		}
		if len(c.DDNS.Domains) == 0 {
			addErr("ddns.domains must contain at least one domain when ddns.enabled = true")
		}
		for _, dom := range c.DDNS.Domains {
			if strings.TrimSpace(dom) == "" || strings.ContainsAny(dom, " \t,") {
				addErr("ddns.domains contains invalid entry %q", dom)
			}
		}
		switch c.DDNS.IPFamily {
		case "ipv6", "ipv4", "dual":
		default:
			addErr("ddns.ip_family %q must be one of: ipv6, ipv4, dual", c.DDNS.IPFamily)
		}
		switch c.DDNS.ServiceScope {
		case "system", "user":
		default:
			addErr("ddns.service_scope %q must be one of: system, user", c.DDNS.ServiceScope)
		}
		if d, err := time.ParseDuration(c.DDNS.RefreshInterval); err != nil || d < time.Minute {
			addErr("ddns.refresh_interval %q must be a valid duration >= 1m", c.DDNS.RefreshInterval)
		}
		if d, err := time.ParseDuration(c.DDNS.RetryInterval); err != nil || d < 5*time.Second {
			addErr("ddns.retry_interval %q must be a valid duration >= 5s", c.DDNS.RetryInterval)
		}

		sources := 0
		if c.DDNS.Token.Credential != "" {
			sources++
			if strings.Contains(c.DDNS.Token.Credential, "/") || strings.Contains(c.DDNS.Token.Credential, "..") {
				addErr("ddns.token.credential %q must be a plain credential name (no path separators)", c.DDNS.Token.Credential)
			}
		}
		if c.DDNS.Token.Env != "" {
			sources++
		}
		if c.DDNS.Token.File != "" {
			sources++
		}
		if len(c.DDNS.Token.Command) > 0 {
			sources++
		}
		if sources != 1 {
			addErr("ddns.token must configure exactly one of: credential, env, file, or command (got %d)", sources)
		}
		if c.DDNS.Token.CommandRegex != "" {
			re, err := regexp.Compile(c.DDNS.Token.CommandRegex)
			if err != nil {
				addErr("ddns.token.command_regex is invalid: %v", err)
			} else if re.NumSubexp() < 1 {
				addErr("ddns.token.command_regex must contain at least one capture group (...)")
			}
		}
	}

	// [host]
	switch c.Host.Firewall {
	case "firewalld":
		if strings.TrimSpace(c.Host.FirewallZone) == "" {
			addErr("host.firewall_zone is required when host.firewall = \"firewalld\"")
		}
	case "none":
	default:
		addErr("host.firewall %q must be one of: firewalld, none", c.Host.Firewall)
	}
	if c.Host.IPv6Token.Enabled {
		if strings.TrimSpace(c.Host.IPv6Token.Interface) == "" {
			addErr("host.ipv6_token.interface is required when host.ipv6_token.enabled = true")
		}
		tok := c.Host.IPv6Token.NormalizedToken()
		if tok == "" {
			addErr("host.ipv6_token.token is required when host.ipv6_token.enabled = true")
		} else if addr, err := netip.ParseAddr(tok); err != nil || !addr.Is6() {
			addErr("host.ipv6_token.token %q is not a valid IPv6 interface ID (e.g. \"::1234:5678:9abc:def0\")", c.Host.IPv6Token.Token)
		}
	}

	return errors.Join(errs...)
}

// TemplateOptions controls values filled into the starter config rendered by `init`.
type TemplateOptions struct {
	Interface    string
	Subnet       string
	ListenPort   int
	MTU          int
	Endpoint     string
	StateDir     string
	AWGDir       string
	Seed         string
	Firewall     string
	FirewallZone string
	DDNSDomain   string
}

// RenderTemplate produces a clean, commented starter TOML configuration.
func RenderTemplate(o TemplateOptions) string {
	def := Default()
	if o.Interface == "" {
		o.Interface = def.Server.Interface
	}
	if o.Subnet == "" {
		o.Subnet = def.Server.Subnet
	}
	if o.ListenPort == 0 {
		o.ListenPort = def.Server.ListenPort
	}
	if o.MTU == 0 {
		o.MTU = def.Server.MTU
	}
	if o.Endpoint == "" {
		o.Endpoint = "vpn.example.org"
	}
	if o.StateDir == "" {
		o.StateDir = def.Server.StateDir
	}
	if o.AWGDir == "" {
		o.AWGDir = def.Server.AWGDir
	}
	if o.Firewall == "" {
		o.Firewall = def.Host.Firewall
	}
	if o.FirewallZone == "" {
		o.FirewallZone = def.Host.FirewallZone
	}

	ddnsEnabled := "false"
	ddnsDomains := `["myhost"]`
	ddnsCredLine := `# credential = "duckdns-token"`
	if o.DDNSDomain != "" {
		ddnsEnabled = "true"
		ddnsDomains = fmt.Sprintf("[%q]", o.DDNSDomain)
		ddnsCredLine = `credential = "duckdns-token"`
	}

	return fmt.Sprintf(`# awg-manager configuration
# Default path: /etc/awg-manager/config.toml

[server]
interface = %q
subnet = %q
listen_port = %d
mtu = %d
endpoint = %q
state_dir = %q
awg_dir = %q

[client_defaults]
dns = ["9.9.9.9"]
allowed_ips = ["0.0.0.0/0", "::/0"]
persistent_keepalive = 25
use_preshared_key = true

[obfuscation]
# S1, S2, and H1..H4 are deterministically derived from seed unless overridden below.
seed = %q
jc = 2
jmin = 16
jmax = 96
# Optional explicit overrides or AmneziaWG 1.5/2.0 extensions:
# s1 = 42
# s2 = 88
# h1 = 100001
# h2 = 100002
# h3 = 100003
# h4 = 100004
# s3 = 0
# s4 = 0
# i1 = ""

[ddns]
enabled = %s
provider = "duckdns"
domains = %s
ip_family = "ipv6"          # "ipv6", "ipv4", or "dual"
interface = ""              # Optional NIC filter (e.g. "eth0", "wlan0")
prefer_stable_ipv6 = true   # Prefer non-temporary (non-privacy-extension) global IPv6
refresh_interval = "1h"
retry_interval = "30s"
service_scope = "system"    # "system" (recommended with systemd-creds/file) or "user" (for pass/GPG)

[ddns.token]
# Configure exactly one source when ddns.enabled = true:
# 1. systemd-creds (recommended for unattended servers):
#    printf '%%s' "$TOKEN" | sudo systemd-creds encrypt --name=duckdns-token - /etc/credstore.encrypted/duckdns-token
%s
# 2. Root-only token file (chmod 0600):
# file = "/etc/awg-manager/duckdns.token"
# 3. Environment variable:
# env = "DUCKDNS_TOKEN"
# 4. External command (e.g. pass with service_scope = "user"):
# command = ["pass", "show", "duckdns.org/example"]
# command_regex = '(?m)^token:\s*(.+)$'

[host]
firewall = %q               # "firewalld" or "none"
firewall_zone = %q
ip_forward_v4 = true
ip_forward_v6 = false

[host.ipv6_token]
enabled = false
interface = ""              # e.g. "eth0" or "wlan0"
token = ""                  # e.g. "::a1b2:c3d4:e5f6:7890"
`,
		o.Interface, o.Subnet, o.ListenPort, o.MTU, o.Endpoint, o.StateDir, o.AWGDir,
		o.Seed,
		ddnsEnabled, ddnsDomains, ddnsCredLine,
		o.Firewall, o.FirewallZone,
	)
}
