package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	DefaultSystemConfigPath = "/etc/awg-manager/config.toml"
	DefaultCredentialName   = "awg-manager.ddns-token"
	EnvConfigPath           = "AWG_MANAGER_CONFIG"
	EnvRelayStatePath       = "AWG_MANAGER_RELAY_STATE"
)

var (
	ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)
	relayNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

// Config represents the declarative awg-manager TOML configuration.
type Config struct {
	Server         ServerConfig           `toml:"server"`
	ClientDefaults ClientDefaultsConfig   `toml:"client_defaults"`
	Obfuscation    ObfuscationConfig      `toml:"obfuscation"`
	DDNS           DDNSConfig             `toml:"ddns"`
	Host           HostConfig             `toml:"host"`
	Relays         map[string]RelayConfig `toml:"relays"`
}

// ServerConfig configures the AmneziaWG host interface and directories.
type ServerConfig struct {
	Interface      string `toml:"interface"`
	Subnet         string `toml:"subnet"`
	ListenPort     int    `toml:"listen_port"`
	MTU            int    `toml:"mtu"`
	Endpoint       string `toml:"endpoint"`
	EndpointFamily string `toml:"endpoint_family"`
	StateDir       string `toml:"state_dir"`
	AWGDir         string `toml:"awg_dir"`
	RelayStateFile string `toml:"relay_state_file"`
}

// EffectiveEndpointFamily returns the normalized endpoint_family ("ipv4", "ipv6", or "dual"),
// defaulting to "ipv4" when unset.
func (s ServerConfig) EffectiveEndpointFamily() string {
	if f := strings.ToLower(strings.TrimSpace(s.EndpointFamily)); f != "" {
		return f
	}
	return "ipv4"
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
	RelayDomains     []string    `toml:"relay_domains"`
	RelayDefault     string      `toml:"relay_default"`
	Interface        string      `toml:"interface"`
	PreferStableIPv6 *bool       `toml:"prefer_stable_ipv6"`
	RefreshInterval  string      `toml:"refresh_interval"`
	RetryInterval    string      `toml:"retry_interval"`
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
	Credential   string   `toml:"credential"`
	Env          string   `toml:"env"`
	File         string   `toml:"file"`
	Command      []string `toml:"command"`
	CommandRegex string   `toml:"command_regex"`
}

// HostConfig configures dynamic runtime host networking reconciliation.
type HostConfig struct {
	Firewall     string          `toml:"firewall"`
	FirewallZone string          `toml:"firewall_zone"`
	IPv6Token    IPv6TokenConfig `toml:"ipv6_token"`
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

// RelayConfig defines an external UDP relay VPS forwarding traffic
// between listen_family (ipv4/ipv6/dual) and [server].endpoint:[server].listen_port
// over remote_family (ipv6/ipv4/dual).
type RelayConfig struct {
	Endpoint                string   `toml:"endpoint"`
	EndpointIPv6            string   `toml:"endpoint_ipv6"`
	Ports                   []int    `toml:"ports"`
	ListenFamily            string   `toml:"listen_family"`
	RemoteFamily            string   `toml:"remote_family"`
	SSH                     string   `toml:"ssh"`
	SSHPort                 int      `toml:"ssh_port"`
	SSHIdentity             string   `toml:"ssh_identity"`
	UDPTimeout              int      `toml:"udp_timeout"`
	DDNSDomains             []string `toml:"ddns_domains"`
	Provider                string   `toml:"provider"`
	Zone                    string   `toml:"zone"`
	Plan                    string   `toml:"plan"`
	OS                      string   `toml:"os"`
	SSHPublicKey            string   `toml:"ssh_public_key"`
	DisableProviderFirewall *bool    `toml:"disable_provider_firewall"`
}

// ExpandHome expands a leading "~/" to the current user's home directory.
func ExpandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || (p != "~" && !strings.HasPrefix(p, "~/")) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

// EffectivePorts returns the relay's configured listen ports, falling back to [defaultPort].
func (r RelayConfig) EffectivePorts(defaultPort int) []int {
	if len(r.Ports) > 0 {
		out := make([]int, len(r.Ports))
		copy(out, r.Ports)
		return out
	}
	return []int{defaultPort}
}

// EffectiveSSHPort returns SSHPort or the default 22 when unset.
func (r RelayConfig) EffectiveSSHPort() int {
	if r.SSHPort > 0 {
		return r.SSHPort
	}
	return 22
}

// EffectiveListenFamily returns the normalized listen_family value ("ipv4", "ipv6", or "dual"),
// defaulting to "ipv4" when unset.
func (r RelayConfig) EffectiveListenFamily() string {
	if f := strings.ToLower(strings.TrimSpace(r.ListenFamily)); f != "" {
		return f
	}
	return "ipv4"
}

// EffectiveRemoteFamily returns the normalized remote_family value ("ipv4", "ipv6", or "dual"),
// inheriting serverEndpointFamily (or defaulting to "ipv4" if both are empty).
func (r RelayConfig) EffectiveRemoteFamily(serverEndpointFamily string) string {
	if f := strings.ToLower(strings.TrimSpace(r.RemoteFamily)); f != "" {
		return f
	}
	if sf := strings.ToLower(strings.TrimSpace(serverEndpointFamily)); sf != "" {
		return sf
	}
	return "ipv4"
}

// EffectiveUDPTimeout returns UDPTimeout or the default 180 seconds when unset.
func (r RelayConfig) EffectiveUDPTimeout() int {
	if r.UDPTimeout > 0 {
		return r.UDPTimeout
	}
	return 180
}

// EffectiveSSHIdentity returns SSHIdentity with leading "~/" expanded.
func (r RelayConfig) EffectiveSSHIdentity() string {
	return ExpandHome(r.SSHIdentity)
}

// EffectiveSSHPublicKey returns SSHPublicKey with "~/" expanded, falling back to
// SSHIdentity + ".pub" if SSHPublicKey is empty and SSHIdentity is set.
func (r RelayConfig) EffectiveSSHPublicKey() string {
	if pk := ExpandHome(r.SSHPublicKey); pk != "" {
		return pk
	}
	if id := r.EffectiveSSHIdentity(); id != "" {
		return id + ".pub"
	}
	return ""
}

// EffectivePlan returns the configured cloud plan or the provider default.
func (r RelayConfig) EffectivePlan() string {
	if p := strings.TrimSpace(r.Plan); p != "" {
		return p
	}
	if strings.EqualFold(strings.TrimSpace(r.Provider), "upcloud") {
		return "STARTER-1xCPU-1GB"
	}
	return ""
}

// EffectiveOS returns the configured cloud OS template or the provider default.
func (r RelayConfig) EffectiveOS() string {
	if o := strings.TrimSpace(r.OS); o != "" {
		return o
	}
	if strings.EqualFold(strings.TrimSpace(r.Provider), "upcloud") {
		return "Debian GNU/Linux 12 (Bookworm)"
	}
	return ""
}

// ShouldDisableProviderFirewall reports whether the provider's outer cloud firewall
// should be disabled after VM creation (default true, since relay setup manages nftables).
func (r RelayConfig) ShouldDisableProviderFirewall() bool {
	if r.DisableProviderFirewall == nil {
		return true
	}
	return *r.DisableProviderFirewall
}

// ResolveRelayStatePath returns the path to the non-secret relay runtime state JSON file.
// Precedence: $AWG_MANAGER_RELAY_STATE > server.relay_state_file >
// (non-root) $XDG_STATE_HOME/awg-manager/relays.json >
// (root via sudo when invoking user has a relay state file) /home/<SUDO_USER>/.local/state/awg-manager/relays.json >
// <server.state_dir>/relays.json.
func (c *Config) ResolveRelayStatePath() string {
	if env := strings.TrimSpace(os.Getenv(EnvRelayStatePath)); env != "" {
		return ExpandHome(env)
	}
	if explicit := ExpandHome(c.Server.RelayStateFile); explicit != "" {
		return explicit
	}
	if os.Geteuid() != 0 {
		if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
			return filepath.Join(xdg, "awg-manager", "relays.json")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "state", "awg-manager", "relays.json")
		}
	} else if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			candidate := filepath.Join(u.HomeDir, ".local", "state", "awg-manager", "relays.json")
			if _, err := os.Stat(candidate); err == nil {
				return candidate
			}
		}
	}
	return filepath.Join(c.Server.StateDir, "relays.json")
}

// RelayNames returns all configured relay names in sorted order.
func (c *Config) RelayNames() []string {
	if len(c.Relays) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Relays))
	for name := range c.Relays {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ResolveRelayEndpoint resolves a named relay to a host:port client endpoint string.
// When portOverride is 0, the relay's first configured port (or server.listen_port) is used.
func (c *Config) ResolveRelayEndpoint(name string, portOverride int) (string, error) {
	r, ok := c.Relays[name]
	if !ok {
		avail := c.RelayNames()
		if len(avail) == 0 {
			return "", fmt.Errorf("unknown relay %q (no [relays.<name>] entries configured in config.toml)", name)
		}
		return "", fmt.Errorf("unknown relay %q (configured relays: %s)", name, strings.Join(avail, ", "))
	}
	ep := strings.TrimSpace(r.Endpoint)
	if r.EffectiveListenFamily() == "ipv6" && strings.TrimSpace(r.EndpointIPv6) != "" {
		ep = strings.TrimSpace(r.EndpointIPv6)
	}
	if ep == "" {
		ep = strings.TrimSpace(r.EndpointIPv6)
	}
	if ep == "" {
		return "", fmt.Errorf("relay %q has no static endpoint configured (spin it up with `awg-manager relay rotate %s` first)", name, name)
	}
	port := portOverride
	if port == 0 {
		port = r.EffectivePorts(c.Server.ListenPort)[0]
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("relay port %d must be between 1 and 65535", port)
	}
	return net.JoinHostPort(ep, strconv.Itoa(port)), nil
}

// Default returns a Config populated with sensible defaults (excluding deployment-specific endpoint/seed).
func Default() Config {
	t := true
	return Config{
		Server: ServerConfig{
			Interface:      "awg0",
			Subnet:         "10.9.0.0/24",
			ListenPort:     51820,
			MTU:            1280,
			EndpointFamily: "ipv4",
			StateDir:       "/var/lib/awg-manager",
			AWGDir:         "/etc/amnezia/amneziawg",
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
			PreferStableIPv6: &t,
			RefreshInterval:  "1h",
			RetryInterval:    "30s",
		},
		Host: HostConfig{
			Firewall:     "firewalld",
			FirewallZone: "home",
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
		if _, _, splitErr := net.SplitHostPort(ep); splitErr == nil {
			addErr("server.endpoint %q must be a hostname or IP without port (use server.listen_port)", ep)
		} else if strings.HasPrefix(ep, "[") || strings.HasSuffix(ep, "]") {
			addErr("server.endpoint %q must not use brackets around IPv6 addresses (use plain IPv6 without brackets)", ep)
		}
	}
	efRaw := strings.ToLower(strings.TrimSpace(c.Server.EndpointFamily))
	switch efRaw {
	case "", "ipv4", "ipv6", "dual":
	default:
		addErr("server.endpoint_family %q must be one of: ipv4, ipv6, dual", c.Server.EndpointFamily)
	}
	ef := c.Server.EffectiveEndpointFamily()
	if srvAddr, err := netip.ParseAddr(ep); err == nil {
		if srvAddr.Is4() && ef == "ipv6" {
			addErr("server.endpoint_family is %q but server.endpoint %q is an IPv4 address", ef, ep)
		}
		if srvAddr.Is6() && ef == "ipv4" {
			addErr("server.endpoint_family is %q but server.endpoint %q is an IPv6 address", ef, ep)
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
	seenH := make(map[int]string, 4)
	for _, entry := range []struct {
		name string
		val  *int
	}{
		{"h1", c.Obfuscation.H1},
		{"h2", c.Obfuscation.H2},
		{"h3", c.Obfuscation.H3},
		{"h4", c.Obfuscation.H4},
	} {
		if entry.val == nil {
			continue
		}
		if prev, dup := seenH[*entry.val]; dup {
			addErr("obfuscation.%s (%d) duplicates obfuscation.%s", entry.name, *entry.val, prev)
		} else {
			seenH[*entry.val] = entry.name
		}
	}

	// [ddns]
	hasPerRelayDDNS := false
	for _, r := range c.Relays {
		if len(r.DDNSDomains) > 0 {
			hasPerRelayDDNS = true
			break
		}
	}
	for _, dom := range c.DDNS.RelayDomains {
		if strings.TrimSpace(dom) == "" || strings.ContainsAny(dom, " \t,") {
			addErr("ddns.relay_domains contains invalid entry %q", dom)
		}
	}
	if rd := strings.TrimSpace(c.DDNS.RelayDefault); rd != "" {
		if _, ok := c.Relays[rd]; !ok {
			addErr("ddns.relay_default %q does not match any [relays.<name>] entry", rd)
		}
	}
	if c.DDNS.Enabled {
		if c.DDNS.Provider != "duckdns" {
			addErr("ddns.provider %q is unsupported (supported: duckdns)", c.DDNS.Provider)
		}
		if len(c.DDNS.Domains) == 0 && len(c.DDNS.RelayDomains) == 0 && !hasPerRelayDDNS {
			addErr("at least one domain must be configured in ddns.domains, ddns.relay_domains, or relays.<name>.ddns_domains when ddns.enabled = true")
		}
		for _, dom := range c.DDNS.Domains {
			if strings.TrimSpace(dom) == "" || strings.ContainsAny(dom, " \t,") {
				addErr("ddns.domains contains invalid entry %q", dom)
			}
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

	// [relays.*]
	for _, name := range c.RelayNames() {
		r := c.Relays[name]
		if !relayNameRe.MatchString(name) {
			addErr("relays.%s name must match [a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", name)
		}
		if name == "active" || name == "ddns" {
			addErr("relays.%s uses reserved name %q", name, name)
		}
		prov := strings.ToLower(strings.TrimSpace(r.Provider))
		switch prov {
		case "", "upcloud":
		default:
			addErr("relays.%s.provider %q is unsupported (supported: upcloud)", name, r.Provider)
		}
		rep := strings.TrimSpace(r.Endpoint)
		rep6 := strings.TrimSpace(r.EndpointIPv6)
		if rep == "" && rep6 == "" && prov == "" {
			addErr("relays.%s.endpoint is required", name)
		} else if rep != "" {
			if strings.ContainsAny(rep, " \t\r\n") {
				addErr("relays.%s.endpoint %q must not contain whitespace", name, rep)
			} else if _, err := netip.ParseAddr(rep); err != nil {
				if _, _, splitErr := net.SplitHostPort(rep); splitErr == nil {
					addErr("relays.%s.endpoint %q must be a hostname or IP without port (use relays.%s.ports)", name, rep, name)
				} else if strings.HasPrefix(rep, "[") || strings.HasSuffix(rep, "]") {
					addErr("relays.%s.endpoint %q must not use brackets around IPv6 addresses (use plain IPv6 without brackets)", name, rep)
				}
			}
		}
		if rep6 != "" {
			if addr, err := netip.ParseAddr(rep6); err != nil || !addr.Is6() {
				addErr("relays.%s.endpoint_ipv6 %q must be a valid IPv6 address", name, rep6)
			}
		}
		lfRaw := strings.ToLower(strings.TrimSpace(r.ListenFamily))
		switch lfRaw {
		case "", "ipv4", "ipv6", "dual":
		default:
			addErr("relays.%s.listen_family %q must be one of: ipv4, ipv6, dual", name, r.ListenFamily)
		}
		lf := r.EffectiveListenFamily()
		if lf == "ipv4" {
			if rep != "" {
				if addr, err := netip.ParseAddr(rep); err == nil && addr.Is6() {
					addErr("relays.%s.listen_family is %q but relays.%s.endpoint %q is an IPv6 address", name, lf, name, rep)
				}
			} else if rep6 != "" {
				addErr("relays.%s.listen_family is %q but only endpoint_ipv6 is configured (set relays.%s.endpoint to an IPv4 address or hostname)", name, lf, name)
			}
		} else if lf == "ipv6" {
			if rep6 == "" && rep != "" {
				if addr, err := netip.ParseAddr(rep); err == nil && addr.Is4() {
					addErr("relays.%s.listen_family is %q but relays.%s.endpoint %q is an IPv4 address (set endpoint_ipv6 or an IPv6 endpoint)", name, lf, name, rep)
				}
			}
		}
		rfRaw := strings.ToLower(strings.TrimSpace(r.RemoteFamily))
		switch rfRaw {
		case "", "ipv4", "ipv6", "dual":
		default:
			addErr("relays.%s.remote_family %q must be one of: ipv4, ipv6, dual", name, r.RemoteFamily)
		}
		rf := r.EffectiveRemoteFamily(ef)
		if (ef == "ipv4" || ef == "ipv6") && (rfRaw == "ipv4" || rfRaw == "ipv6" || rfRaw == "dual") && rf != ef {
			addErr("relays.%s.remote_family %q is incompatible with server.endpoint_family %q", name, rf, ef)
		}
		if srvAddr, err := netip.ParseAddr(ep); err == nil {
			if srvAddr.Is4() && rf == "ipv6" {
				addErr("relays.%s.remote_family is %q but server.endpoint %q is an IPv4 address", name, rf, ep)
			}
			if srvAddr.Is6() && rf == "ipv4" {
				addErr("relays.%s.remote_family is %q but server.endpoint %q is an IPv6 address", name, rf, ep)
			}
		}
		seenPorts := make(map[int]struct{}, len(r.Ports))
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				addErr("relays.%s.ports contains invalid port %d (must be 1..65535)", name, p)
			}
			if _, dup := seenPorts[p]; dup {
				addErr("relays.%s.ports contains duplicate port %d", name, p)
			}
			seenPorts[p] = struct{}{}
		}
		for _, dom := range r.DDNSDomains {
			if strings.TrimSpace(dom) == "" || strings.ContainsAny(dom, " \t,") {
				addErr("relays.%s.ddns_domains contains invalid entry %q", name, dom)
			}
		}
		if r.SSH != "" && strings.ContainsAny(r.SSH, " \t\r\n") {
			addErr("relays.%s.ssh %q must not contain whitespace", name, r.SSH)
		}
		if r.SSHPort < 0 || r.SSHPort > 65535 {
			addErr("relays.%s.ssh_port %d must be between 1 and 65535", name, r.SSHPort)
		}
		if r.UDPTimeout != 0 && (r.UDPTimeout < 10 || r.UDPTimeout > 86400) {
			addErr("relays.%s.udp_timeout %d must be between 10 and 86400 seconds", name, r.UDPTimeout)
		}
		if r.Zone != "" && strings.ContainsAny(r.Zone, " \t\r\n") {
			addErr("relays.%s.zone %q must not contain whitespace", name, r.Zone)
		}
	}

	return errors.Join(errs...)
}

// TemplateOptions controls values filled into the starter config rendered by `init`.
type TemplateOptions struct {
	Interface      string
	Subnet         string
	ListenPort     int
	MTU            int
	Endpoint       string
	EndpointFamily string
	StateDir       string
	AWGDir         string
	Seed           string
	Firewall       string
	FirewallZone   string
	DDNSDomain     string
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
	if o.EndpointFamily == "" {
		o.EndpointFamily = def.Server.EndpointFamily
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
	ddnsCredLine := fmt.Sprintf("# credential = %q", DefaultCredentialName)
	if o.DDNSDomain != "" {
		ddnsEnabled = "true"
		ddnsDomains = fmt.Sprintf("[%q]", o.DDNSDomain)
		ddnsCredLine = fmt.Sprintf("credential = %q", DefaultCredentialName)
	}

	return fmt.Sprintf(`# awg-manager configuration
# Default path: /etc/awg-manager/config.toml

[server]
interface = %q
subnet = %q
listen_port = %d
mtu = %d
endpoint = %q
endpoint_family = %q        # Outer transport IP family of endpoint: "ipv4", "ipv6", or "dual" (also drives host DDNS)
state_dir = %q
awg_dir = %q
# relay_state_file = ""     # Optional shared path for relays.json (useful when system ddns unit and non-root CLI share relay state)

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
# relay_domains = ["myhost-relay"]  # Optional DuckDNS subdomain(s) updated with the active relay's IP(s) per listen_family
# relay_default = "vps1"            # Optional default relay (auto-defaults when only one static relay exists)
interface = ""              # Optional NIC filter (e.g. "eth0", "wlan0")
prefer_stable_ipv6 = true   # Prefer non-temporary (non-privacy-extension) global IPv6
refresh_interval = "1h"
retry_interval = "30s"

[ddns.token]
# Configure exactly one source when ddns.enabled = true:
# 1. systemd-creds (matches LoadCredentialEncrypted=%s in awg-manager-ddns.service):
#    printf '%%s' "$TOKEN" | sudo systemd-creds encrypt --name=%s - /etc/credstore.encrypted/%s
%s
# 2. Root-only token file (chmod 0600):
# file = "/etc/awg-manager/duckdns.token"
# 3. Environment variable:
# env = "DUCKDNS_TOKEN"
# 4. External command (e.g. pass with the user unit):
# command = ["pass", "show", "duckdns.org/example"]
# command_regex = '(?m)^token:\s*(.+)$'

[host]
firewall = %q               # "firewalld" or "none"
firewall_zone = %q

[host.ipv6_token]
enabled = false
interface = ""              # e.g. "eth0" or "wlan0"
token = ""                  # e.g. "::a1b2:c3d4:e5f6:7890"

# Optional external UDP relay VPS(es) (supports IPv4/IPv6/dual-stack on both client and upstream sides):
# [relays.vps1]
# endpoint = "203.0.113.10"          # Public IPv4, IPv6, or hostname clients connect to
# endpoint_ipv6 = ""                 # Optional IPv6 address for static dual-stack relays
# ports = [51820, 443]               # Outer UDP port(s) forwarded to [server].endpoint:listen_port (omit to reuse listen_port)
# listen_family = "ipv4"             # Client-facing family: "ipv4" (default), "ipv6", or "dual"
# remote_family = "ipv4"             # Upstream family (inherits server.endpoint_family; optional override when dual)
# ssh = "root@2001:db8::1"           # Optional SSH target for awg-manager relay setup/diff vps1
# ssh_port = 22
# ssh_identity = ""                  # Optional SSH private key path (-i)
# udp_timeout = 180
# ddns_domains = []                  # Optional per-relay DuckDNS subdomain(s)
#
# Optional on-demand hourly cloud backup relay (rotated via awg-manager relay rotate upcloud):
# [relays.upcloud]
# provider = "upcloud"               # Uses upctl CLI to create/modify/delete ephemeral VMs
# zone = "se-sto1"                   # Default zone (overridable via --zone)
# plan = "STARTER-1xCPU-1GB"
# os = "Debian GNU/Linux 12 (Bookworm)"
# ports = [51820, 443]
# listen_family = "ipv4"             # Default "ipv4"; set "ipv6" or "dual" as needed
# remote_family = "ipv4"             # Optional; inherits server.endpoint_family
# ssh_public_key = "~/.ssh/id_ed25519.pub"
# ssh_identity = "~/.ssh/id_ed25519"
# disable_provider_firewall = true   # Disable UpCloud outer firewall (VM manages its own nftables)
`,
		o.Interface, o.Subnet, o.ListenPort, o.MTU, o.Endpoint, o.EndpointFamily, o.StateDir, o.AWGDir,
		o.Seed,
		ddnsEnabled, ddnsDomains,
		DefaultCredentialName, DefaultCredentialName, DefaultCredentialName, ddnsCredLine,
		o.Firewall, o.FirewallZone,
	)
}
