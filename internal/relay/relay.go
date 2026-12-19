package relay

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

var safeHostRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)

// Options configures the desired state of a realm UDP relay VPS (any IPv4/IPv6/dual combination).
type Options struct {
	RemoteHost       string
	RemotePort       int
	Ports            []int
	ListenFamily     string // "ipv4" (default), "ipv6", or "dual"
	RemoteFamily     string // "ipv4" (default), "ipv6", or "dual"
	SSHPort          int
	UDPTimeout       int
	SkipSSHHardening bool
	SkipFirewall     bool
}

// Validate normalizes and checks Options.
func (o Options) Validate() (Options, error) {
	o.RemoteHost = strings.TrimSpace(o.RemoteHost)
	if o.RemoteHost == "" {
		return o, fmt.Errorf("remote host is required")
	}
	if !safeHostRe.MatchString(o.RemoteHost) {
		return o, fmt.Errorf("remote host %q contains invalid characters", o.RemoteHost)
	}
	if o.RemotePort < 1 || o.RemotePort > 65535 {
		return o, fmt.Errorf("remote port %d must be between 1 and 65535", o.RemotePort)
	}
	if len(o.Ports) == 0 {
		o.Ports = []int{o.RemotePort}
	}
	seen := make(map[int]struct{}, len(o.Ports))
	for _, p := range o.Ports {
		if p < 1 || p > 65535 {
			return o, fmt.Errorf("listen port %d must be between 1 and 65535", p)
		}
		if _, dup := seen[p]; dup {
			return o, fmt.Errorf("duplicate listen port %d", p)
		}
		seen[p] = struct{}{}
	}
	o.ListenFamily = strings.ToLower(strings.TrimSpace(o.ListenFamily))
	if o.ListenFamily == "" {
		o.ListenFamily = "ipv4"
	}
	switch o.ListenFamily {
	case "ipv4", "ipv6", "dual":
	default:
		return o, fmt.Errorf("listen family %q must be one of: ipv4, ipv6, dual", o.ListenFamily)
	}
	o.RemoteFamily = strings.ToLower(strings.TrimSpace(o.RemoteFamily))
	if o.RemoteFamily == "" {
		o.RemoteFamily = "ipv4"
	}
	switch o.RemoteFamily {
	case "ipv4", "ipv6", "dual":
	default:
		return o, fmt.Errorf("remote family %q must be one of: ipv4, ipv6, dual", o.RemoteFamily)
	}
	if addr, err := netip.ParseAddr(o.RemoteHost); err == nil {
		if addr.Is4() && o.RemoteFamily == "ipv6" {
			return o, fmt.Errorf("remote_family is %q but remote host %q is an IPv4 address", o.RemoteFamily, o.RemoteHost)
		}
		if addr.Is6() && o.RemoteFamily == "ipv4" {
			return o, fmt.Errorf("remote_family is %q but remote host %q is an IPv6 address", o.RemoteFamily, o.RemoteHost)
		}
	}
	if o.SSHPort == 0 {
		o.SSHPort = 22
	}
	if o.SSHPort < 1 || o.SSHPort > 65535 {
		return o, fmt.Errorf("ssh port %d must be between 1 and 65535", o.SSHPort)
	}
	if o.UDPTimeout == 0 {
		o.UDPTimeout = 180
	}
	if o.UDPTimeout < 10 || o.UDPTimeout > 86400 {
		return o, fmt.Errorf("udp timeout %d must be between 10 and 86400 seconds", o.UDPTimeout)
	}
	return o, nil
}

// FormatFamilyArrow returns a compact label such as "v4->v6" or "dual->v4".
func FormatFamilyArrow(listenFamily, remoteFamily string) string {
	short := func(f string) string {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "ipv4":
			return "v4"
		case "ipv6":
			return "v6"
		case "dual":
			return "dual"
		default:
			return f
		}
	}
	return short(listenFamily) + "->" + short(remoteFamily)
}

// FormatPorts joins ports as a comma-separated list (e.g. "51820,443").
func FormatPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// ManagedFile represents one declarative file managed by `awg-manager relay setup` on the VPS.
type ManagedFile struct {
	Path    string `json:"path"`
	Mode    string `json:"mode"`
	Content string `json:"content"`
}

// RenderFiles returns the deterministic list of managed files for a relay VPS.
// Both `Setup` and `Diff` use this single source of truth.
func RenderFiles(raw Options) ([]ManagedFile, error) {
	o, err := raw.Validate()
	if err != nil {
		return nil, err
	}

	dnsMode := "ipv6_only"
	switch o.RemoteFamily {
	case "ipv4":
		dnsMode = "ipv4_only"
	case "dual":
		dnsMode = "ipv4_and_ipv6"
	}

	var realmCfg strings.Builder
	fmt.Fprintf(&realmCfg, `[log]
level = "warn"
output = "stdout"

[dns]
mode = %q
protocol = "tcp_and_udp"
nameservers = ["1.1.1.1:53", "9.9.9.9:53", "[2606:4700:4700::1111]:53", "[2620:fe::fe]:53"]
min_ttl = 60
max_ttl = 300
cache_size = 64

[network]
no_tcp = true
use_udp = true
udp_timeout = %d
`, dnsMode, o.UDPTimeout)
	switch o.ListenFamily {
	case "ipv6":
		realmCfg.WriteString("ipv6_only = true\n")
	case "dual":
		realmCfg.WriteString("ipv6_only = false\n")
	}
	remoteAddr := net.JoinHostPort(o.RemoteHost, strconv.Itoa(o.RemotePort))
	listenBind := "0.0.0.0"
	if o.ListenFamily == "ipv6" || o.ListenFamily == "dual" {
		listenBind = "[::]"
	}
	for _, p := range o.Ports {
		fmt.Fprintf(&realmCfg, `
[[endpoints]]
listen = "%s:%d"
remote = %q
`, listenBind, p, remoteAddr)
	}

	realmService := `[Unit]
Description=Realm UDP Relay for AmneziaWG
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ExecStart=/usr/local/bin/realm -c /etc/realm/config.toml
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`

	ddnsWatchScript := renderDDNSWatchScript(o)

	ddnsWatchService := `[Unit]
Description=Watch remote DNS record and restart realm on upstream IP change
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/realm-ddns-watch.sh
`

	ddnsWatchTimer := `[Unit]
Description=Periodically check remote DNS record for realm UDP relay

[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
Unit=realm-ddns-watch.service

[Install]
WantedBy=timers.target
`

	sysctlConf := `net.core.rmem_max = 4194304
net.core.wmem_max = 4194304
net.core.rmem_default = 262144
net.core.wmem_default = 262144
`

	files := []ManagedFile{
		{Path: "/etc/realm/config.toml", Mode: "0644", Content: realmCfg.String()},
		{Path: "/etc/systemd/system/realm.service", Mode: "0644", Content: realmService},
		{Path: "/usr/local/sbin/realm-ddns-watch.sh", Mode: "0755", Content: ddnsWatchScript},
		{Path: "/etc/systemd/system/realm-ddns-watch.service", Mode: "0644", Content: ddnsWatchService},
		{Path: "/etc/systemd/system/realm-ddns-watch.timer", Mode: "0644", Content: ddnsWatchTimer},
		{Path: "/etc/sysctl.d/99-awg-relay.conf", Mode: "0644", Content: sysctlConf},
	}

	if !o.SkipSSHHardening {
		sshHardening := `PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
`
		files = append(files, ManagedFile{
			Path:    "/etc/ssh/sshd_config.d/99-hardening.conf",
			Mode:    "0644",
			Content: sshHardening,
		})
	}

	if !o.SkipFirewall {
		portParts := make([]string, len(o.Ports))
		for i, p := range o.Ports {
			portParts[i] = strconv.Itoa(p)
		}
		nftConf := fmt.Sprintf(`#!/usr/sbin/nft -f
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop

        # Allow ICMP and ICMPv6 (required for IPv6 NDP & Path MTU Discovery)
        ip protocol icmp accept
        ip6 nexthdr icmpv6 accept

        # SSH management
        tcp dport %d accept

        # AmneziaWG UDP relay ports
        udp dport { %s } accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
`, o.SSHPort, strings.Join(portParts, ", "))
		files = append(files, ManagedFile{
			Path:    "/etc/nftables.conf",
			Mode:    "0644",
			Content: nftConf,
		})
	}

	return files, nil
}

func renderDDNSWatchScript(o Options) string {
	if _, err := netip.ParseAddr(o.RemoteHost); err == nil {
		return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf '%%s\n' %q >/run/realm-ddns-last-addr
`, o.RemoteHost)
	}

	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
HOST=%q
FAMILY=%q
STATE="/run/realm-ddns-last-addr"

resolve_record() {
  local rr="$1" regex="$2"
  for ns in 1.1.1.1 9.9.9.9 2606:4700:4700::1111 2620:fe::fe; do
    val=$(dig +short +time=3 +tries=2 "$rr" "$HOST" "@$ns" 2>/dev/null | grep -E "$regex" | head -n1 || true)
    if [ -n "$val" ]; then
      printf '%%s' "$val"
      return 0
    fi
  done
  return 0
}

CURRENT=""
case "$FAMILY" in
  ipv6)
    CURRENT=$(resolve_record AAAA '^[0-9a-fA-F:]+$')
    ;;
  ipv4)
    CURRENT=$(resolve_record A '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')
    ;;
  dual)
    V6=$(resolve_record AAAA '^[0-9a-fA-F:]+$')
    V4=$(resolve_record A '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')
    if [ -n "$V6" ] || [ -n "$V4" ]; then
      CURRENT="${V6}|${V4}"
    fi
    ;;
esac

if [ -z "$CURRENT" ]; then
  exit 0
fi

PREV=""
if [ -f "$STATE" ]; then
  PREV=$(cat "$STATE")
fi

if [ "$CURRENT" != "$PREV" ]; then
  printf '%%s\n' "$CURRENT" >"$STATE"
  if [ -n "$PREV" ]; then
    logger -t realm-ddns-watch "$HOST ($FAMILY) changed ($PREV -> $CURRENT); restarting realm.service"
    systemctl restart realm.service
  fi
fi
`, o.RemoteHost, o.RemoteFamily)
}

// TargetOptions identifies the SSH connection to a relay VPS.
type TargetOptions struct {
	SSHTarget        string
	SSHIdentity      string
	SSHPort          int
	AcceptNewHostKey bool
}

func buildSSHArgs(t TargetOptions, remoteCmd string) ([]string, error) {
	target := strings.TrimSpace(t.SSHTarget)
	if target == "" {
		return nil, fmt.Errorf("SSH target is required (pass --ssh user@host or configure relays.<name>.ssh)")
	}
	if strings.ContainsAny(target, " \t\r\n") {
		return nil, fmt.Errorf("SSH target %q must not contain whitespace", target)
	}
	sshPort := t.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	if sshPort < 1 || sshPort > 65535 {
		return nil, fmt.Errorf("ssh port %d must be between 1 and 65535", sshPort)
	}
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10"}
	if t.AcceptNewHostKey {
		args = append(args, "-o", "StrictHostKeyChecking=accept-new")
	}
	if sshPort != 22 {
		args = append(args, "-p", strconv.Itoa(sshPort))
	}
	if id := strings.TrimSpace(t.SSHIdentity); id != "" {
		args = append(args, "-i", id, "-o", "IdentitiesOnly=yes")
	}
	args = append(args, target, remoteCmd)
	return args, nil
}

// WaitForSSH polls a newly booted relay VPS over SSH until it accepts commands or timeout expires.
func WaitForSSH(ctx context.Context, runner sysutil.Runner, t TargetOptions, timeout, interval time.Duration) error {
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	if interval <= 0 {
		interval = 3 * time.Second
	}
	args, err := buildSSHArgs(t, "true")
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		if err := runner.Run(ctx, "ssh", args...); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("SSH not ready on %s after %s: %w", t.SSHTarget, timeout, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// SetupOptions controls direct SSH provisioning of a relay VPS.
type SetupOptions struct {
	Target TargetOptions
	Relay  Options
	DryRun bool
}

// SetupResult captures the outcome of a direct SSH relay setup.
type SetupResult struct {
	SSHTarget    string   `json:"ssh_target"`
	Command      []string `json:"command"`
	ManagedFiles []string `json:"managed_files"`
	DryRun       bool     `json:"dry_run"`
	Output       string   `json:"output,omitempty"`
}

// BuildSetupPayload generates the remote bash stream piped into `ssh <target> bash -s`.
func BuildSetupPayload(raw Options) (string, []ManagedFile, error) {
	o, err := raw.Validate()
	if err != nil {
		return "", nil, err
	}
	files, err := RenderFiles(o)
	if err != nil {
		return "", nil, err
	}

	var b strings.Builder
	b.WriteString(`set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: relay setup must run as root." >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) REALM_ARCH="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) REALM_ARCH="aarch64-unknown-linux-musl" ;;
  *) echo "Error: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

echo "=== 1. Ensure base packages ==="
export DEBIAN_FRONTEND=noninteractive
if command -v cloud-init >/dev/null 2>&1; then
  cloud-init status --wait >/dev/null 2>&1 || true
fi
for attempt in 1 2 3 4 5 6; do
  if apt-get -o DPkg::Lock::Timeout=120 update -qq && \
     apt-get -o DPkg::Lock::Timeout=120 install -y -qq curl ca-certificates nftables dnsutils; then
    break
  fi
  if [ "$attempt" -eq 6 ]; then
    echo "Error: apt-get failed after 6 attempts." >&2
    exit 1
  fi
  echo "apt busy or transient failure (attempt ${attempt}/6); retrying in 5s..." >&2
  sleep 5
done

echo "=== 2. Ensure zhboner/realm (${REALM_ARCH}) ==="
TAG=$(curl -fsSL https://api.github.com/repos/zhboner/realm/releases/latest \
  | grep -oE '"tag_name":\s*"[^"]+"' | head -n1 | cut -d'"' -f4)
CURRENT_VER=$(/usr/local/bin/realm --version 2>/dev/null || true)
TAG_NUM="${TAG#v}"
if [ -n "$TAG_NUM" ] && echo "$CURRENT_VER" | grep -qF "$TAG_NUM"; then
  echo "realm already at ${TAG}"
else
  echo "Installing realm ${TAG}..."
  TMPDIR=$(mktemp -d)
  trap 'rm -rf "$TMPDIR"' EXIT
  curl -fsSL "https://github.com/zhboner/realm/releases/download/${TAG}/realm-${REALM_ARCH}.tar.gz" \
    -o "${TMPDIR}/realm.tar.gz"
  tar -xzf "${TMPDIR}/realm.tar.gz" -C "${TMPDIR}"
  install -m 0755 "${TMPDIR}/realm" /usr/local/bin/realm
fi
/usr/local/bin/realm --version

echo "=== 3. Reconcile managed files ==="
write_file() {
  local path="$1" mode="$2" b64="$3"
  mkdir -p "$(dirname "$path")"
  local tmp="${path}.awg-tmp"
  printf '%s' "$b64" | base64 -d >"$tmp"
  chmod "$mode" "$tmp"
  if [ -f "$path" ] && cmp -s "$tmp" "$path"; then
    rm -f "$tmp"
    echo "  [unchanged] $path"
  else
    mv "$tmp" "$path"
    echo "  [updated]   $path"
  fi
}
`)

	for _, f := range files {
		if f.Path == "/etc/ssh/sshd_config.d/99-hardening.conf" {
			fmt.Fprintf(&b, "if [ -s /root/.ssh/authorized_keys ]; then\n")
			fmt.Fprintf(&b, "  write_file %q %q %q\n", f.Path, f.Mode, base64.StdEncoding.EncodeToString([]byte(f.Content)))
			fmt.Fprintf(&b, "else\n  echo '  [skipped]   %s (/root/.ssh/authorized_keys is empty)'\nfi\n", f.Path)
			continue
		}
		fmt.Fprintf(&b, "write_file %q %q %q\n", f.Path, f.Mode, base64.StdEncoding.EncodeToString([]byte(f.Content)))
	}

	b.WriteString(`
echo "=== 4. Apply sysctl, SSH, firewall, and services ==="
sysctl --system >/dev/null
`)
	if !o.SkipSSHHardening {
		b.WriteString(`if [ -f /etc/ssh/sshd_config.d/99-hardening.conf ]; then
  sshd -t
  systemctl reload ssh || systemctl reload sshd
fi
`)
	}
	if !o.SkipFirewall {
		b.WriteString(`nft -c -f /etc/nftables.conf
systemctl enable --now nftables
nft -f /etc/nftables.conf
`)
	}
	verifyServices := "realm.service realm-ddns-watch.timer"
	if !o.SkipFirewall {
		verifyServices = "realm.service nftables.service realm-ddns-watch.timer"
	}
	fmt.Fprintf(&b, `systemctl daemon-reload
systemctl enable realm.service realm-ddns-watch.timer
systemctl restart realm.service
systemctl start realm-ddns-watch.timer
/usr/local/sbin/realm-ddns-watch.sh

sleep 1
echo "=== 5. Verify ==="
systemctl is-active %s || true
ss -lunp
echo -n "Resolved remote target: "
cat /run/realm-ddns-last-addr 2>/dev/null || echo "(unresolved)"
`, verifyServices)

	return b.String(), files, nil
}

// Setup reconciles the relay VPS directly over SSH without leaving any local script artifact.
func Setup(ctx context.Context, runner sysutil.Runner, opts SetupOptions) (*SetupResult, error) {
	payload, files, err := BuildSetupPayload(opts.Relay)
	if err != nil {
		return nil, err
	}
	t := opts.Target
	if t.SSHPort == 0 {
		t.SSHPort = opts.Relay.SSHPort
	}
	args, err := buildSSHArgs(t, "bash -s")
	if err != nil {
		return nil, err
	}

	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}

	res := &SetupResult{
		SSHTarget:    strings.TrimSpace(t.SSHTarget),
		Command:      append([]string{"ssh"}, args...),
		ManagedFiles: paths,
		DryRun:       opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}

	out, err := runner.RunWithStdin(ctx, strings.NewReader(payload), "ssh", args...)
	res.Output = string(out)
	if err != nil {
		return res, err
	}
	return res, nil
}

// FileDiff describes drift between a live file on the VPS and the desired state.
type FileDiff struct {
	Path   string `json:"path"`
	Status string `json:"status"` // "ok", "changed", "missing"
	Diff   string `json:"diff,omitempty"`
}

// LiveStatus captures read-only runtime telemetry from the relay VPS.
type LiveStatus struct {
	RealmVersion   string            `json:"realm_version,omitempty"`
	Services       map[string]string `json:"services,omitempty"`
	ResolvedRemote string            `json:"resolved_remote,omitempty"`
	ListeningPorts []string          `json:"listening_udp,omitempty"`
}

// DiffResult summarizes all file diffs and live service health on the relay VPS.
type DiffResult struct {
	SSHTarget string     `json:"ssh_target"`
	HasDrift  bool       `json:"has_drift"`
	Files     []FileDiff `json:"files"`
	Live      LiveStatus `json:"live"`
}

// DiffOptions controls read-only live inspection and diffing against a relay VPS.
type DiffOptions struct {
	Target TargetOptions
	Relay  Options
}

// Diff connects read-only over SSH to inspect all managed files and runtime state on the VPS,
// comparing each managed file against the exact desired contents rendered from config.toml.
func Diff(ctx context.Context, runner sysutil.Runner, opts DiffOptions) (*DiffResult, error) {
	files, err := RenderFiles(opts.Relay)
	if err != nil {
		return nil, err
	}
	t := opts.Target
	if t.SSHPort == 0 {
		t.SSHPort = opts.Relay.SSHPort
	}
	args, err := buildSSHArgs(t, "bash -s")
	if err != nil {
		return nil, err
	}

	var probe strings.Builder
	probe.WriteString("set -u\n")
	for _, f := range files {
		fmt.Fprintf(&probe, `if [ -f %q ]; then
  printf 'FILE_OK:%s:%%s\n' "$(base64 -w0 %q)"
else
  printf 'FILE_MISSING:%s\n'
fi
`, f.Path, f.Path, f.Path, f.Path)
	}
	probeServices := "realm.service realm-ddns-watch.timer"
	if !opts.Relay.SkipFirewall {
		probeServices = "realm.service nftables.service realm-ddns-watch.timer"
	}
	fmt.Fprintf(&probe, `printf 'REALM_VER:%%s\n' "$(/usr/local/bin/realm --version 2>/dev/null | head -n1 || echo missing)"
for svc in %s; do
  printf 'SVC:%%s:%%s\n' "$svc" "$(systemctl is-active "$svc" 2>/dev/null || echo inactive)"
done
printf 'RESOLVED_REMOTE:%%s\n' "$(cat /run/realm-ddns-last-addr 2>/dev/null || cat /run/realm-ddns-last-v6 2>/dev/null || true)"
ss -lunH 2>/dev/null | awk '{print "UDP_LISTEN:" $4}' || true
`, probeServices)

	rawOut, err := runner.RunWithStdin(ctx, strings.NewReader(probe.String()), "ssh", args...)
	if err != nil {
		return nil, err
	}

	return parseDiffOutput(strings.TrimSpace(t.SSHTarget), files, !opts.Relay.SkipFirewall, string(rawOut))
}

func parseDiffOutput(target string, desired []ManagedFile, requireFirewall bool, rawOut string) (*DiffResult, error) {
	remoteFiles := make(map[string]string, len(desired))
	present := make(map[string]bool, len(desired))
	live := LiveStatus{
		Services: make(map[string]string),
	}

	for _, line := range strings.Split(rawOut, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "FILE_OK:"):
			rest := strings.TrimPrefix(line, "FILE_OK:")
			idx := strings.IndexByte(rest, ':')
			if idx < 0 {
				continue
			}
			path := rest[:idx]
			b64 := rest[idx+1:]
			decoded, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return nil, fmt.Errorf("decode remote %s: %w", path, err)
			}
			remoteFiles[path] = string(decoded)
			present[path] = true
		case strings.HasPrefix(line, "FILE_MISSING:"):
			path := strings.TrimPrefix(line, "FILE_MISSING:")
			present[path] = false
		case strings.HasPrefix(line, "REALM_VER:"):
			live.RealmVersion = strings.TrimSpace(strings.TrimPrefix(line, "REALM_VER:"))
		case strings.HasPrefix(line, "SVC:"):
			rest := strings.TrimPrefix(line, "SVC:")
			if name, st, ok := strings.Cut(rest, ":"); ok {
				live.Services[name] = strings.TrimSpace(st)
			}
		case strings.HasPrefix(line, "RESOLVED_REMOTE:"):
			live.ResolvedRemote = strings.TrimSpace(strings.TrimPrefix(line, "RESOLVED_REMOTE:"))
		case strings.HasPrefix(line, "UDP_LISTEN:"):
			addr := strings.TrimSpace(strings.TrimPrefix(line, "UDP_LISTEN:"))
			if addr != "" {
				live.ListeningPorts = append(live.ListeningPorts, addr)
			}
		}
	}

	res := &DiffResult{
		SSHTarget: target,
		Files:     make([]FileDiff, 0, len(desired)),
		Live:      live,
	}

	for _, f := range desired {
		if !present[f.Path] {
			res.HasDrift = true
			res.Files = append(res.Files, FileDiff{
				Path:   f.Path,
				Status: "missing",
				Diff:   UnifiedDiff("remote:"+f.Path+" (missing)", "desired:"+f.Path, "", f.Content),
			})
			continue
		}
		got := remoteFiles[f.Path]
		if got == f.Content {
			res.Files = append(res.Files, FileDiff{
				Path:   f.Path,
				Status: "ok",
			})
		} else {
			res.HasDrift = true
			res.Files = append(res.Files, FileDiff{
				Path:   f.Path,
				Status: "changed",
				Diff:   UnifiedDiff("remote:"+f.Path, "desired:"+f.Path, got, f.Content),
			})
		}
	}

	if live.RealmVersion == "" || live.RealmVersion == "missing" {
		res.HasDrift = true
	}
	requiredServices := []string{"realm.service", "realm-ddns-watch.timer"}
	if requireFirewall {
		requiredServices = append(requiredServices, "nftables.service")
	}
	for _, svc := range requiredServices {
		if live.Services[svc] != "active" {
			res.HasDrift = true
		}
	}

	return res, nil
}

// UnifiedDiff produces a readable unified diff between two multi-line strings (LCS-based, no external tools).
func UnifiedDiff(fromLabel, toLabel, fromText, toText string) string {
	if fromText == toText {
		return ""
	}
	a := splitLines(fromText)
	b := splitLines(toText)

	// Build LCS DP table (managed config files are small: <100 lines).
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	type op struct {
		kind byte // ' ', '-', '+'
		line string
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, op{' ', a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, op{'-', a[i]})
			i++
		} else {
			ops = append(ops, op{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, op{'+', b[j]})
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", fromLabel, toLabel)
	for _, entry := range ops {
		out.WriteByte(entry.kind)
		out.WriteString(entry.line)
		out.WriteByte('\n')
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}
