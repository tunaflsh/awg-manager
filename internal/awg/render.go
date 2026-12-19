package awg

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ipalloc"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/state"
)

// RenderServerConfig renders the full awg-quick configuration for <interface>.conf.
func RenderServerConfig(cfg *config.Config, st *state.State, params obfuscation.Params) (string, error) {
	return renderServer(cfg, st, params, false)
}

// RenderStrippedConfig renders a pure `awg syncconf`-compatible configuration
// (omitting awg-quick-only keys such as Address and MTU).
func RenderStrippedConfig(cfg *config.Config, st *state.State, params obfuscation.Params) (string, error) {
	return renderServer(cfg, st, params, true)
}

func renderServer(cfg *config.Config, st *state.State, params obfuscation.Params, stripped bool) (string, error) {
	if st.Server.PrivateKey == "" {
		return "", fmt.Errorf("server private key is missing")
	}
	prefix, err := cfg.SubnetPrefix()
	if err != nil {
		return "", err
	}
	srvIP, err := ipalloc.ServerIP(prefix)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", st.Server.PrivateKey)
	if !stripped {
		fmt.Fprintf(&b, "Address = %s/%d\n", srvIP.String(), prefix.Bits())
	}
	fmt.Fprintf(&b, "ListenPort = %d\n", cfg.Server.ListenPort)
	if !stripped {
		fmt.Fprintf(&b, "MTU = %d\n", cfg.Server.MTU)
	}
	b.WriteString("\n")
	b.WriteString(params.FormatINI())

	for _, peer := range st.Peers {
		if peer.Disabled {
			continue
		}
		b.WriteString("\n")
		if peer.Comment != "" {
			fmt.Fprintf(&b, "# %s (%s)\n", peer.Name, peer.Comment)
		} else {
			fmt.Fprintf(&b, "# %s\n", peer.Name)
		}
		b.WriteString("[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", peer.PublicKey)
		if peer.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", peer.PresharedKey)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s/32\n", peer.IP)
	}

	return b.String(), nil
}

// RenderClientConfig renders an AmneziaWG client configuration ready for mobile/desktop import,
// using endpointOverride ("host:port") when non-empty or server.endpoint:listen_port otherwise.
func RenderClientConfig(cfg *config.Config, st *state.State, peer state.Peer, params obfuscation.Params, endpointOverride string) (string, error) {
	if st.Server.PublicKey == "" {
		return "", fmt.Errorf("server public key is missing (run `sudo awg-manager sync` first)")
	}
	if peer.PrivateKey == "" {
		return "", fmt.Errorf("peer %s private key is missing", peer.Name)
	}
	prefix, err := cfg.SubnetPrefix()
	if err != nil {
		return "", err
	}

	allowedIPs := peer.AllowedIPs
	if len(allowedIPs) == 0 {
		allowedIPs = cfg.ClientDefaults.AllowedIPs
	}

	endpoint := strings.TrimSpace(endpointOverride)
	if endpoint == "" {
		endpoint = net.JoinHostPort(cfg.Server.Endpoint, strconv.Itoa(cfg.Server.ListenPort))
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", peer.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/%d\n", peer.IP, prefix.Bits())
	if len(cfg.ClientDefaults.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(cfg.ClientDefaults.DNS, ", "))
	}
	fmt.Fprintf(&b, "MTU = %d\n", cfg.Server.MTU)
	b.WriteString("\n")
	b.WriteString(params.FormatINI())

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", st.Server.PublicKey)
	if peer.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", peer.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowedIPs, ", "))
	if cfg.ClientDefaults.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", cfg.ClientDefaults.PersistentKeepalive)
	}

	return b.String(), nil
}
