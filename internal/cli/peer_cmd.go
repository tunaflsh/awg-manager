package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ipalloc"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/qr"
	"github.com/tunaflsh/awg-manager/internal/relay"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
	"github.com/tunaflsh/awg-manager/internal/wgcrypto"
)

func newPeerCmd(app *App) *cobra.Command {
	peerCmd := &cobra.Command{
		Use:   "peer",
		Short: "Manage AmneziaWG VPN peers",
	}
	peerCmd.AddCommand(
		newPeerAddCmd(app),
		newPeerRmCmd(app),
		newPeerLsCmd(app),
		newPeerToggleCmd(app, false),
		newPeerToggleCmd(app, true),
		newPeerConfCmd(app),
		newPeerQRCmd(app),
	)
	return peerCmd
}

func newPeerAddCmd(app *App) *cobra.Command {
	var (
		explicitIP string
		allowedIPs []string
		comment    string
		noPSK      bool
		noSync     bool
	)

	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Create a new peer, allocate its IP, and sync the server config",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := state.ValidatePeerName(name); err != nil {
				return err
			}
			if !noSync && !app.DryRun {
				if err := sysutil.RequireRoot(); err != nil {
					return err
				}
			}
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			prefix, err := cfg.SubnetPrefix()
			if err != nil {
				return err
			}

			for i, cidr := range allowedIPs {
				trimmed := strings.TrimSpace(cidr)
				if _, err := netip.ParsePrefix(trimmed); err != nil {
					return fmt.Errorf("invalid --allowed-ips entry %q: %w", cidr, err)
				}
				allowedIPs[i] = trimmed
			}

			var parsedIP netip.Addr
			if explicitIP != "" {
				parsedIP, err = netip.ParseAddr(explicitIP)
				if err != nil {
					return fmt.Errorf("invalid --ip %q: %w", explicitIP, err)
				}
			}

			priv, pub, err := wgcrypto.GenerateKeyPair()
			if err != nil {
				return err
			}
			var psk string
			if cfg.ClientDefaults.UsePSK() && !noPSK {
				psk, err = wgcrypto.GeneratePresharedKey()
				if err != nil {
					return err
				}
			}

			store := state.NewStore(cfg.Server.StateDir)
			var created state.Peer

			if app.DryRun {
				st, err := store.Load()
				if err != nil {
					return wrapPermHint(err)
				}
				if existing, _ := st.FindPeer(name); existing != nil {
					return fmt.Errorf("peer already exists: %s", name)
				}
				ip, err := pickPeerIP(prefix, name, parsedIP, st.UsedIPs())
				if err != nil {
					return err
				}
				if app.JSONOutput {
					return app.writeJSON(map[string]any{"dry_run": true, "name": name, "ip": ip.String()})
				}
				fmt.Fprintf(app.Stdout, "dry-run: would add peer %s (%s)\n", name, ip.String())
				return nil
			}

			err = store.Update(func(s *state.State) error {
				if _, err := s.EnsureServerKeys(); err != nil {
					return err
				}
				if existing, _ := s.FindPeer(name); existing != nil {
					return fmt.Errorf("peer already exists: %s", name)
				}
				ip, err := pickPeerIP(prefix, name, parsedIP, s.UsedIPs())
				if err != nil {
					return err
				}
				created = state.Peer{
					Name:         name,
					IP:           ip.String(),
					PrivateKey:   priv,
					PublicKey:    pub,
					PresharedKey: psk,
					AllowedIPs:   allowedIPs,
					Comment:      comment,
					CreatedAt:    time.Now().UTC(),
				}
				return s.AddPeer(created)
			})
			if err != nil {
				return wrapPermHint(err)
			}

			if !noSync {
				if err := syncFromStore(cmd.Context(), app, cfg, store); err != nil {
					return err
				}
			}

			if app.JSONOutput {
				return app.writeJSON(map[string]any{
					"name":       created.Name,
					"ip":         created.IP,
					"public_key": created.PublicKey,
					"has_psk":    created.PresharedKey != "",
					"synced":     !noSync,
				})
			}
			fmt.Fprintf(app.Stdout, "added %s (%s)\n", created.Name, created.IP)
			return nil
		},
	}

	cmd.Flags().StringVar(&explicitIP, "ip", "", "assign a specific IPv4 address from server.subnet")
	cmd.Flags().StringSliceVar(&allowedIPs, "allowed-ips", nil, "override client AllowedIPs CIDRs (comma-separated or repeated)")
	cmd.Flags().StringVar(&comment, "comment", "", "optional human-readable comment for the peer")
	cmd.Flags().BoolVar(&noPSK, "no-psk", false, "disable preshared key generation for this peer")
	cmd.Flags().BoolVar(&noSync, "no-sync", false, "update state without rendering or syncing the live interface")
	return cmd
}

func pickPeerIP(prefix netip.Prefix, name string, explicit netip.Addr, used map[netip.Addr]struct{}) (netip.Addr, error) {
	if explicit.IsValid() {
		if err := ipalloc.ValidateExplicit(prefix, explicit, used); err != nil {
			return netip.Addr{}, err
		}
		return explicit, nil
	}
	return ipalloc.Allocate(prefix, name, used)
}

func newPeerRmCmd(app *App) *cobra.Command {
	var noSync bool

	cmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"remove", "del"},
		Short:   "Delete a peer and sync the server config",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := state.ValidatePeerName(name); err != nil {
				return err
			}
			if !noSync && !app.DryRun {
				if err := sysutil.RequireRoot(); err != nil {
					return err
				}
			}
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)

			if app.DryRun {
				st, err := store.Load()
				if err != nil {
					return wrapPermHint(err)
				}
				p, _ := st.FindPeer(name)
				if p == nil {
					return fmt.Errorf("no such peer: %s", name)
				}
				if app.JSONOutput {
					return app.writeJSON(map[string]any{"dry_run": true, "removed": p.Name, "ip": p.IP})
				}
				fmt.Fprintf(app.Stdout, "dry-run: would remove peer %s (%s)\n", p.Name, p.IP)
				return nil
			}

			var removed state.Peer
			err = store.Update(func(s *state.State) error {
				var rmErr error
				removed, rmErr = s.RemovePeer(name)
				return rmErr
			})
			if err != nil {
				return wrapPermHint(err)
			}

			if !noSync {
				if err := syncFromStore(cmd.Context(), app, cfg, store); err != nil {
					return err
				}
			}

			if app.JSONOutput {
				return app.writeJSON(map[string]any{"removed": removed.Name, "ip": removed.IP, "synced": !noSync})
			}
			fmt.Fprintf(app.Stdout, "removed %s (%s)\n", removed.Name, removed.IP)
			return nil
		},
	}
	cmd.Flags().BoolVar(&noSync, "no-sync", false, "update state without syncing the live interface")
	return cmd
}

func newPeerToggleCmd(app *App, disable bool) *cobra.Command {
	var noSync bool
	verb := "enable"
	short := "Re-enable a disabled peer and sync"
	if disable {
		verb = "disable"
		short = "Temporarily disable a peer without deleting its keys or IP"
	}

	cmd := &cobra.Command{
		Use:   verb + " <name>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := state.ValidatePeerName(name); err != nil {
				return err
			}
			if !noSync && !app.DryRun {
				if err := sysutil.RequireRoot(); err != nil {
					return err
				}
			}
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)

			if app.DryRun {
				st, err := store.Load()
				if err != nil {
					return wrapPermHint(err)
				}
				p, _ := st.FindPeer(name)
				if p == nil {
					return fmt.Errorf("no such peer: %s", name)
				}
				if app.JSONOutput {
					return app.writeJSON(map[string]any{"dry_run": true, "name": name, "disabled": disable})
				}
				fmt.Fprintf(app.Stdout, "dry-run: would %s peer %s\n", verb, name)
				return nil
			}

			var changed bool
			err = store.Update(func(s *state.State) error {
				var setErr error
				changed, setErr = s.SetPeerDisabled(name, disable)
				return setErr
			})
			if err != nil {
				return wrapPermHint(err)
			}

			if changed && !noSync {
				if err := syncFromStore(cmd.Context(), app, cfg, store); err != nil {
					return err
				}
			}
			if app.JSONOutput {
				return app.writeJSON(map[string]any{"name": name, "disabled": disable, "changed": changed, "synced": changed && !noSync})
			}
			if !changed {
				fmt.Fprintf(app.Stdout, "%s is already %sd\n", name, verb)
			} else {
				fmt.Fprintf(app.Stdout, "%sd %s\n", verb, name)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noSync, "no-sync", false, "update state without syncing the live interface")
	return cmd
}

type peerListRow struct {
	Name            string `json:"name"`
	IP              string `json:"ip"`
	Status          string `json:"status"`
	Endpoint        string `json:"endpoint,omitempty"`
	LatestHandshake string `json:"latest_handshake"`
	RxBytes         uint64 `json:"rx_bytes"`
	TxBytes         uint64 `json:"tx_bytes"`
	Comment         string `json:"comment,omitempty"`
}

func newPeerLsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List configured peers along with live handshake and transfer telemetry",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)
			st, err := store.Load()
			if err != nil {
				return wrapPermHint(err)
			}

			// Single `awg show <iface> dump` query for all peers (gracefully empty if down).
			runtimeMap, _ := awg.QueryRuntime(cmd.Context(), app.Runner, cfg.Server.Interface)

			rows := make([]peerListRow, 0, len(st.Peers))
			for _, p := range st.Peers {
				status := "enabled"
				if p.Disabled {
					status = "disabled"
				}
				row := peerListRow{
					Name:            p.Name,
					IP:              p.IP,
					Status:          status,
					LatestHandshake: "never",
					Comment:         p.Comment,
				}
				if rt, ok := runtimeMap[p.PublicKey]; ok {
					row.Endpoint = rt.Endpoint
					row.RxBytes = rt.RxBytes
					row.TxBytes = rt.TxBytes
					if !rt.LatestHandshake.IsZero() {
						row.LatestHandshake = formatHandshake(rt.LatestHandshake)
					}
				}
				rows = append(rows, row)
			}

			if app.JSONOutput {
				return app.writeJSON(rows)
			}
			tw := tabwriter.NewWriter(app.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tADDRESS\tSTATUS\tENDPOINT\tHANDSHAKE\tTRANSFER")
			for _, r := range rows {
				ep := r.Endpoint
				if ep == "" {
					ep = "-"
				}
				transfer := "-"
				if r.RxBytes > 0 || r.TxBytes > 0 {
					transfer = fmt.Sprintf("↓%s / ↑%s", formatBytes(r.RxBytes), formatBytes(r.TxBytes))
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.IP, r.Status, ep, r.LatestHandshake, transfer)
			}
			return tw.Flush()
		},
	}
}

func newPeerConfCmd(app *App) *cobra.Command {
	var (
		outputPath string
		relayName  string
		endpoint   string
		port       int
	)
	cmd := &cobra.Command{
		Use:   "conf <name>",
		Short: "Print or write the AmneziaWG client configuration for a peer",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			conf, err := renderPeerClientConf(app, args[0], relayName, endpoint, port)
			if err != nil {
				return err
			}
			if outputPath != "" {
				if app.DryRun {
					fmt.Fprintf(app.Stdout, "dry-run: would write %s (mode 0600)\n", outputPath)
					return nil
				}
				if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
					return err
				}
				if err := sysutil.WriteFileAtomic(outputPath, []byte(conf), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(app.Stdout, "wrote %s (mode 0600)\n", outputPath)
				return nil
			}
			_, err = fmt.Fprint(app.Stdout, conf)
			return err
		},
	}
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "write client config to file (mode 0600)")
	cmd.Flags().StringVar(&relayName, "relay", "", "use a named [relays.<name>] endpoint, \"active\" (active relay IP), or \"ddns\" (ddns.relay_domains hostname)")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "override client Endpoint (host or host:port)")
	cmd.Flags().IntVar(&port, "port", 0, "override Endpoint UDP port (useful with --relay, e.g. --port 443)")
	return cmd
}

func newPeerQRCmd(app *App) *cobra.Command {
	var (
		asPNG      bool
		size       int
		outputPath string
		relayName  string
		endpoint   string
		port       int
	)
	cmd := &cobra.Command{
		Use:   "qr <name>",
		Short: "Render a peer's client configuration as a terminal or PNG QR code",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			conf, err := renderPeerClientConf(app, args[0], relayName, endpoint, port)
			if err != nil {
				return err
			}
			if asPNG {
				pngBytes, err := qr.RenderPNG(conf, size)
				if err != nil {
					return err
				}
				if outputPath != "" {
					if app.DryRun {
						fmt.Fprintf(app.Stdout, "dry-run: would write %s (mode 0600)\n", outputPath)
						return nil
					}
					if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
						return err
					}
					if err := sysutil.WriteFileAtomic(outputPath, pngBytes, 0o600); err != nil {
						return err
					}
					fmt.Fprintf(app.Stdout, "wrote %s (mode 0600)\n", outputPath)
					return nil
				}
				_, err = app.Stdout.Write(pngBytes)
				return err
			}

			termQR, err := qr.RenderTerminal(conf)
			if err != nil {
				return err
			}
			if outputPath != "" {
				if app.DryRun {
					fmt.Fprintf(app.Stdout, "dry-run: would write %s (mode 0600)\n", outputPath)
					return nil
				}
				if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
					return err
				}
				if err := sysutil.WriteFileAtomic(outputPath, []byte(termQR), 0o600); err != nil {
					return err
				}
				fmt.Fprintf(app.Stdout, "wrote %s (mode 0600)\n", outputPath)
				return nil
			}
			_, err = fmt.Fprint(app.Stdout, termQR)
			return err
		},
	}
	cmd.Flags().BoolVar(&asPNG, "png", false, "output PNG image instead of terminal ANSI UTF-8")
	cmd.Flags().IntVar(&size, "size", 256, "PNG image dimensions in pixels (with --png)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "write QR output to file (mode 0600)")
	cmd.Flags().StringVar(&relayName, "relay", "", "use a named [relays.<name>] endpoint, \"active\" (active relay IP), or \"ddns\" (ddns.relay_domains hostname)")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "override client Endpoint (host or host:port)")
	cmd.Flags().IntVar(&port, "port", 0, "override Endpoint UDP port (useful with --relay, e.g. --port 443)")
	return cmd
}

func renderPeerClientConf(app *App, name, relayName, endpointOverride string, portOverride int) (string, error) {
	if err := state.ValidatePeerName(name); err != nil {
		return "", err
	}
	if relayName != "" && endpointOverride != "" {
		return "", fmt.Errorf("--relay and --endpoint cannot be used together")
	}
	cfg, _, err := app.loadConfig()
	if err != nil {
		return "", err
	}
	ep, err := resolveClientEndpoint(cfg, relayName, endpointOverride, portOverride)
	if err != nil {
		return "", err
	}
	params, err := obfuscation.Derive(cfg.Obfuscation)
	if err != nil {
		return "", err
	}
	st, err := state.NewStore(cfg.Server.StateDir).Load()
	if err != nil {
		return "", wrapPermHint(err)
	}
	peer, _ := st.FindPeer(name)
	if peer == nil {
		return "", fmt.Errorf("no such peer: %s", name)
	}
	return awg.RenderClientConfig(cfg, st, *peer, params, ep)
}

func resolveClientEndpoint(cfg *config.Config, relayName, endpointOverride string, portOverride int) (string, error) {
	if portOverride < 0 || portOverride > 65535 {
		return "", fmt.Errorf("invalid --port %d (must be 1..65535)", portOverride)
	}
	if relayName != "" {
		relaySt, err := relay.NewStateStore(cfg.ResolveRelayStatePath()).Load()
		if err != nil {
			return "", wrapPermHint(err)
		}
		if relayName == "ddns" {
			if len(cfg.DDNS.RelayDomains) == 0 {
				return "", fmt.Errorf("--relay ddns requires ddns.relay_domains to be configured in config.toml")
			}
			host := strings.TrimSpace(cfg.DDNS.RelayDomains[0])
			if cfg.DDNS.Provider == "duckdns" && !strings.Contains(host, ".") {
				host += ".duckdns.org"
			}
			p := portOverride
			if p == 0 {
				active := relay.ActiveRelayName(cfg, relaySt)
				if r, ok := cfg.Relays[active]; ok {
					p = r.EffectivePorts(cfg.Server.ListenPort)[0]
				} else {
					p = cfg.Server.ListenPort
				}
			}
			return net.JoinHostPort(host, strconv.Itoa(p)), nil
		}
		targetName := relayName
		if targetName == "active" {
			targetName = relay.ActiveRelayName(cfg, relaySt)
			if targetName == "" {
				return "", fmt.Errorf("--relay active: no active relay selected (run `sudo awg-manager relay use <name>` / `relay rotate <name>`, or set ddns.relay_default)")
			}
		}
		if r, ok := cfg.Relays[targetName]; ok {
			if _, hasInst := relaySt.Instances[targetName]; hasInst {
				if epHost := relay.EffectiveEndpoint(cfg, relaySt, targetName); epHost != "" {
					p := portOverride
					if p == 0 {
						p = r.EffectivePorts(cfg.Server.ListenPort)[0]
					}
					return net.JoinHostPort(epHost, strconv.Itoa(p)), nil
				}
			}
		}
		return cfg.ResolveRelayEndpoint(targetName, portOverride)
	}
	ep := strings.TrimSpace(endpointOverride)
	if ep != "" {
		if strings.ContainsAny(ep, " \t\r\n") {
			return "", fmt.Errorf("invalid --endpoint %q: must not contain whitespace", ep)
		}
		if host, portStr, err := net.SplitHostPort(ep); err == nil {
			if portOverride != 0 {
				return net.JoinHostPort(host, strconv.Itoa(portOverride)), nil
			}
			p, convErr := strconv.Atoi(portStr)
			if convErr != nil || p < 1 || p > 65535 {
				return "", fmt.Errorf("invalid port in --endpoint %q", ep)
			}
			return net.JoinHostPort(host, portStr), nil
		}
		host := ep
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		}
		p := portOverride
		if p == 0 {
			p = cfg.Server.ListenPort
		}
		return net.JoinHostPort(host, strconv.Itoa(p)), nil
	}
	if portOverride != 0 {
		return net.JoinHostPort(cfg.Server.Endpoint, strconv.Itoa(portOverride)), nil
	}
	return "", nil
}

func syncFromStore(ctx context.Context, app *App, cfg *config.Config, store *state.Store) error {
	params, err := obfuscation.Derive(cfg.Obfuscation)
	if err != nil {
		return err
	}
	st, err := store.Load()
	if err != nil {
		return wrapPermHint(err)
	}
	_, err = awg.Sync(ctx, app.Runner, app.Inspector, cfg, st, params, awg.SyncOptions{DryRun: app.DryRun})
	return err
}

func formatHandshake(t time.Time) string {
	age := time.Since(t)
	if age < 0 {
		age = 0
	}
	var rel string
	switch {
	case age < time.Minute:
		rel = fmt.Sprintf("%ds ago", int(age.Seconds()))
	case age < time.Hour:
		rel = fmt.Sprintf("%dm ago", int(age.Minutes()))
	case age < 24*time.Hour:
		rel = fmt.Sprintf("%dh ago", int(age.Hours()))
	default:
		rel = fmt.Sprintf("%dd ago", int(age.Hours()/24))
	}
	return fmt.Sprintf("%s (%s)", rel, t.Local().Format("2006-01-02 15:04"))
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
