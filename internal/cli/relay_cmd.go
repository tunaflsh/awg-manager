package cli

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ddns"
	"github.com/tunaflsh/awg-manager/internal/relay"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

func runnerForRelay(ctx context.Context, app *App, rCfg config.RelayConfig) (sysutil.Runner, error) {
	if !rCfg.HasToken() || !strings.EqualFold(strings.TrimSpace(rCfg.Provider), "upcloud") {
		return app.Runner, nil
	}
	logger := slog.New(slog.NewTextHandler(app.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	tok, err := ddns.NewTokenResolver(rCfg.Token, app.Runner, logger).Resolve(ctx)
	if err != nil {
		return nil, fmt.Errorf("load relay provider token: %w", err)
	}
	return sysutil.WithEnv(app.Runner, "UPCLOUD_TOKEN="+tok), nil
}

func newRelayCmd(app *App) *cobra.Command {
	relayCmd := &cobra.Command{
		Use:   "relay",
		Short: "Provision, rotate, inspect, and diff external UDP relay VPSes (IPv4/IPv6/dual-stack)",
	}
	relayCmd.AddCommand(
		newRelayLsCmd(app),
		newRelaySetupCmd(app),
		newRelayDiffCmd(app),
		newRelayRotateCmd(app),
		newRelayUseCmd(app),
		newRelayDownCmd(app),
	)
	return relayCmd
}

type relayListRow struct {
	Name         string   `json:"name"`
	Active       bool     `json:"active"`
	Provider     string   `json:"provider"`
	Endpoint     string   `json:"endpoint,omitempty"`
	EndpointIPv6 string   `json:"endpoint_ipv6,omitempty"`
	Ports        []int    `json:"ports"`
	ListenFamily string   `json:"listen_family"`
	RemoteFamily string   `json:"remote_family"`
	SSH          string   `json:"ssh,omitempty"`
	SSHPort      int      `json:"ssh_port"`
	UDPTimeout   int      `json:"udp_timeout"`
	Zone         string   `json:"zone,omitempty"`
	ServerID     string   `json:"server_id,omitempty"`
	DDNS         []string `json:"ddns_domains,omitempty"`
	Upstream     string   `json:"upstream"`
}

func newRelayLsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List configured relays and live managed cloud instances",
		Args:    cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			st, err := relay.NewStateStore(cfg.ResolveRelayStatePath()).Load()
			if err != nil {
				return wrapPermHint(err)
			}
			activeName := relay.ActiveRelayName(cfg, st)
			serverEF := cfg.Server.EffectiveEndpointFamily()
			upstream := net.JoinHostPort(cfg.Server.Endpoint, strconv.Itoa(cfg.Server.ListenPort))
			names := cfg.RelayNames()
			rows := make([]relayListRow, 0, len(names))
			for _, name := range names {
				r := cfg.Relays[name]
				prov := strings.ToLower(strings.TrimSpace(r.Provider))
				if prov == "" {
					prov = "static"
				}
				zone := r.Zone
				var serverID string
				if inst, ok := st.Instances[name]; ok {
					serverID = inst.ServerID
					if inst.Zone != "" {
						zone = inst.Zone
					}
				}
				var ddnsDoms []string
				if name == activeName && len(cfg.DDNS.RelayDomains) > 0 {
					ddnsDoms = append(ddnsDoms, cfg.DDNS.RelayDomains...)
				}
				ddnsDoms = append(ddnsDoms, r.DDNSDomains...)
				_, epV6 := relay.EffectiveIPs(cfg, st, name)
				rows = append(rows, relayListRow{
					Name:         name,
					Active:       name == activeName,
					Provider:     prov,
					Endpoint:     relay.EffectiveEndpoint(cfg, st, name),
					EndpointIPv6: epV6,
					Ports:        r.EffectivePorts(cfg.Server.ListenPort),
					ListenFamily: r.EffectiveListenFamily(),
					RemoteFamily: r.EffectiveRemoteFamily(serverEF),
					SSH:          relay.EffectiveSSHTarget(cfg, st, name),
					SSHPort:      r.EffectiveSSHPort(),
					UDPTimeout:   r.EffectiveUDPTimeout(),
					Zone:         zone,
					ServerID:     serverID,
					DDNS:         ddnsDoms,
					Upstream:     upstream,
				})
			}

			if app.JSONOutput {
				return app.writeJSON(rows)
			}
			if len(rows) == 0 {
				fmt.Fprintln(app.Stdout, "no relays configured (add [relays.<name>] in config.toml)")
				return nil
			}
			tw := tabwriter.NewWriter(app.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tACTIVE\tPROVIDER\tENDPOINT\tPORTS\tFAMILY\tZONE\tSSH\tUPSTREAM")
			for _, row := range rows {
				activeCol := ""
				if row.Active {
					activeCol = "*"
				}
				epCol := row.Endpoint
				if row.ListenFamily == "dual" && row.EndpointIPv6 != "" && row.Endpoint != row.EndpointIPv6 {
					epCol = relay.FormatDDNSAddrs(row.Endpoint, row.EndpointIPv6)
				}
				if epCol == "" {
					epCol = "(stopped)"
				}
				zoneCol := row.Zone
				if zoneCol == "" {
					zoneCol = "-"
				}
				sshCol := row.SSH
				if sshCol == "" {
					sshCol = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					row.Name, activeCol, row.Provider, epCol, relay.FormatPorts(row.Ports),
					relay.FormatFamilyArrow(row.ListenFamily, row.RemoteFamily), zoneCol, sshCol, row.Upstream)
			}
			return tw.Flush()
		},
	}
}

func newRelaySetupCmd(app *App) *cobra.Command {
	var (
		sshTarget        string
		sshIdentity      string
		sshPortOverride  int
		portsOverride    []int
		listenFamily     string
		remoteFamily     string
		udpTimeout       int
		skipSSHHardening bool
		skipFirewall     bool
	)

	cmd := &cobra.Command{
		Use:   "setup [relay-name]",
		Short: "Directly provision and reconcile a Debian/Ubuntu UDP relay VPS over SSH",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			relaySt, err := relay.NewStateStore(cfg.ResolveRelayStatePath()).Load()
			if err != nil {
				return wrapPermHint(err)
			}
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			relayOpts, targetOpts, err := resolveRelayOptions(cfg, relaySt, name, sshTarget, sshIdentity, sshPortOverride, portsOverride, listenFamily, remoteFamily, udpTimeout, skipSSHHardening, skipFirewall)
			if err != nil {
				return err
			}

			res, err := relay.Setup(cmd.Context(), app.Runner, relay.SetupOptions{
				Target: targetOpts,
				Relay:  relayOpts,
				DryRun: app.DryRun,
			})
			if err != nil {
				return err
			}

			if app.JSONOutput {
				return app.writeJSON(res)
			}
			if res.DryRun {
				fmt.Fprintf(app.Stdout, "dry-run: would run %s\n", strings.Join(res.Command, " "))
				fmt.Fprintf(app.Stdout, "dry-run: upstream=%s ports=%s family=%s\n",
					net.JoinHostPort(relayOpts.RemoteHost, strconv.Itoa(relayOpts.RemotePort)),
					relay.FormatPorts(relayOpts.Ports),
					relay.FormatFamilyArrow(relayOpts.ListenFamily, relayOpts.RemoteFamily))
				fmt.Fprintf(app.Stdout, "dry-run: managed files (%d):\n", len(res.ManagedFiles))
				for _, p := range res.ManagedFiles {
					fmt.Fprintf(app.Stdout, "  - %s\n", p)
				}
				return nil
			}
			if res.Output != "" {
				fmt.Fprint(app.Stdout, res.Output)
				if !strings.HasSuffix(res.Output, "\n") {
					fmt.Fprintln(app.Stdout)
				}
			}
			fmt.Fprintf(app.Stdout, "relay configured on %s\n", res.SSHTarget)
			return nil
		},
	}

	cmd.Flags().StringVar(&sshTarget, "ssh", "", "SSH target (e.g. root@203.0.113.10 or root@2001:db8::1)")
	cmd.Flags().StringVar(&sshIdentity, "ssh-identity", "", "optional SSH private key path (-i)")
	cmd.Flags().IntVar(&sshPortOverride, "ssh-port", 0, "override SSH TCP port (default: relay ssh_port or 22)")
	cmd.Flags().IntSliceVar(&portsOverride, "ports", nil, "override UDP listen ports (comma-separated, e.g. 51820,443)")
	cmd.Flags().StringVar(&listenFamily, "listen-family", "", "client-facing IP family (ipv4, ipv6, dual; default: ipv4 or relay config)")
	cmd.Flags().StringVar(&remoteFamily, "remote-family", "", "upstream IP family to server.endpoint (ipv4, ipv6, dual; default: server.endpoint_family or relay config)")
	cmd.Flags().IntVar(&udpTimeout, "udp-timeout", 0, "override realm UDP NAT idle timeout in seconds (default: 180)")
	cmd.Flags().BoolVar(&skipSSHHardening, "skip-ssh-hardening", false, "do not modify sshd config on the relay VPS")
	cmd.Flags().BoolVar(&skipFirewall, "skip-firewall", false, "do not configure nftables on the relay VPS")
	return cmd
}

func newRelayDiffCmd(app *App) *cobra.Command {
	var (
		sshTarget        string
		sshIdentity      string
		sshPortOverride  int
		portsOverride    []int
		listenFamily     string
		remoteFamily     string
		udpTimeout       int
		skipSSHHardening bool
		skipFirewall     bool
	)

	cmd := &cobra.Command{
		Use:   "diff [relay-name]",
		Short: "Inspect a relay VPS over SSH and diff live files/services against desired config",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			relaySt, err := relay.NewStateStore(cfg.ResolveRelayStatePath()).Load()
			if err != nil {
				return wrapPermHint(err)
			}
			var name string
			if len(args) == 1 {
				name = args[0]
			}
			relayOpts, targetOpts, err := resolveRelayOptions(cfg, relaySt, name, sshTarget, sshIdentity, sshPortOverride, portsOverride, listenFamily, remoteFamily, udpTimeout, skipSSHHardening, skipFirewall)
			if err != nil {
				return err
			}

			res, err := relay.Diff(cmd.Context(), app.Runner, relay.DiffOptions{
				Target: targetOpts,
				Relay:  relayOpts,
			})
			if err != nil {
				return err
			}

			if app.JSONOutput {
				return app.writeJSON(res)
			}

			fmt.Fprintf(app.Stdout, "Relay target: %s\n", res.SSHTarget)
			fmt.Fprintf(app.Stdout, "Realm binary: %s\n", res.Live.RealmVersion)
			if res.Live.ResolvedRemote != "" {
				fmt.Fprintf(app.Stdout, "Resolved remote: %s\n", res.Live.ResolvedRemote)
			}
			if len(res.Live.ListeningPorts) > 0 {
				fmt.Fprintf(app.Stdout, "Listening UDP: %s\n", strings.Join(res.Live.ListeningPorts, ", "))
			}
			if len(res.Live.Services) > 0 {
				svcNames := make([]string, 0, len(res.Live.Services))
				for k := range res.Live.Services {
					svcNames = append(svcNames, k)
				}
				sort.Strings(svcNames)
				parts := make([]string, 0, len(svcNames))
				for _, k := range svcNames {
					parts = append(parts, fmt.Sprintf("%s=%s", k, res.Live.Services[k]))
				}
				fmt.Fprintf(app.Stdout, "Services: %s\n", strings.Join(parts, ", "))
			}

			fmt.Fprintln(app.Stdout)
			for _, f := range res.Files {
				tag := strings.ToUpper(f.Status)
				fmt.Fprintf(app.Stdout, "[%-7s] %s\n", tag, f.Path)
				if f.Diff != "" {
					fmt.Fprint(app.Stdout, f.Diff)
					fmt.Fprintln(app.Stdout)
				}
			}

			if !res.HasDrift {
				fmt.Fprintln(app.Stdout, "\nNo drift detected.")
			} else {
				reconcileCmd := "sudo awg-manager relay setup " + name
				if name == "" {
					reconcileCmd = "sudo awg-manager relay setup --ssh " + res.SSHTarget
				}
				fmt.Fprintf(app.Stdout, "\nDrift detected — run `%s` to reconcile.\n", reconcileCmd)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&sshTarget, "ssh", "", "SSH target (e.g. root@203.0.113.10 or root@2001:db8::1)")
	cmd.Flags().StringVar(&sshIdentity, "ssh-identity", "", "optional SSH private key path (-i)")
	cmd.Flags().IntVar(&sshPortOverride, "ssh-port", 0, "override SSH TCP port (default: relay ssh_port or 22)")
	cmd.Flags().IntSliceVar(&portsOverride, "ports", nil, "override UDP listen ports (comma-separated, e.g. 51820,443)")
	cmd.Flags().StringVar(&listenFamily, "listen-family", "", "client-facing IP family (ipv4, ipv6, dual; default: ipv4 or relay config)")
	cmd.Flags().StringVar(&remoteFamily, "remote-family", "", "upstream IP family to server.endpoint (ipv4, ipv6, dual; default: server.endpoint_family or relay config)")
	cmd.Flags().IntVar(&udpTimeout, "udp-timeout", 0, "override realm UDP NAT idle timeout in seconds (default: 180)")
	cmd.Flags().BoolVar(&skipSSHHardening, "skip-ssh-hardening", false, "ignore sshd hardening config in diff")
	cmd.Flags().BoolVar(&skipFirewall, "skip-firewall", false, "ignore nftables config in diff")
	return cmd
}

type rotateCommandOutput struct {
	Rotation *relay.RotateResult `json:"rotation"`
	DDNS     []ddns.RelayOutcome `json:"ddns,omitempty"`
}

func newRelayRotateCmd(app *App) *cobra.Command {
	var (
		zone                 string
		plan                 string
		osName               string
		sshPublicKey         string
		sshIdentity          string
		sshPortOverride      int
		portsOverride        []int
		listenFamily         string
		remoteFamily         string
		udpTimeout           int
		skipSSHHardening     bool
		skipFirewall         bool
		keepOld              bool
		keepFailed           bool
		keepProviderFirewall bool
		noDDNS               bool
	)

	cmd := &cobra.Command{
		Use:   "rotate <relay-name>",
		Short: "Rotate a cloud relay VM (create, provision, verify, publish DDNS, delete old) or activate a static relay",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			name := args[0]
			rCfg, ok := cfg.Relays[name]
			if !ok {
				avail := cfg.RelayNames()
				if len(avail) == 0 {
					return fmt.Errorf("unknown relay %q (no [relays.<name>] entries configured in config.toml)", name)
				}
				return fmt.Errorf("unknown relay %q (configured relays: %s)", name, strings.Join(avail, ", "))
			}

			relayOpts, _, err := resolveRelayOptions(cfg, nil, name, "", sshIdentity, sshPortOverride, portsOverride, listenFamily, remoteFamily, udpTimeout, skipSSHHardening, skipFirewall)
			if err != nil {
				return err
			}

			effectiveCfg := cfg
			if strings.TrimSpace(listenFamily) != "" || strings.TrimSpace(remoteFamily) != "" {
				cfgCopy := *cfg
				relaysCopy := make(map[string]config.RelayConfig, len(cfg.Relays))
				for k, v := range cfg.Relays {
					relaysCopy[k] = v
				}
				rUpdated := rCfg
				rUpdated.ListenFamily = relayOpts.ListenFamily
				rUpdated.RemoteFamily = relayOpts.RemoteFamily
				relaysCopy[name] = rUpdated
				cfgCopy.Relays = relaysCopy
				effectiveCfg = &cfgCopy
			}

			store := relay.NewStateStore(cfg.ResolveRelayStatePath())
			var progressLog = app.Stderr
			if app.JSONOutput {
				progressLog = nil
			}

			runner := app.Runner
			if !app.DryRun {
				runner, err = runnerForRelay(cmd.Context(), app, rCfg)
				if err != nil {
					return err
				}
			}

			res, err := relay.Rotate(cmd.Context(), runner, relay.RotateOptions{
				RelayName:            name,
				RelayCfg:             rCfg,
				RelayOpts:            relayOpts,
				StateStore:           store,
				Zone:                 zone,
				Plan:                 plan,
				OS:                   osName,
				SSHPublicKey:         sshPublicKey,
				SSHIdentity:          sshIdentity,
				KeepOld:              keepOld,
				KeepFailed:           keepFailed,
				KeepProviderFirewall: keepProviderFirewall,
				DryRun:               app.DryRun,
				Log:                  progressLog,
				Provider:             app.RelayProvider,
			})
			if err != nil {
				return wrapPermHint(err)
			}

			var ddnsOutcomes []ddns.RelayOutcome
			if app.DryRun {
				if !noDDNS && cfg.DDNS.Enabled && (len(cfg.DDNS.RelayDomains) > 0 || len(rCfg.DDNSDomains) > 0) {
					doms := append([]string{}, cfg.DDNS.RelayDomains...)
					doms = append(doms, rCfg.DDNSDomains...)
					targetDesc := "new relay " + relayOpts.ListenFamily
					if strings.TrimSpace(rCfg.Provider) == "" {
						v4, v6, ok := relay.EffectiveDDNSAddrs(effectiveCfg, nil, name)
						if !ok {
							return fmt.Errorf("relay %q has no %s address for relay DDNS", name, relayOpts.ListenFamily)
						}
						targetDesc = relay.FormatDDNSAddrs(v4, v6)
					} else if res.ActiveEndpoint != "" {
						targetDesc = res.ActiveEndpoint
					}
					res.PlannedSteps = append(res.PlannedSteps,
						fmt.Sprintf("update %s DNS record(s) [%s] -> %s", cfg.DDNS.Provider, strings.Join(doms, ", "), targetDesc))
				}
				if app.JSONOutput {
					return app.writeJSON(rotateCommandOutput{Rotation: res})
				}
				fmt.Fprintf(app.Stdout, "dry-run: planned rotation for relay %q:\n", name)
				for i, step := range res.PlannedSteps {
					fmt.Fprintf(app.Stdout, "  %d. %s\n", i+1, step)
				}
				return nil
			}

			if !noDDNS && cfg.DDNS.Enabled {
				if progressLog != nil {
					fmt.Fprintln(progressLog, "==> Publishing relay DDNS record(s)...")
				}
				ddnsOutcomes, err = publishRelayDDNSNow(cmd.Context(), app, effectiveCfg)
				if err != nil {
					return fmt.Errorf("relay rotated to %s (%s), but DDNS publish failed (run `sudo awg-manager ddns once --relay-only` to retry): %w",
						name, res.ActiveEndpoint, err)
				}
			}

			if app.JSONOutput {
				return app.writeJSON(rotateCommandOutput{Rotation: res, DDNS: ddnsOutcomes})
			}
			if res.Instance != nil {
				fmt.Fprintf(app.Stdout, "active relay: %s (%s, zone=%s, ipv4=%s, ipv6=%s)\n",
					res.RelayName, res.Instance.ServerID, res.Instance.Zone, res.Instance.IPv4, res.Instance.IPv6)
			} else {
				fmt.Fprintf(app.Stdout, "active relay: %s (%s)\n", res.RelayName, res.ActiveEndpoint)
			}
			if res.PreviousDeleted && res.PreviousInstance != nil {
				fmt.Fprintf(app.Stdout, "previous VM deleted: %s (%s)\n", res.PreviousInstance.ServerID, relay.FormatDDNSAddrs(res.PreviousInstance.IPv4, res.PreviousInstance.IPv6))
			}
			if res.DeleteWarning != "" {
				fmt.Fprintf(app.Stdout, "warning: %s\n", res.DeleteWarning)
			}
			for _, d := range ddnsOutcomes {
				fmt.Fprintf(app.Stdout, "ddns %s -> %s (updated=%v): %s\n",
					strings.Join(d.Domains, ","), relay.FormatDDNSAddrs(d.IPv4, d.IPv6), d.Updated, d.Message)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&zone, "zone", "", "cloud zone override (e.g. se-sto1, fi-hel1, pl-waw1, de-fra1, nl-ams1)")
	cmd.Flags().StringVar(&plan, "plan", "", "cloud server plan override (default: STARTER-1xCPU-1GB for upcloud)")
	cmd.Flags().StringVar(&osName, "os", "", "cloud OS template override (default: Debian GNU/Linux 12 (Bookworm))")
	cmd.Flags().StringVar(&sshPublicKey, "ssh-public-key", "", "SSH public key file or string to inject into the new VM")
	cmd.Flags().StringVar(&sshIdentity, "ssh-identity", "", "optional SSH private key path (-i)")
	cmd.Flags().IntVar(&sshPortOverride, "ssh-port", 0, "override SSH TCP port (default: relay ssh_port or 22)")
	cmd.Flags().IntSliceVar(&portsOverride, "ports", nil, "override UDP listen ports (comma-separated, e.g. 51820,443)")
	cmd.Flags().StringVar(&listenFamily, "listen-family", "", "override client-facing IP family (ipv4, ipv6, dual; default: ipv4 or relay config)")
	cmd.Flags().StringVar(&remoteFamily, "remote-family", "", "override upstream IP family to server.endpoint (ipv4, ipv6, dual; default: server.endpoint_family or relay config)")
	cmd.Flags().IntVar(&udpTimeout, "udp-timeout", 0, "override realm UDP NAT idle timeout in seconds (default: 180)")
	cmd.Flags().BoolVar(&skipSSHHardening, "skip-ssh-hardening", false, "do not modify sshd config on the relay VPS")
	cmd.Flags().BoolVar(&skipFirewall, "skip-firewall", false, "do not configure nftables on the relay VPS")
	cmd.Flags().BoolVar(&keepOld, "keep-old", false, "do not delete the previous cloud VM after cutover")
	cmd.Flags().BoolVar(&keepFailed, "keep-failed", false, "keep a newly created VM if provisioning fails instead of rolling it back")
	cmd.Flags().BoolVar(&keepProviderFirewall, "keep-provider-firewall", false, "do not disable the cloud provider's outer firewall")
	cmd.Flags().BoolVar(&noDDNS, "no-ddns", false, "skip immediate relay DDNS publication after rotation")
	return cmd
}

func newRelayUseCmd(app *App) *cobra.Command {
	var noDDNS bool

	cmd := &cobra.Command{
		Use:     "use <relay-name>",
		Aliases: []string{"switch"},
		Short:   "Switch the active relay in runtime state and publish its IP(s) to relay DDNS",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			name := args[0]
			if _, ok := cfg.Relays[name]; !ok {
				avail := cfg.RelayNames()
				if len(avail) == 0 {
					return fmt.Errorf("unknown relay %q (no [relays.<name>] entries configured in config.toml)", name)
				}
				return fmt.Errorf("unknown relay %q (configured relays: %s)", name, strings.Join(avail, ", "))
			}

			store := relay.NewStateStore(cfg.ResolveRelayStatePath())
			st, err := store.Load()
			if err != nil {
				return wrapPermHint(err)
			}
			ep := relay.EffectiveEndpoint(cfg, st, name)
			if ep == "" {
				return fmt.Errorf("relay %q has no running instance or static endpoint (run `sudo awg-manager relay rotate %s` first)", name, name)
			}

			if app.DryRun {
				var plannedTargets []relay.DDNSTarget
				var plannedDDNS []string
				if !noDDNS && cfg.DDNS.Enabled {
					simSt := *st
					simSt.ActiveRelay = name
					plannedTargets, err = relay.ResolveDDNSTargets(cfg, &simSt)
					if err != nil {
						return err
					}
					for _, rt := range plannedTargets {
						plannedDDNS = append(plannedDDNS, rt.Domains...)
					}
				}
				if app.JSONOutput {
					return app.writeJSON(map[string]any{
						"dry_run":       true,
						"active_relay":  name,
						"endpoint":      ep,
						"ddns_domains":  plannedDDNS,
						"relay_targets": plannedTargets,
					})
				}
				fmt.Fprintf(app.Stdout, "dry-run: would switch active relay to %s (%s)\n", name, ep)
				for _, rt := range plannedTargets {
					fmt.Fprintf(app.Stdout, "dry-run: would update %s relay DDNS [%s] -> %s (relay=%s)\n",
						cfg.DDNS.Provider, strings.Join(rt.Domains, ", "), relay.FormatDDNSAddrs(rt.IPv4, rt.IPv6), rt.RelayName)
				}
				return nil
			}

			if err := store.Update(func(s *relay.RuntimeState) error {
				s.ActiveRelay = name
				return nil
			}); err != nil {
				return wrapPermHint(err)
			}

			var ddnsOutcomes []ddns.RelayOutcome
			if !noDDNS && cfg.DDNS.Enabled {
				ddnsOutcomes, err = publishRelayDDNSNow(cmd.Context(), app, cfg)
				if err != nil {
					return fmt.Errorf("active relay switched to %s (%s), but DDNS publish failed: %w", name, ep, err)
				}
			}

			if app.JSONOutput {
				return app.writeJSON(map[string]any{
					"active_relay": name,
					"endpoint":     ep,
					"ddns":         ddnsOutcomes,
				})
			}
			fmt.Fprintf(app.Stdout, "active relay: %s (%s)\n", name, ep)
			for _, d := range ddnsOutcomes {
				fmt.Fprintf(app.Stdout, "ddns %s -> %s (updated=%v): %s\n",
					strings.Join(d.Domains, ","), relay.FormatDDNSAddrs(d.IPv4, d.IPv6), d.Updated, d.Message)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&noDDNS, "no-ddns", false, "skip immediate relay DDNS publication")
	return cmd
}

type downCommandOutput struct {
	Down *relay.DownResult   `json:"down"`
	DDNS []ddns.RelayOutcome `json:"ddns,omitempty"`
}

func newRelayDownCmd(app *App) *cobra.Command {
	var noDDNS bool

	cmd := &cobra.Command{
		Use:     "down <relay-name>",
		Aliases: []string{"destroy"},
		Short:   "Destroy a managed cloud relay VM and its storage, falling back active DDNS to the default relay",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			name := args[0]
			store := relay.NewStateStore(cfg.ResolveRelayStatePath())
			var progressLog = app.Stderr
			if app.JSONOutput {
				progressLog = nil
			}

			runner := app.Runner
			if !app.DryRun {
				rCfg, ok := cfg.Relays[name]
				if !ok {
					st, loadErr := store.Load()
					if loadErr != nil {
						return wrapPermHint(loadErr)
					}
					if inst, hasInst := st.Instances[name]; hasInst && inst.Name != "" {
						rCfg, ok = cfg.Relays[inst.Name]
					}
					if !ok && strings.HasSuffix(name, "-failed") {
						rCfg, ok = cfg.Relays[strings.TrimSuffix(name, "-failed")]
					}
				}
				if ok {
					runner, err = runnerForRelay(cmd.Context(), app, rCfg)
					if err != nil {
						return err
					}
				}
			}

			res, err := relay.Down(cmd.Context(), runner, relay.DownOptions{
				RelayName:     name,
				FallbackRelay: relay.DefaultRelayName(cfg),
				StateStore:    store,
				DryRun:        app.DryRun,
				Log:           progressLog,
				Provider:      app.RelayProvider,
			})
			if err != nil {
				return wrapPermHint(err)
			}

			if res.DryRun {
				if !res.AlreadyAbsent && !noDDNS && cfg.DDNS.Enabled && res.ActiveChanged && len(cfg.DDNS.RelayDomains) > 0 && res.ActiveRelay != "" {
					res.PlannedSteps = append(res.PlannedSteps,
						fmt.Sprintf("update %s DNS record(s) [%s] -> fallback relay %q", cfg.DDNS.Provider, strings.Join(cfg.DDNS.RelayDomains, ", "), res.ActiveRelay))
				}
				if app.JSONOutput {
					return app.writeJSON(downCommandOutput{Down: res})
				}
				if res.AlreadyAbsent {
					fmt.Fprintf(app.Stdout, "dry-run: no managed instance running for relay %q\n", name)
					return nil
				}
				fmt.Fprintf(app.Stdout, "dry-run: planned teardown for relay %q:\n", name)
				for i, step := range res.PlannedSteps {
					fmt.Fprintf(app.Stdout, "  %d. %s\n", i+1, step)
				}
				return nil
			}

			if res.AlreadyAbsent {
				if app.JSONOutput {
					return app.writeJSON(downCommandOutput{Down: res})
				}
				fmt.Fprintf(app.Stdout, "no managed instance running for relay %q\n", name)
				return nil
			}

			var ddnsOutcomes []ddns.RelayOutcome
			if !noDDNS && cfg.DDNS.Enabled && res.ActiveChanged && res.ActiveRelay != "" && len(cfg.DDNS.RelayDomains) > 0 {
				if progressLog != nil {
					fmt.Fprintf(progressLog, "==> Publishing fallback relay %q to DDNS...\n", res.ActiveRelay)
				}
				ddnsOutcomes, err = publishRelayDDNSNow(cmd.Context(), app, cfg)
				if err != nil {
					return fmt.Errorf("deleted %s (%s), but fallback DDNS publish failed: %w", name, res.Deleted.ServerID, err)
				}
			}

			if app.JSONOutput {
				return app.writeJSON(downCommandOutput{Down: res, DDNS: ddnsOutcomes})
			}
			fmt.Fprintf(app.Stdout, "deleted %s (%s, %s)\n", name, res.Deleted.ServerID, relay.FormatDDNSAddrs(res.Deleted.IPv4, res.Deleted.IPv6))
			if res.ActiveRelay != "" {
				fmt.Fprintf(app.Stdout, "active relay: %s\n", res.ActiveRelay)
			}
			for _, d := range ddnsOutcomes {
				fmt.Fprintf(app.Stdout, "ddns %s -> %s (updated=%v): %s\n",
					strings.Join(d.Domains, ","), relay.FormatDDNSAddrs(d.IPv4, d.IPv6), d.Updated, d.Message)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&noDDNS, "no-ddns", false, "skip immediate fallback relay DDNS publication")
	return cmd
}

func resolveRelayOptions(
	cfg *config.Config,
	relaySt *relay.RuntimeState,
	relayName string,
	sshTarget string,
	sshIdentity string,
	sshPortOverride int,
	portsOverride []int,
	listenFamilyOverride string,
	remoteFamilyOverride string,
	udpTimeoutOverride int,
	skipSSHHardening bool,
	skipFirewall bool,
) (relay.Options, relay.TargetOptions, error) {
	var rCfg *config.RelayConfig
	ports := []int{cfg.Server.ListenPort}
	serverEF := cfg.Server.EffectiveEndpointFamily()
	listenFamily := "ipv4"
	remoteFamily := serverEF
	sshPort := 22
	udpTimeout := 180

	if relayName != "" {
		r, ok := cfg.Relays[relayName]
		if !ok {
			avail := cfg.RelayNames()
			if len(avail) == 0 {
				return relay.Options{}, relay.TargetOptions{}, fmt.Errorf("unknown relay %q (no [relays.<name>] entries configured in config.toml)", relayName)
			}
			return relay.Options{}, relay.TargetOptions{}, fmt.Errorf("unknown relay %q (configured relays: %s)", relayName, strings.Join(avail, ", "))
		}
		rCopy := r
		rCfg = &rCopy
		ports = r.EffectivePorts(cfg.Server.ListenPort)
		listenFamily = r.EffectiveListenFamily()
		remoteFamily = r.EffectiveRemoteFamily(serverEF)
		sshPort = r.EffectiveSSHPort()
		udpTimeout = r.EffectiveUDPTimeout()
	}

	if len(portsOverride) > 0 {
		ports = portsOverride
	}
	if lf := strings.TrimSpace(listenFamilyOverride); lf != "" {
		listenFamily = lf
	}
	if rf := strings.TrimSpace(remoteFamilyOverride); rf != "" {
		remoteFamily = rf
	}
	if sshPortOverride != 0 {
		sshPort = sshPortOverride
	}
	if udpTimeoutOverride != 0 {
		udpTimeout = udpTimeoutOverride
	}

	relayOpts, err := (relay.Options{
		RemoteHost:       cfg.Server.Endpoint,
		RemotePort:       cfg.Server.ListenPort,
		Ports:            ports,
		ListenFamily:     listenFamily,
		RemoteFamily:     remoteFamily,
		SSHPort:          sshPort,
		UDPTimeout:       udpTimeout,
		SkipSSHHardening: skipSSHHardening,
		SkipFirewall:     skipFirewall,
	}).Validate()
	if err != nil {
		return relay.Options{}, relay.TargetOptions{}, err
	}
	if (serverEF == "ipv4" || serverEF == "ipv6") && relayOpts.RemoteFamily != serverEF {
		return relay.Options{}, relay.TargetOptions{}, fmt.Errorf("remote_family %q is incompatible with server.endpoint_family %q", relayOpts.RemoteFamily, serverEF)
	}

	target := strings.TrimSpace(sshTarget)
	if target == "" && relayName != "" {
		target = relay.EffectiveSSHTarget(cfg, relaySt, relayName)
	}

	identity := config.ExpandHome(sshIdentity)
	if identity == "" && rCfg != nil {
		identity = rCfg.EffectiveSSHIdentity()
	}

	return relayOpts, relay.TargetOptions{
		SSHTarget:   target,
		SSHIdentity: identity,
		SSHPort:     relayOpts.SSHPort,
	}, nil
}
