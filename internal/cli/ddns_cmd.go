package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ddns"
	"github.com/tunaflsh/awg-manager/internal/relay"
)

func buildDDNSDaemon(app *App, cfg *config.Config, logger *slog.Logger) *ddns.Daemon {
	provider := app.DDNSProvider
	if provider == nil {
		provider = ddns.NewDuckDNSProvider()
	}
	tokens := ddns.NewTokenResolver(cfg.DDNS.Token, app.Runner, logger)
	daemon := ddns.NewDaemon(cfg.DDNS, cfg.Server.EffectiveEndpointFamily(), provider, tokens, app.Selector, app.Watcher, logger)

	relayStatePath := cfg.ResolveRelayStatePath()
	daemon.SetRelayStatePath(relayStatePath)
	daemon.SetRelayTargets(func() ([]ddns.RelayTarget, error) {
		st, err := relay.NewStateStore(relayStatePath).Load()
		if err != nil {
			return nil, err
		}
		rawTargets, err := relay.ResolveDDNSTargets(cfg, st)
		if err != nil {
			return nil, err
		}
		out := make([]ddns.RelayTarget, 0, len(rawTargets))
		for _, t := range rawTargets {
			out = append(out, ddns.RelayTarget{
				Name:    t.RelayName,
				Domains: t.Domains,
				IPv4:    t.IPv4,
				IPv6:    t.IPv6,
			})
		}
		return out, nil
	})
	return daemon
}

func publishRelayDDNSNow(ctx context.Context, app *App, cfg *config.Config) ([]ddns.RelayOutcome, error) {
	if !cfg.DDNS.Enabled {
		return nil, nil
	}
	logger := slog.New(slog.NewTextHandler(app.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	daemon := buildDDNSDaemon(app, cfg, logger)
	return daemon.RunRelaysOnce(ctx, true)
}

func newDDNSCmd(app *App) *cobra.Command {
	ddnsCmd := &cobra.Command{
		Use:   "ddns",
		Short: "Run and inspect the built-in dynamic DNS updater",
	}
	ddnsCmd.AddCommand(
		newDDNSRunCmd(app),
		newDDNSOnceCmd(app),
		newDDNSStatusCmd(app),
	)
	return ddnsCmd
}

func newDDNSRunCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "run",
		Short: "Run the continuous Netlink-driven DDNS watcher daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			if !cfg.DDNS.Enabled {
				return fmt.Errorf("ddns.enabled is false in config")
			}

			logger := slog.New(slog.NewTextHandler(app.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			daemon := buildDDNSDaemon(app, cfg, logger)

			sighup := make(chan os.Signal, 1)
			signal.Notify(sighup, syscall.SIGHUP)
			defer signal.Stop(sighup)

			return daemon.Run(cmd.Context(), sighup)
		},
	}
}

func newDDNSOnceCmd(app *App) *cobra.Command {
	var relayOnly bool
	cmd := &cobra.Command{
		Use:   "once",
		Short: "Perform a single DDNS check and update (host and configured relay domains)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			if !cfg.DDNS.Enabled {
				return fmt.Errorf("ddns.enabled is false in config")
			}

			if app.DryRun {
				var hostAddrs any
				if !relayOnly && len(cfg.DDNS.Domains) > 0 {
					addrs, err := app.Selector.Select(cfg.Server.EffectiveEndpointFamily(), cfg.DDNS.Interface, cfg.DDNS.PreferStable())
					if err != nil {
						return err
					}
					hostAddrs = addrs
				}
				relaySt, err := relay.NewStateStore(cfg.ResolveRelayStatePath()).Load()
				if err != nil {
					return wrapPermHint(err)
				}
				relayTargets, err := relay.ResolveDDNSTargets(cfg, relaySt)
				if err != nil {
					return err
				}
				if app.JSONOutput {
					payload := map[string]any{
						"dry_run":       true,
						"provider":      cfg.DDNS.Provider,
						"relay_targets": relayTargets,
					}
					if !relayOnly {
						payload["domains"] = cfg.DDNS.Domains
						payload["addresses"] = hostAddrs
					}
					return app.writeJSON(payload)
				}
				if !relayOnly && len(cfg.DDNS.Domains) > 0 {
					fmt.Fprintf(app.Stdout, "dry-run: would update %s (%s) via %s\n",
						strings.Join(cfg.DDNS.Domains, ","), cfg.Server.EffectiveEndpointFamily(), cfg.DDNS.Provider)
				}
				if len(relayTargets) == 0 && (relayOnly || len(cfg.DDNS.Domains) == 0) {
					fmt.Fprintln(app.Stdout, "dry-run: no relay DDNS targets configured")
				}
				for _, rt := range relayTargets {
					fmt.Fprintf(app.Stdout, "dry-run: would update relay %s (%s -> %s) via %s\n",
						rt.RelayName, strings.Join(rt.Domains, ","), relay.FormatDDNSAddrs(rt.IPv4, rt.IPv6), cfg.DDNS.Provider)
				}
				return nil
			}

			logger := slog.New(slog.NewTextHandler(app.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			daemon := buildDDNSDaemon(app, cfg, logger)

			if relayOnly {
				relays, err := daemon.RunRelaysOnce(cmd.Context(), true)
				if err != nil {
					return err
				}
				if app.JSONOutput {
					return app.writeJSON(map[string]any{"relays": relays})
				}
				if len(relays) == 0 {
					fmt.Fprintln(app.Stdout, "no relay DDNS targets configured")
					return nil
				}
				for _, r := range relays {
					fmt.Fprintf(app.Stdout, "relay %s (%s -> %s): updated=%v %s\n",
						r.Name, strings.Join(r.Domains, ","), relay.FormatDDNSAddrs(r.IPv4, r.IPv6), r.Updated, r.Message)
				}
				return nil
			}

			out, err := daemon.RunOnce(cmd.Context(), true)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.writeJSON(out)
			}
			if len(cfg.DDNS.Domains) > 0 {
				fmt.Fprintf(app.Stdout, "ok (updated=%v, ipv4=%q, ipv6=%q): %s\n", out.Updated, out.Addresses.IPv4, out.Addresses.IPv6, out.Message)
			} else if len(out.Relays) == 0 {
				fmt.Fprintln(app.Stdout, "no relay DDNS targets configured")
			}
			for _, r := range out.Relays {
				fmt.Fprintf(app.Stdout, "relay %s (%s -> %s): updated=%v %s\n",
					r.Name, strings.Join(r.Domains, ","), relay.FormatDDNSAddrs(r.IPv4, r.IPv6), r.Updated, r.Message)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&relayOnly, "relay-only", false, "only update relay DDNS domains without updating host domains")
	return cmd
}

func newDDNSStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Inspect configured DDNS settings, host global IP address(es), and relay DDNS targets",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, cfgPath, err := app.loadConfig()
			if err != nil {
				return err
			}
			tokens := ddns.NewTokenResolver(cfg.DDNS.Token, app.Runner, nil)
			var (
				addrs   any
				addrErr error
				hasHost = len(cfg.DDNS.Domains) > 0
			)
			var hostAddrSet struct {
				IPv4 string
				IPv6 string
			}
			if hasHost {
				a, err := app.Selector.Select(cfg.Server.EffectiveEndpointFamily(), cfg.DDNS.Interface, cfg.DDNS.PreferStable())
				addrs = a
				addrErr = err
				hostAddrSet.IPv4 = a.IPv4
				hostAddrSet.IPv6 = a.IPv6
			}

			relayStatePath := cfg.ResolveRelayStatePath()
			relaySt, relayStErr := relay.NewStateStore(relayStatePath).Load()
			relayStErr = wrapPermHint(relayStErr)
			var (
				relayTargets    []relay.DDNSTarget
				relayTargetsErr error
			)
			if relayStErr == nil {
				relayTargets, relayTargetsErr = relay.ResolveDDNSTargets(cfg, relaySt)
			} else {
				relayTargetsErr = relayStErr
			}

			defaultRelay := relay.DefaultRelayName(cfg)
			status := map[string]any{
				"config_file":        cfgPath,
				"enabled":            cfg.DDNS.Enabled,
				"provider":           cfg.DDNS.Provider,
				"domains":            cfg.DDNS.Domains,
				"relay_domains":      cfg.DDNS.RelayDomains,
				"relay_default":      defaultRelay,
				"active_relay":       relay.ActiveRelayName(cfg, relaySt),
				"relay_state_file":   relayStatePath,
				"relay_targets":      relayTargets,
				"endpoint_family":    cfg.Server.EffectiveEndpointFamily(),
				"interface":          cfg.DDNS.Interface,
				"prefer_stable_ipv6": cfg.DDNS.PreferStable(),
				"token_source":       tokens.SourceDescription(),
			}
			if hasHost {
				status["addresses"] = addrs
			}
			if addrErr != nil {
				status["address_error"] = addrErr.Error()
			}
			if relayTargetsErr != nil {
				status["relay_targets_error"] = relayTargetsErr.Error()
			}

			if app.JSONOutput {
				return app.writeJSON(status)
			}
			fmt.Fprintf(app.Stdout, "config_file:     %s\n", cfgPath)
			fmt.Fprintf(app.Stdout, "enabled:         %v\n", cfg.DDNS.Enabled)
			fmt.Fprintf(app.Stdout, "provider:        %s\n", cfg.DDNS.Provider)
			if hasHost {
				fmt.Fprintf(app.Stdout, "domains:         %s\n", strings.Join(cfg.DDNS.Domains, ", "))
			}
			if len(cfg.DDNS.RelayDomains) > 0 {
				fmt.Fprintf(app.Stdout, "relay_domains:   %s (active=%s, default=%s)\n",
					strings.Join(cfg.DDNS.RelayDomains, ", "),
					relay.ActiveRelayName(cfg, relaySt),
					defaultRelay,
				)
			}
			if hasHost {
				fmt.Fprintf(app.Stdout, "endpoint_family: %s (prefer_stable_ipv6=%v)\n", cfg.Server.EffectiveEndpointFamily(), cfg.DDNS.PreferStable())
				if cfg.DDNS.Interface != "" {
					fmt.Fprintf(app.Stdout, "interface:       %s\n", cfg.DDNS.Interface)
				}
			}
			fmt.Fprintf(app.Stdout, "token_source:    %s\n", tokens.SourceDescription())
			if hasHost {
				if addrErr != nil {
					fmt.Fprintf(app.Stdout, "detected_ip:     error: %v\n", addrErr)
				} else {
					if hostAddrSet.IPv4 != "" {
						fmt.Fprintf(app.Stdout, "detected_ipv4:   %s\n", hostAddrSet.IPv4)
					}
					if hostAddrSet.IPv6 != "" {
						fmt.Fprintf(app.Stdout, "detected_ipv6:   %s\n", hostAddrSet.IPv6)
					}
				}
			}
			if relayTargetsErr != nil {
				fmt.Fprintf(app.Stdout, "relay_ddns:      error: %v\n", relayTargetsErr)
			} else {
				for _, rt := range relayTargets {
					fmt.Fprintf(app.Stdout, "relay_ddns:      %s -> %s (relay=%s)\n",
						strings.Join(rt.Domains, ", "), relay.FormatDDNSAddrs(rt.IPv4, rt.IPv6), rt.RelayName)
				}
			}
			return nil
		},
	}
}
