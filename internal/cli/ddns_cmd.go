package cli

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/ddns"
)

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
			provider := ddns.NewDuckDNSProvider()
			tokens := ddns.NewTokenResolver(cfg.DDNS.Token, app.Runner, logger)
			daemon := ddns.NewDaemon(cfg.DDNS, provider, tokens, app.Selector, app.Watcher, logger)

			sighup := make(chan os.Signal, 1)
			signal.Notify(sighup, syscall.SIGHUP)
			defer signal.Stop(sighup)

			return daemon.Run(cmd.Context(), sighup)
		},
	}
}

func newDDNSOnceCmd(app *App) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "once",
		Short: "Perform a single DDNS check and update",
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
			provider := ddns.NewDuckDNSProvider()
			tokens := ddns.NewTokenResolver(cfg.DDNS.Token, app.Runner, logger)
			daemon := ddns.NewDaemon(cfg.DDNS, provider, tokens, app.Selector, app.Watcher, logger)

			out, err := daemon.RunOnce(cmd.Context(), force)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.writeJSON(out)
			}
			fmt.Fprintf(app.Stdout, "ok (updated=%v, ipv4=%q, ipv6=%q): %s\n", out.Updated, out.Addresses.IPv4, out.Addresses.IPv6, out.Message)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", true, "force an update request to the provider")
	return cmd
}

func newDDNSStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Inspect configured DDNS settings and currently detected global IP address(es)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			logger := slog.New(slog.NewTextHandler(app.Stderr, nil))
			tokens := ddns.NewTokenResolver(cfg.DDNS.Token, app.Runner, logger)
			addrs, addrErr := app.Selector.Select(cfg.DDNS.IPFamily, cfg.DDNS.Interface, cfg.DDNS.PreferStable())

			status := map[string]any{
				"enabled":            cfg.DDNS.Enabled,
				"provider":           cfg.DDNS.Provider,
				"domains":            cfg.DDNS.Domains,
				"ip_family":          cfg.DDNS.IPFamily,
				"interface":          cfg.DDNS.Interface,
				"prefer_stable_ipv6": cfg.DDNS.PreferStable(),
				"token_source":       tokens.SourceDescription(),
				"addresses":          addrs,
			}
			if addrErr != nil {
				status["address_error"] = addrErr.Error()
			}

			if app.JSONOutput {
				return app.writeJSON(status)
			}
			fmt.Fprintf(app.Stdout, "enabled:       %v\n", cfg.DDNS.Enabled)
			fmt.Fprintf(app.Stdout, "provider:      %s\n", cfg.DDNS.Provider)
			fmt.Fprintf(app.Stdout, "domains:       %s\n", strings.Join(cfg.DDNS.Domains, ", "))
			fmt.Fprintf(app.Stdout, "ip_family:     %s (prefer_stable_ipv6=%v)\n", cfg.DDNS.IPFamily, cfg.DDNS.PreferStable())
			if cfg.DDNS.Interface != "" {
				fmt.Fprintf(app.Stdout, "interface:     %s\n", cfg.DDNS.Interface)
			}
			fmt.Fprintf(app.Stdout, "token_source:  %s\n", tokens.SourceDescription())
			if addrErr != nil {
				fmt.Fprintf(app.Stdout, "detected_ip:   error: %v\n", addrErr)
			} else {
				if addrs.IPv4 != "" {
					fmt.Fprintf(app.Stdout, "detected_ipv4: %s\n", addrs.IPv4)
				}
				if addrs.IPv6 != "" {
					fmt.Fprintf(app.Stdout, "detected_ipv6: %s\n", addrs.IPv6)
				}
			}
			return nil
		},
	}
}
