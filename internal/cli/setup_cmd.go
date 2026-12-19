package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/host"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

func newSetupCmd(app *App) *cobra.Command {
	var (
		skipNM       bool
		skipFirewall bool
	)

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Reconcile config-driven runtime host state (IPv6 token, firewalld, and AmneziaWG sync)",
		Long: `Idempotently apply the config-dependent host settings from config.toml:
  1. Configure NetworkManager's static IPv6 interface ID token (if [host.ipv6_token] is enabled).
  2. Enable the "awg-manager" firewalld service (synced to server.listen_port/udp) in firewall_zone,
     isolate server.interface in the "awg-manager" zone, and reconcile the "awg-manager-forward" policy.
  3. Generate server keys (if missing), render <awg_dir>/<interface>.conf, and start or hot-sync awg-quick@<interface>.

Use --dry-run to preview planned changes without modifying the host.
Run "sudo systemctl enable awg-quick@<interface>" afterwards to start the VPN at boot.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !app.DryRun {
				if err := sysutil.RequireRoot(); err != nil {
					return err
				}
			}
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)
			outcomes, err := host.Setup(cmd.Context(), app.Runner, app.Inspector, cfg, store, host.SetupOptions{
				DryRun:       app.DryRun,
				SkipNM:       skipNM,
				SkipFirewall: skipFirewall,
			})
			if err != nil {
				return err
			}

			if app.JSONOutput {
				return app.writeJSON(outcomes)
			}
			tw := tabwriter.NewWriter(app.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "STEP\tSTATUS\tDETAIL")
			for _, o := range outcomes {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", o.Name, o.Status, o.Detail)
			}
			return tw.Flush()
		},
	}

	cmd.Flags().BoolVar(&skipNM, "skip-nm", false, "skip NetworkManager IPv6 token setup")
	cmd.Flags().BoolVar(&skipFirewall, "skip-firewall", false, "skip firewalld setup")
	return cmd
}
