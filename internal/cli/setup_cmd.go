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
		skipSysctl   bool
		skipNM       bool
		skipFirewall bool
		skipSystemd  bool
	)

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Idempotently configure host networking, firewall, AmneziaWG service, and DDNS",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !app.DryRun {
				if err := sysutil.RequireRoot(); err != nil {
					return err
				}
			}
			cfg, cfgPath, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)
			outcomes, err := host.Setup(cmd.Context(), app.Runner, app.Inspector, cfg, store, host.SetupOptions{
				ConfigPath:   cfgPath,
				BinaryPath:   currentBinaryPath(),
				DryRun:       app.DryRun,
				SkipSysctl:   skipSysctl,
				SkipNM:       skipNM,
				SkipFirewall: skipFirewall,
				SkipSystemd:  skipSystemd,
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

	cmd.Flags().BoolVar(&skipSysctl, "skip-sysctl", false, "skip sysctl IP forwarding setup")
	cmd.Flags().BoolVar(&skipNM, "skip-nm", false, "skip NetworkManager IPv6 token setup")
	cmd.Flags().BoolVar(&skipFirewall, "skip-firewall", false, "skip firewalld setup")
	cmd.Flags().BoolVar(&skipSystemd, "skip-systemd", false, "skip systemd unit enablement and DDNS service setup")
	return cmd
}
