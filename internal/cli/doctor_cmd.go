package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/host"
	"github.com/tunaflsh/awg-manager/internal/state"
)

func newDoctorCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Run read-only diagnostics on host configuration, interface, firewall, and DDNS",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			store := state.NewStore(cfg.Server.StateDir)
			checks := host.Doctor(cmd.Context(), app.Runner, app.Inspector, app.Selector, cfg, store, host.DoctorOptions{})

			failed := 0
			for _, c := range checks {
				if c.Status == "fail" {
					failed++
				}
			}

			if app.JSONOutput {
				if err := app.writeJSON(checks); err != nil {
					return err
				}
			} else {
				tw := tabwriter.NewWriter(app.Stdout, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
				for _, c := range checks {
					fmt.Fprintf(tw, "[%s]\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
				}
				if err := tw.Flush(); err != nil {
					return err
				}
			}

			if failed > 0 {
				return fmt.Errorf("%d diagnostic check(s) failed", failed)
			}
			return nil
		},
	}
}
