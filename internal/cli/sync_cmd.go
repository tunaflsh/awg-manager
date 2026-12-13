package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

func newSyncCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Render server AmneziaWG config and hot-sync or restart the interface",
		Args:  cobra.NoArgs,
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
			params, err := obfuscation.Derive(cfg.Obfuscation)
			if err != nil {
				return err
			}

			store := state.NewStore(cfg.Server.StateDir)
			var st *state.State
			if app.DryRun {
				st, err = store.Load()
				if err != nil {
					return wrapPermHint(err)
				}
				if st.Server.PrivateKey == "" {
					if _, err := st.EnsureServerKeys(); err != nil {
						return err
					}
				}
			} else {
				if err := store.Update(func(s *state.State) error {
					_, err := s.EnsureServerKeys()
					return err
				}); err != nil {
					return wrapPermHint(err)
				}
				st, err = store.Load()
				if err != nil {
					return wrapPermHint(err)
				}
			}

			res, err := awg.Sync(cmd.Context(), app.Runner, app.Inspector, cfg, st, params, awg.SyncOptions{DryRun: app.DryRun})
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.writeJSON(res)
			}
			if res.DryRun {
				fmt.Fprintf(app.Stdout, "dry-run: would render %s and apply via %s\n", res.ConfigPath, res.Action)
			} else {
				fmt.Fprintf(app.Stdout, "synced %s via %s\n", res.ConfigPath, res.Action)
			}
			return nil
		},
	}
}
