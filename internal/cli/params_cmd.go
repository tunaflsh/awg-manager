package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/wgcrypto"
)

func newParamsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "params",
		Short: "Print derived (or overridden) AmneziaWG obfuscation parameters",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg, _, err := app.loadConfig()
			if err != nil {
				return err
			}
			params, err := obfuscation.Derive(cfg.Obfuscation)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.writeJSON(params)
			}
			_, err = fmt.Fprint(app.Stdout, params.FormatINI())
			return err
		},
	}
}

func newSeedCmd(app *App) *cobra.Command {
	var raw bool
	cmd := &cobra.Command{
		Use:   "seed",
		Short: "Generate a random hex seed for [obfuscation].seed",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			seed, err := wgcrypto.GenerateSeed()
			if err != nil {
				return err
			}
			if app.JSONOutput {
				return app.writeJSON(map[string]string{"seed": seed})
			}
			if raw {
				_, err = fmt.Fprintln(app.Stdout, seed)
				return err
			}
			_, err = fmt.Fprintf(app.Stdout, "seed = %q\n", seed)
			return err
		},
	}
	cmd.Flags().BoolVar(&raw, "raw", false, "print only the hex seed without TOML assignment")
	return cmd
}

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print build version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if app.JSONOutput {
				return app.writeJSON(map[string]string{
					"version": Version,
					"commit":  Commit,
					"date":    Date,
				})
			}
			_, err := fmt.Fprintf(app.Stdout, "awg-manager %s (commit %s, built %s)\n", Version, Commit, Date)
			return err
		},
	}
}
