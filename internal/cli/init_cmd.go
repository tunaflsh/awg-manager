package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
	"github.com/tunaflsh/awg-manager/internal/wgcrypto"
)

func newInitCmd(app *App) *cobra.Command {
	var (
		opts  config.TemplateOptions
		force bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a starter config.toml with a fresh cryptographic seed",
		Long: `Write a starter TOML configuration file populated with defaults and a fresh
256-bit cryptographic seed for deriving AmneziaWG obfuscation parameters.

Target path:
  - --config PATH, if specified
  - /etc/awg-manager/config.toml when run as root (sudo)
  - $XDG_CONFIG_HOME/awg-manager/config.toml (or ~/.config/awg-manager/config.toml) otherwise

This command only writes config.toml and refuses to overwrite an existing file
unless --force is passed. It does not generate WireGuard keys or modify firewall,
network, or systemd state; run "sudo awg-manager setup" after reviewing the file.`,
		Example: `  sudo awg-manager init --endpoint vpn.example.org
  sudo awg-manager init --endpoint myhost.duckdns.org --ddns-domain myhost`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target := app.ConfigPath
			if target == "" {
				if os.Geteuid() == 0 {
					target = config.DefaultSystemConfigPath
				} else if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
					target = filepath.Join(xdg, "awg-manager", "config.toml")
				} else if home, err := os.UserHomeDir(); err == nil {
					target = filepath.Join(home, ".config", "awg-manager", "config.toml")
				} else {
					target = "config.toml"
				}
			}

			if !force {
				if _, err := os.Stat(target); err == nil {
					return fmt.Errorf("%s already exists (pass --force to overwrite)", target)
				}
			}

			seed, err := wgcrypto.GenerateSeed()
			if err != nil {
				return err
			}
			opts.Seed = seed
			rendered := config.RenderTemplate(opts)

			// Sanity-check generated config against parser & validator.
			if _, err := config.Parse([]byte(rendered)); err != nil {
				return fmt.Errorf("generated config is invalid: %w", err)
			}

			if app.DryRun {
				if app.JSONOutput {
					return app.writeJSON(map[string]any{"dry_run": true, "path": target})
				}
				fmt.Fprintf(app.Stdout, "dry-run: would write %s\n", target)
				return nil
			}

			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return wrapPermHint(err)
			}
			if err := sysutil.WriteFileAtomic(target, []byte(rendered), 0o644); err != nil {
				return wrapPermHint(err)
			}

			if app.JSONOutput {
				return app.writeJSON(map[string]any{
					"path": target,
					"seed": seed,
				})
			}
			fmt.Fprintf(app.Stdout, "wrote %s\n", target)
			return nil
		},
	}

	def := config.Default()
	cmd.Flags().StringVar(&opts.Interface, "interface", def.Server.Interface, "AmneziaWG interface name")
	cmd.Flags().StringVar(&opts.Subnet, "subnet", def.Server.Subnet, "IPv4 VPN CIDR subnet")
	cmd.Flags().IntVar(&opts.ListenPort, "port", def.Server.ListenPort, "UDP listen port")
	cmd.Flags().IntVar(&opts.MTU, "mtu", def.Server.MTU, "interface MTU")
	cmd.Flags().StringVar(&opts.Endpoint, "endpoint", "vpn.example.org", "public endpoint hostname or IP")
	cmd.Flags().StringVar(&opts.EndpointFamily, "endpoint-family", def.Server.EndpointFamily, "outer transport IP family of server.endpoint: ipv4, ipv6, or dual")
	cmd.Flags().StringVar(&opts.StateDir, "state-dir", def.Server.StateDir, "machine-local state directory")
	cmd.Flags().StringVar(&opts.AWGDir, "awg-dir", def.Server.AWGDir, "directory for rendered awg-quick configs")
	cmd.Flags().StringVar(&opts.Firewall, "firewall", def.Host.Firewall, "firewall backend (firewalld or none)")
	cmd.Flags().StringVar(&opts.FirewallZone, "firewall-zone", def.Host.FirewallZone, "firewalld zone name")
	cmd.Flags().StringVar(&opts.DDNSDomain, "ddns-domain", "", "optional DuckDNS subdomain (enables [ddns] with systemd-creds)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config file")
	return cmd
}
