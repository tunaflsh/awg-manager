package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ddns"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
	"github.com/tunaflsh/awg-manager/internal/relay"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// Build metadata injected via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// App holds shared CLI dependencies and global flags.
type App struct {
	ConfigPath string
	DryRun     bool
	JSONOutput bool

	Stdout        io.Writer
	Stderr        io.Writer
	Runner        sysutil.Runner
	Inspector     awg.InterfaceInspector
	Selector      netwatch.Selector
	Watcher       netwatch.Watcher
	DDNSProvider  ddns.Provider
	RelayProvider relay.CloudProvider
}

// NewDefaultApp constructs an App wired to real OS backends.
func NewDefaultApp() *App {
	return &App{
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		Runner:    sysutil.NewExecRunner(),
		Inspector: awg.NetInterfaceInspector{},
		Selector:  netwatch.KernelSelector{},
		Watcher:   netwatch.NetlinkWatcher{},
	}
}

// NewRootCmd builds the root Cobra command tree.
func NewRootCmd(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "awg-manager",
		Short:         "Manage an AmneziaWG VPN host, peers, obfuscation, UDP relays, and dynamic DNS",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(app.Stdout)
	root.SetErr(app.Stderr)

	root.PersistentFlags().StringVarP(&app.ConfigPath, "config", "c", "", "path to config.toml (default: $AWG_MANAGER_CONFIG, /etc/awg-manager/config.toml, $XDG_CONFIG_HOME/awg-manager/config.toml, ~/.config/awg-manager/config.toml)")
	root.PersistentFlags().BoolVar(&app.DryRun, "dry-run", false, "preview planned system changes without applying them")
	root.PersistentFlags().BoolVar(&app.JSONOutput, "json", false, "emit machine-readable JSON output where supported")

	root.AddCommand(
		newInitCmd(app),
		newSetupCmd(app),
		newDoctorCmd(app),
		newSyncCmd(app),
		newParamsCmd(app),
		newSeedCmd(app),
		newPeerCmd(app),
		newRelayCmd(app),
		newDDNSCmd(app),
		newVersionCmd(app),
	)
	return root
}

func (a *App) loadConfig() (*config.Config, string, error) {
	path, err := config.ResolvePath(a.ConfigPath)
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, path, wrapPermHint(err)
	}
	absPath, err := filepath.Abs(path)
	if err == nil {
		path = absPath
	}
	return cfg, path, nil
}

func (a *App) writeJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func wrapPermHint(err error) error {
	if err != nil && errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w (try running with sudo)", err)
	}
	return err
}
