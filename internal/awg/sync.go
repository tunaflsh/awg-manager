package awg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ipalloc"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// InterfaceInfo describes live interface settings checked before choosing hot-sync vs restart.
type InterfaceInfo struct {
	MTU      int
	Prefixes []netip.Prefix
}

// InterfaceInspector queries live OS network interface state.
type InterfaceInspector interface {
	Inspect(iface string) (InterfaceInfo, error)
}

// NetInterfaceInspector implements InterfaceInspector using Go's net package.
type NetInterfaceInspector struct{}

// Inspect reads the interface's MTU and assigned IP prefixes.
func (NetInterfaceInspector) Inspect(iface string) (InterfaceInfo, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return InterfaceInfo{}, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return InterfaceInfo{}, err
	}
	info := InterfaceInfo{MTU: ifi.MTU}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			info.Prefixes = append(info.Prefixes, p)
		}
	}
	return info, nil
}

// SyncOptions controls Sync execution behavior.
type SyncOptions struct {
	DryRun bool
}

// SyncAction describes how the AmneziaWG interface was (or would be) updated.
type SyncAction string

const (
	ActionSyncconf SyncAction = "syncconf"
	ActionRestart  SyncAction = "restart"
)

// SyncResult reports the outcome of Sync.
type SyncResult struct {
	ConfigPath string     `json:"config_path"`
	Action     SyncAction `json:"action"`
	DryRun     bool       `json:"dry_run"`
}

// InterfaceConfigPath returns the rendered awg-quick config file path.
func InterfaceConfigPath(cfg *config.Config) string {
	return filepath.Join(cfg.Server.AWGDir, cfg.Server.Interface+".conf")
}

// CanHotSync reports whether awg-quick@<iface> is active and its live IP/MTU match cfg,
// meaning `awg syncconf` can update keys/peers/obfuscation without restarting the interface.
func CanHotSync(ctx context.Context, runner sysutil.Runner, inspector InterfaceInspector, cfg *config.Config) bool {
	unit := "awg-quick@" + cfg.Server.Interface
	if err := runner.Run(ctx, "systemctl", "is-active", "--quiet", unit); err != nil {
		return false
	}
	prefix, err := cfg.SubnetPrefix()
	if err != nil {
		return false
	}
	srvIP, err := ipalloc.ServerIP(prefix)
	if err != nil {
		return false
	}
	wantPrefix := netip.PrefixFrom(srvIP, prefix.Bits())

	info, err := inspector.Inspect(cfg.Server.Interface)
	if err != nil {
		return false
	}
	if info.MTU != cfg.Server.MTU {
		return false
	}
	for _, p := range info.Prefixes {
		if p == wantPrefix {
			return true
		}
	}
	return false
}

// Sync renders <awg_dir>/<interface>.conf atomically (0600) and applies it via either
// zero-downtime `awg syncconf` or `systemctl restart awg-quick@<interface>`.
func Sync(
	ctx context.Context,
	runner sysutil.Runner,
	inspector InterfaceInspector,
	cfg *config.Config,
	st *state.State,
	params obfuscation.Params,
	opts SyncOptions,
) (SyncResult, error) {
	fullConf, err := RenderServerConfig(cfg, st, params)
	if err != nil {
		return SyncResult{}, err
	}
	strippedConf, err := RenderStrippedConfig(cfg, st, params)
	if err != nil {
		return SyncResult{}, err
	}

	confPath := InterfaceConfigPath(cfg)
	action := ActionRestart
	if CanHotSync(ctx, runner, inspector, cfg) {
		action = ActionSyncconf
	}

	res := SyncResult{
		ConfigPath: confPath,
		Action:     action,
		DryRun:     opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}

	if err := sysutil.EnsureDir(cfg.Server.AWGDir, 0o700); err != nil {
		return res, err
	}
	if err := sysutil.WriteFileAtomic(confPath, []byte(fullConf), 0o600); err != nil {
		return res, err
	}

	if action == ActionSyncconf {
		if _, err := runner.RunWithStdin(ctx, strings.NewReader(strippedConf), "awg", "syncconf", cfg.Server.Interface, "/dev/stdin"); err != nil {
			return res, fmt.Errorf("hot-sync %s: %w", cfg.Server.Interface, err)
		}
		return res, nil
	}

	unit := "awg-quick@" + cfg.Server.Interface
	if err := runner.Run(ctx, "systemctl", "restart", unit); err != nil {
		return res, fmt.Errorf("restart %s: %w", unit, err)
	}
	return res, nil
}
