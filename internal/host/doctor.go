package host

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ipalloc"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// CheckResult represents a single read-only diagnostic check from `doctor`.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "pass", "warn", "fail"
	Detail string `json:"detail"`
}

// DoctorOptions configures diagnostic checks.
type DoctorOptions struct {
	SysctlPaths SysctlPaths
}

// Doctor runs read-only health checks across binaries, kernel sysctl, AmneziaWG state/service,
// firewall rules, and DDNS configuration.
func Doctor(
	ctx context.Context,
	runner sysutil.Runner,
	inspector awg.InterfaceInspector,
	selector netwatch.Selector,
	cfg *config.Config,
	store *state.Store,
	opts DoctorOptions,
) []CheckResult {
	if opts.SysctlPaths.ProcV4 == "" {
		opts.SysctlPaths = DefaultSysctlPaths()
	}

	var checks []CheckResult

	// 1. Required binaries
	requiredBins := []string{"awg", "awg-quick", "systemctl"}
	if cfg.Host.IPv6Token.Enabled {
		requiredBins = append(requiredBins, "nmcli")
	}
	var missingBins []string
	for _, b := range requiredBins {
		if _, err := runner.LookPath(b); err != nil {
			missingBins = append(missingBins, b)
		}
	}
	if len(missingBins) > 0 {
		checks = append(checks, CheckResult{
			Name:   "binaries",
			Status: "fail",
			Detail: "missing required binaries: " + strings.Join(missingBins, ", "),
		})
	} else {
		checks = append(checks, CheckResult{
			Name:   "binaries",
			Status: "pass",
			Detail: "all required binaries present (" + strings.Join(requiredBins, ", ") + ")",
		})
	}

	// 2. Kernel IP forwarding
	if cfg.Host.ForwardV4() || cfg.Host.IPForwardV6 {
		if checkLiveForwarding(cfg.Host, opts.SysctlPaths) {
			checks = append(checks, CheckResult{Name: "ip-forward", Status: "pass", Detail: "kernel IP forwarding matches config"})
		} else {
			checks = append(checks, CheckResult{Name: "ip-forward", Status: "fail", Detail: "kernel IP forwarding is disabled (run `sudo awg-manager setup`)"})
		}
	}

	// 3. State store
	if info, err := os.Stat(store.Path()); err != nil {
		if os.IsNotExist(err) {
			checks = append(checks, CheckResult{Name: "state", Status: "warn", Detail: fmt.Sprintf("%s not initialized yet (run `sudo awg-manager sync`)", store.Path())})
		} else {
			checks = append(checks, CheckResult{Name: "state", Status: "warn", Detail: fmt.Sprintf("cannot inspect %s: %v", store.Path(), err)})
		}
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		checks = append(checks, CheckResult{Name: "state", Status: "warn", Detail: fmt.Sprintf("%s has mode %04o (recommend 0600)", store.Path(), perm)})
	} else {
		checks = append(checks, CheckResult{Name: "state", Status: "pass", Detail: fmt.Sprintf("%s present (mode %04o)", store.Path(), perm)})
	}

	// 4. Rendered AmneziaWG config
	awgConf := awg.InterfaceConfigPath(cfg)
	if info, err := os.Stat(awgConf); err != nil {
		if os.IsNotExist(err) {
			checks = append(checks, CheckResult{Name: "awg-config", Status: "warn", Detail: fmt.Sprintf("%s not rendered yet (run `sudo awg-manager sync`)", awgConf)})
		} else {
			checks = append(checks, CheckResult{Name: "awg-config", Status: "warn", Detail: fmt.Sprintf("cannot inspect %s: %v", awgConf, err)})
		}
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		checks = append(checks, CheckResult{Name: "awg-config", Status: "warn", Detail: fmt.Sprintf("%s has mode %04o (recommend 0600)", awgConf, perm)})
	} else {
		checks = append(checks, CheckResult{Name: "awg-config", Status: "pass", Detail: fmt.Sprintf("%s present (mode %04o)", awgConf, perm)})
	}

	// 5. AmneziaWG service and live interface
	unit := "awg-quick@" + cfg.Server.Interface
	active := runner.Run(ctx, "systemctl", "is-active", "--quiet", unit) == nil
	enabled := runner.Run(ctx, "systemctl", "is-enabled", "--quiet", unit) == nil
	if !active {
		checks = append(checks, CheckResult{Name: "awg-service", Status: "fail", Detail: fmt.Sprintf("%s is not active (enabled=%v)", unit, enabled)})
	} else {
		info, err := inspector.Inspect(cfg.Server.Interface)
		if err != nil {
			checks = append(checks, CheckResult{Name: "awg-service", Status: "fail", Detail: fmt.Sprintf("%s active but interface %s unreadable: %v", unit, cfg.Server.Interface, err)})
		} else {
			prefix, _ := cfg.SubnetPrefix()
			srvIP, _ := ipalloc.ServerIP(prefix)
			wantPrefix := netip.PrefixFrom(srvIP, prefix.Bits())
			ipOK := false
			for _, p := range info.Prefixes {
				if p == wantPrefix {
					ipOK = true
					break
				}
			}
			if !ipOK || info.MTU != cfg.Server.MTU {
				checks = append(checks, CheckResult{
					Name:   "awg-service",
					Status: "warn",
					Detail: fmt.Sprintf("%s active but live IP/MTU mismatch (mtu=%d want=%d, want %s)", unit, info.MTU, cfg.Server.MTU, wantPrefix),
				})
			} else if !enabled {
				checks = append(checks, CheckResult{Name: "awg-service", Status: "warn", Detail: fmt.Sprintf("%s active (%s, mtu=%d) but not enabled at boot", unit, wantPrefix, info.MTU)})
			} else {
				checks = append(checks, CheckResult{Name: "awg-service", Status: "pass", Detail: fmt.Sprintf("%s active & enabled (%s, mtu=%d)", unit, wantPrefix, info.MTU)})
			}
		}
	}

	// 6. Firewall
	checks = append(checks, CheckFirewall(ctx, runner, cfg))

	// 7. DDNS
	if cfg.DDNS.Enabled {
		addrs, err := selector.Select(cfg.DDNS.IPFamily, cfg.DDNS.Interface, cfg.DDNS.PreferStable())
		if err != nil {
			checks = append(checks, CheckResult{Name: "ddns-ip", Status: "fail", Detail: err.Error()})
		} else {
			checks = append(checks, CheckResult{
				Name:   "ddns-ip",
				Status: "pass",
				Detail: fmt.Sprintf("detected ipv4=%q ipv6=%q", addrs.IPv4, addrs.IPv6),
			})
		}
		checks = append(checks, checkDDNSToken(cfg.DDNS.Token))

		if cfg.DDNS.ServiceScope == "system" {
			if runner.Run(ctx, "systemctl", "is-active", "--quiet", DDNSServiceName) == nil {
				checks = append(checks, CheckResult{Name: "ddns-service", Status: "pass", Detail: DDNSServiceName + " is active"})
			} else {
				checks = append(checks, CheckResult{Name: "ddns-service", Status: "warn", Detail: DDNSServiceName + " is not active"})
			}
		}
	}

	return checks
}

func checkDDNSToken(t config.TokenConfig) CheckResult {
	switch {
	case t.Credential != "":
		credPath := t.EffectiveCredentialPath()
		if _, err := os.Stat(credPath); err != nil {
			return CheckResult{
				Name:   "ddns-token",
				Status: "warn",
				Detail: fmt.Sprintf("encrypted credential %s not found (create with `systemd-creds encrypt --name=%s`)", credPath, t.Credential),
			}
		}
		return CheckResult{Name: "ddns-token", Status: "pass", Detail: fmt.Sprintf("encrypted credential present at %s", credPath)}
	case t.File != "":
		info, err := os.Stat(t.File)
		if err != nil {
			return CheckResult{Name: "ddns-token", Status: "fail", Detail: fmt.Sprintf("token file %s unreadable: %v", t.File, err)}
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return CheckResult{Name: "ddns-token", Status: "warn", Detail: fmt.Sprintf("token file %s has wide mode %04o (recommend 0600)", t.File, perm)}
		}
		return CheckResult{Name: "ddns-token", Status: "pass", Detail: fmt.Sprintf("token file %s present (mode %04o)", t.File, info.Mode().Perm())}
	case t.Env != "":
		if strings.TrimSpace(os.Getenv(t.Env)) == "" {
			return CheckResult{Name: "ddns-token", Status: "warn", Detail: fmt.Sprintf("env var $%s is not set in current shell", t.Env)}
		}
		return CheckResult{Name: "ddns-token", Status: "pass", Detail: fmt.Sprintf("env var $%s is set", t.Env)}
	case len(t.Command) > 0:
		return CheckResult{Name: "ddns-token", Status: "pass", Detail: fmt.Sprintf("command backend configured (%s)", t.Command[0])}
	default:
		return CheckResult{Name: "ddns-token", Status: "fail", Detail: "no token source configured"}
	}
}
