package host

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/ipalloc"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

const defaultProcIPForwardV4 = "/proc/sys/net/ipv4/ip_forward"

// CheckResult represents a single read-only diagnostic check from `doctor`.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "pass", "warn", "fail"
	Detail string `json:"detail"`
}

// DoctorOptions configures diagnostic checks.
type DoctorOptions struct {
	ProcIPForwardV4 string
}

// Doctor runs read-only health checks across binaries, kernel forwarding, AmneziaWG state/service,
// firewall rules, NetworkManager IPv6 token, and DDNS configuration.
func Doctor(
	ctx context.Context,
	runner sysutil.Runner,
	inspector awg.InterfaceInspector,
	selector netwatch.Selector,
	cfg *config.Config,
	store *state.Store,
	opts DoctorOptions,
) []CheckResult {
	procForwardV4 := opts.ProcIPForwardV4
	if procForwardV4 == "" {
		procForwardV4 = defaultProcIPForwardV4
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

	// 2. Kernel IPv4 forwarding (normally enabled via /usr/lib/sysctl.d/30-awg-manager.conf)
	if raw, err := os.ReadFile(procForwardV4); err == nil && strings.TrimSpace(string(raw)) == "1" {
		checks = append(checks, CheckResult{Name: "ip-forward", Status: "pass", Detail: "net.ipv4.ip_forward = 1"})
	} else {
		checks = append(checks, CheckResult{Name: "ip-forward", Status: "fail", Detail: "net.ipv4.ip_forward is not enabled (install sysctl.d/30-awg-manager.conf and run `sudo sysctl --system`)"})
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

	// 6. Firewall & NetworkManager IPv6 token
	checks = append(checks, CheckFirewall(ctx, runner, cfg))
	if cfg.Host.IPv6Token.Enabled {
		checks = append(checks, CheckIPv6Token(ctx, runner, cfg.Host.IPv6Token))
	}

	// 7. DDNS
	if cfg.DDNS.Enabled {
		if len(cfg.DDNS.Domains) > 0 {
			addrs, err := selector.Select(cfg.Server.EffectiveEndpointFamily(), cfg.DDNS.Interface, cfg.DDNS.PreferStable())
			if err != nil {
				checks = append(checks, CheckResult{Name: "ddns-ip", Status: "fail", Detail: err.Error()})
			} else {
				checks = append(checks, CheckResult{
					Name:   "ddns-ip",
					Status: "pass",
					Detail: fmt.Sprintf("detected ipv4=%q ipv6=%q", addrs.IPv4, addrs.IPv6),
				})
			}
		}
		checks = append(checks, checkToken("ddns-token", runner, cfg.DDNS.Token))
	}

	// 8. Relay provider tokens
	for _, name := range cfg.RelayNames() {
		r := cfg.Relays[name]
		if r.HasToken() {
			checks = append(checks, checkToken("relay-token:"+name, runner, r.Token))
		}
	}

	return checks
}

func checkToken(checkName string, runner sysutil.Runner, t config.TokenConfig) CheckResult {
	switch {
	case t.Credential != "":
		dirs := []string{"/etc/credstore.encrypted", "/run/credstore.encrypted", "/usr/lib/credstore.encrypted"}
		var (
			permErr  error
			permPath string
		)
		for _, dir := range dirs {
			p := filepath.Join(dir, t.Credential)
			if _, err := os.Stat(p); err == nil {
				if strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")) == "" {
					if _, lookErr := runner.LookPath("systemd-creds"); lookErr != nil {
						return CheckResult{Name: checkName, Status: "warn", Detail: fmt.Sprintf("encrypted credential present at %s but systemd-creds not found in PATH", p)}
					}
				}
				return CheckResult{Name: checkName, Status: "pass", Detail: fmt.Sprintf("encrypted credential present at %s", p)}
			} else if errors.Is(err, os.ErrPermission) && permErr == nil {
				permErr = err
				permPath = p
			}
		}
		if permErr != nil {
			return CheckResult{
				Name:   checkName,
				Status: "warn",
				Detail: fmt.Sprintf("cannot inspect %s: %v (try running with sudo)", permPath, permErr),
			}
		}
		return CheckResult{
			Name:   checkName,
			Status: "warn",
			Detail: fmt.Sprintf("encrypted credential %q not found in /etc/credstore.encrypted", t.Credential),
		}
	case t.File != "":
		info, err := os.Stat(t.File)
		if err != nil {
			return CheckResult{Name: checkName, Status: "fail", Detail: fmt.Sprintf("token file %s unreadable: %v", t.File, err)}
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return CheckResult{Name: checkName, Status: "warn", Detail: fmt.Sprintf("token file %s has wide mode %04o (recommend 0600)", t.File, perm)}
		}
		return CheckResult{Name: checkName, Status: "pass", Detail: fmt.Sprintf("token file %s present (mode %04o)", t.File, info.Mode().Perm())}
	case t.Env != "":
		if strings.TrimSpace(os.Getenv(t.Env)) == "" {
			return CheckResult{Name: checkName, Status: "warn", Detail: fmt.Sprintf("env var $%s is not set in current shell", t.Env)}
		}
		return CheckResult{Name: checkName, Status: "pass", Detail: fmt.Sprintf("env var $%s is set", t.Env)}
	case len(t.Command) > 0:
		if _, err := runner.LookPath(t.Command[0]); err != nil {
			return CheckResult{Name: checkName, Status: "fail", Detail: fmt.Sprintf("token command binary %q not found in PATH", t.Command[0])}
		}
		return CheckResult{Name: checkName, Status: "pass", Detail: fmt.Sprintf("command backend configured (%s)", t.Command[0])}
	default:
		return CheckResult{Name: checkName, Status: "fail", Detail: "no token source configured"}
	}
}
