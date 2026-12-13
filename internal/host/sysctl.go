package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// SysctlPaths allows overriding system sysctl locations in tests.
type SysctlPaths struct {
	EtcFile    string
	UsrLibFile string
	ProcV4     string
	ProcV6     string
}

// DefaultSysctlPaths returns standard Linux sysctl paths.
func DefaultSysctlPaths() SysctlPaths {
	return SysctlPaths{
		EtcFile:    "/etc/sysctl.d/30-awg-manager.conf",
		UsrLibFile: "/usr/lib/sysctl.d/30-awg-manager.conf",
		ProcV4:     "/proc/sys/net/ipv4/ip_forward",
		ProcV6:     "/proc/sys/net/ipv6/conf/all/forwarding",
	}
}

// DesiredSysctlContent renders the sysctl drop-in content for cfg.
func DesiredSysctlContent(cfg config.HostConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by awg-manager\n")
	if cfg.ForwardV4() {
		b.WriteString("net.ipv4.ip_forward = 1\n")
	}
	if cfg.IPForwardV6 {
		b.WriteString("net.ipv6.conf.all.forwarding = 1\n")
	}
	return b.String()
}

// ApplySysctl idempotently ensures IP forwarding sysctl settings are configured and active.
// If a distro package already provides matching settings in /usr/lib/sysctl.d, it avoids duplicating into /etc/sysctl.d.
func ApplySysctl(ctx context.Context, runner sysutil.Runner, cfg config.HostConfig, paths SysctlPaths, dryRun bool) (StepOutcome, error) {
	if !cfg.ForwardV4() && !cfg.IPForwardV6 {
		return StepOutcome{Name: "sysctl", Status: "skipped", Detail: "IP forwarding disabled in config"}, nil
	}

	want := DesiredSysctlContent(cfg)
	liveOK := checkLiveForwarding(cfg, paths)

	// Respect package-owned /usr/lib/sysctl.d drop-in when it already declares all required keys.
	if _, err := os.Stat(paths.EtcFile); os.IsNotExist(err) {
		if usrRaw, err := os.ReadFile(paths.UsrLibFile); err == nil && sysctlContainsDesired(string(usrRaw), cfg) {
			if liveOK {
				return StepOutcome{Name: "sysctl", Status: "ok", Detail: fmt.Sprintf("satisfied by %s", paths.UsrLibFile)}, nil
			}
			if dryRun {
				return StepOutcome{Name: "sysctl", Status: "planned", Detail: "would run `sysctl --system`"}, nil
			}
			if err := runner.Run(ctx, "sysctl", "--system"); err != nil {
				return StepOutcome{}, fmt.Errorf("apply sysctl: %w", err)
			}
			return StepOutcome{Name: "sysctl", Status: "changed", Detail: "reloaded sysctl settings"}, nil
		}
	}

	existing, err := os.ReadFile(paths.EtcFile)
	fileMatches := err == nil && string(existing) == want
	if fileMatches && liveOK {
		return StepOutcome{Name: "sysctl", Status: "ok", Detail: fmt.Sprintf("%s already up to date", paths.EtcFile)}, nil
	}

	if dryRun {
		if !fileMatches {
			return StepOutcome{Name: "sysctl", Status: "planned", Detail: fmt.Sprintf("would write %s and run `sysctl --system`", paths.EtcFile)}, nil
		}
		return StepOutcome{Name: "sysctl", Status: "planned", Detail: "would run `sysctl --system`"}, nil
	}

	if !fileMatches {
		if err := sysutil.EnsureDir(filepath.Dir(paths.EtcFile), 0o755); err != nil {
			return StepOutcome{}, err
		}
		if err := sysutil.WriteFileAtomic(paths.EtcFile, []byte(want), 0o644); err != nil {
			return StepOutcome{}, err
		}
	}
	if err := runner.Run(ctx, "sysctl", "--system"); err != nil {
		return StepOutcome{}, fmt.Errorf("apply sysctl: %w", err)
	}
	return StepOutcome{Name: "sysctl", Status: "changed", Detail: fmt.Sprintf("configured %s and reloaded sysctl", paths.EtcFile)}, nil
}

func checkLiveForwarding(cfg config.HostConfig, paths SysctlPaths) bool {
	if cfg.ForwardV4() {
		raw, err := os.ReadFile(paths.ProcV4)
		if err != nil || strings.TrimSpace(string(raw)) != "1" {
			return false
		}
	}
	if cfg.IPForwardV6 {
		raw, err := os.ReadFile(paths.ProcV6)
		if err != nil || strings.TrimSpace(string(raw)) != "1" {
			return false
		}
	}
	return true
}

func sysctlContainsDesired(content string, cfg config.HostConfig) bool {
	hasKV := func(key, val string) bool {
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(k) == key && strings.TrimSpace(v) == val {
				return true
			}
		}
		return false
	}
	if cfg.ForwardV4() && !hasKV("net.ipv4.ip_forward", "1") {
		return false
	}
	if cfg.IPForwardV6 && !hasKV("net.ipv6.conf.all.forwarding", "1") {
		return false
	}
	return true
}
