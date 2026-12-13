package host

import (
	"context"
	"fmt"

	"github.com/tunaflsh/awg-manager/internal/awg"
	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/obfuscation"
	"github.com/tunaflsh/awg-manager/internal/state"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// StepOutcome describes the result of a single idempotent setup step.
type StepOutcome struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "changed", "skipped", "planned"
	Detail string `json:"detail"`
}

// SetupOptions controls host provisioning behavior.
type SetupOptions struct {
	ConfigPath   string
	BinaryPath   string
	DryRun       bool
	SkipSysctl   bool
	SkipNM       bool
	SkipFirewall bool
	SkipSystemd  bool

	SysctlPaths  SysctlPaths
	SystemdPaths SystemdPaths
}

// Setup orchestrates idempotent host provisioning for an AmneziaWG server.
func Setup(
	ctx context.Context,
	runner sysutil.Runner,
	inspector awg.InterfaceInspector,
	cfg *config.Config,
	store *state.Store,
	opts SetupOptions,
) ([]StepOutcome, error) {
	if opts.SysctlPaths.EtcFile == "" {
		opts.SysctlPaths = DefaultSysctlPaths()
	}
	if opts.SystemdPaths.SystemEtcDir == "" {
		opts.SystemdPaths = DefaultSystemdPaths()
	}

	var results []StepOutcome

	// 1. Sysctl IP forwarding
	if opts.SkipSysctl {
		results = append(results, StepOutcome{Name: "sysctl", Status: "skipped", Detail: "--skip-sysctl"})
	} else {
		out, err := ApplySysctl(ctx, runner, cfg.Host, opts.SysctlPaths, opts.DryRun)
		if err != nil {
			return results, err
		}
		results = append(results, out)
	}

	// 2. NetworkManager IPv6 token
	if opts.SkipNM {
		results = append(results, StepOutcome{Name: "ipv6-token", Status: "skipped", Detail: "--skip-nm"})
	} else {
		out, err := ApplyIPv6Token(ctx, runner, cfg.Host.IPv6Token, opts.DryRun)
		if err != nil {
			return results, err
		}
		results = append(results, out)
	}

	// 3. Firewalld
	if opts.SkipFirewall {
		results = append(results, StepOutcome{Name: "firewall", Status: "skipped", Detail: "--skip-firewall"})
	} else {
		out, err := ApplyFirewall(ctx, runner, cfg, opts.DryRun)
		if err != nil {
			return results, err
		}
		results = append(results, out)
	}

	// 4. AmneziaWG keys, config render, sync, and systemd enable
	params, err := obfuscation.Derive(cfg.Obfuscation)
	if err != nil {
		return results, fmt.Errorf("derive obfuscation parameters: %w", err)
	}

	var st *state.State
	if opts.DryRun {
		st, err = store.Load()
		if err != nil {
			return results, err
		}
		if st.Server.PrivateKey == "" {
			// Populate ephemeral placeholder keys for dry-run planning without mutating state.
			if _, err := st.EnsureServerKeys(); err != nil {
				return results, err
			}
		}
	} else {
		if err := store.Update(func(s *state.State) error {
			_, err := s.EnsureServerKeys()
			return err
		}); err != nil {
			return results, err
		}
		st, err = store.Load()
		if err != nil {
			return results, err
		}
	}

	syncRes, err := awg.Sync(ctx, runner, inspector, cfg, st, params, awg.SyncOptions{DryRun: opts.DryRun})
	if err != nil {
		return results, err
	}
	if opts.DryRun {
		results = append(results, StepOutcome{
			Name:   "awg-sync",
			Status: "planned",
			Detail: fmt.Sprintf("would write %s and apply via %s", syncRes.ConfigPath, syncRes.Action),
		})
	} else {
		results = append(results, StepOutcome{
			Name:   "awg-sync",
			Status: "changed",
			Detail: fmt.Sprintf("rendered %s and applied via %s", syncRes.ConfigPath, syncRes.Action),
		})
	}

	if opts.SkipSystemd {
		results = append(results, StepOutcome{Name: "awg-service", Status: "skipped", Detail: "--skip-systemd"})
		results = append(results, StepOutcome{Name: "ddns-service", Status: "skipped", Detail: "--skip-systemd"})
		return results, nil
	}

	awgUnit := "awg-quick@" + cfg.Server.Interface
	if err := runner.Run(ctx, "systemctl", "is-enabled", "--quiet", awgUnit); err == nil {
		results = append(results, StepOutcome{Name: "awg-service", Status: "ok", Detail: fmt.Sprintf("%s already enabled", awgUnit)})
	} else if opts.DryRun {
		results = append(results, StepOutcome{Name: "awg-service", Status: "planned", Detail: fmt.Sprintf("would enable %s", awgUnit)})
	} else {
		if err := runner.Run(ctx, "systemctl", "enable", awgUnit); err != nil {
			return results, fmt.Errorf("enable %s: %w", awgUnit, err)
		}
		results = append(results, StepOutcome{Name: "awg-service", Status: "changed", Detail: fmt.Sprintf("enabled %s", awgUnit)})
	}

	// 5. DDNS systemd service
	ddnsOut, err := ApplyDDNSService(ctx, runner, cfg, opts.BinaryPath, opts.ConfigPath, opts.SystemdPaths, opts.DryRun)
	if err != nil {
		return results, err
	}
	results = append(results, ddnsOut)

	return results, nil
}
