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

// SetupOptions controls runtime host reconciliation behavior.
type SetupOptions struct {
	DryRun       bool
	SkipNM       bool
	SkipFirewall bool
}

// Setup reconciles config-driven runtime host state: optional NetworkManager IPv6 token,
// firewalld rules for the configured port/interface, and AmneziaWG server config sync.
// Static OS artifacts (sysctl.d, tmpfiles.d, systemd units) are managed by system packaging.
func Setup(
	ctx context.Context,
	runner sysutil.Runner,
	inspector awg.InterfaceInspector,
	cfg *config.Config,
	store *state.Store,
	opts SetupOptions,
) ([]StepOutcome, error) {
	var results []StepOutcome

	// 1. NetworkManager IPv6 token
	if opts.SkipNM {
		results = append(results, StepOutcome{Name: "ipv6-token", Status: "skipped", Detail: "--skip-nm"})
	} else {
		out, err := ApplyIPv6Token(ctx, runner, cfg.Host.IPv6Token, opts.DryRun)
		if err != nil {
			return results, err
		}
		results = append(results, out)
	}

	// 2. Firewalld
	if opts.SkipFirewall {
		results = append(results, StepOutcome{Name: "firewall", Status: "skipped", Detail: "--skip-firewall"})
	} else {
		out, err := ApplyFirewall(ctx, runner, cfg, opts.DryRun)
		if err != nil {
			return results, err
		}
		results = append(results, out)
	}

	// 3. AmneziaWG keys, config render, and live sync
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

	return results, nil
}
