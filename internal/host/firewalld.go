package host

import (
	"context"
	"fmt"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// ApplyFirewall idempotently configures the host firewall according to cfg.Host.Firewall.
func ApplyFirewall(ctx context.Context, runner sysutil.Runner, cfg *config.Config, dryRun bool) (StepOutcome, error) {
	if cfg.Host.Firewall == "none" {
		return StepOutcome{Name: "firewall", Status: "skipped", Detail: "host.firewall = none"}, nil
	}
	if cfg.Host.Firewall != "firewalld" {
		return StepOutcome{}, fmt.Errorf("unsupported firewall backend %q", cfg.Host.Firewall)
	}

	zone := cfg.Host.FirewallZone
	portSpec := fmt.Sprintf("%d/udp", cfg.Server.ListenPort)
	iface := cfg.Server.Interface

	type rule struct {
		desc      string
		queryArgs []string
		addArgs   []string
	}
	rules := []rule{
		{
			desc:      fmt.Sprintf("port %s", portSpec),
			queryArgs: []string{"--permanent", "--zone=" + zone, "--query-port=" + portSpec},
			addArgs:   []string{"--permanent", "--zone=" + zone, "--add-port=" + portSpec},
		},
		{
			desc:      "masquerade",
			queryArgs: []string{"--permanent", "--zone=" + zone, "--query-masquerade"},
			addArgs:   []string{"--permanent", "--zone=" + zone, "--add-masquerade"},
		},
		{
			desc:      fmt.Sprintf("interface %s", iface),
			queryArgs: []string{"--permanent", "--zone=" + zone, "--query-interface=" + iface},
			addArgs:   []string{"--permanent", "--zone=" + zone, "--add-interface=" + iface},
		},
	}

	var missing []rule
	for _, r := range rules {
		if err := runner.Run(ctx, "firewall-cmd", r.queryArgs...); err != nil {
			missing = append(missing, r)
		}
	}

	if len(missing) == 0 {
		return StepOutcome{
			Name:   "firewall",
			Status: "ok",
			Detail: fmt.Sprintf("firewalld zone %q already has %s, masquerade, and %s", zone, portSpec, iface),
		}, nil
	}

	descs := make([]string, len(missing))
	for i, m := range missing {
		descs[i] = m.desc
	}
	if dryRun {
		return StepOutcome{
			Name:   "firewall",
			Status: "planned",
			Detail: fmt.Sprintf("would add to firewalld zone %q: %s and reload", zone, strings.Join(descs, ", ")),
		}, nil
	}

	for _, m := range missing {
		if err := runner.Run(ctx, "firewall-cmd", m.addArgs...); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add %s: %w", m.desc, err)
		}
	}
	if err := runner.Run(ctx, "firewall-cmd", "--reload"); err != nil {
		return StepOutcome{}, fmt.Errorf("firewalld reload: %w", err)
	}
	return StepOutcome{
		Name:   "firewall",
		Status: "changed",
		Detail: fmt.Sprintf("added to firewalld zone %q: %s and reloaded", zone, strings.Join(descs, ", ")),
	}, nil
}

// CheckFirewall inspects permanent firewalld rules for doctor diagnostics.
func CheckFirewall(ctx context.Context, runner sysutil.Runner, cfg *config.Config) CheckResult {
	if cfg.Host.Firewall == "none" {
		return CheckResult{Name: "firewall", Status: "pass", Detail: "firewall management disabled (none)"}
	}
	if _, err := runner.LookPath("firewall-cmd"); err != nil {
		return CheckResult{Name: "firewall", Status: "fail", Detail: "firewall-cmd not found in PATH"}
	}
	if err := runner.Run(ctx, "firewall-cmd", "--state"); err != nil {
		return CheckResult{Name: "firewall", Status: "fail", Detail: "firewalld is not running"}
	}

	zone := cfg.Host.FirewallZone
	portSpec := fmt.Sprintf("%d/udp", cfg.Server.ListenPort)
	iface := cfg.Server.Interface

	var missing []string
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-port="+portSpec); err != nil {
		missing = append(missing, "port "+portSpec)
	}
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-masquerade"); err != nil {
		missing = append(missing, "masquerade")
	}
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-interface="+iface); err != nil {
		missing = append(missing, "interface "+iface)
	}
	if len(missing) > 0 {
		return CheckResult{
			Name:   "firewall",
			Status: "warn",
			Detail: fmt.Sprintf("zone %q missing: %s (run `sudo awg-manager setup`)", zone, strings.Join(missing, ", ")),
		}
	}
	return CheckResult{
		Name:   "firewall",
		Status: "pass",
		Detail: fmt.Sprintf("firewalld zone %q allows %s, masquerade, %s", zone, portSpec, iface),
	}
}
