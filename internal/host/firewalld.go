package host

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

const (
	FirewalldServiceName = "awg-manager"
	vendorServiceXMLPath = "/usr/lib/firewalld/services/awg-manager.xml"
)

// ApplyFirewall idempotently configures the host firewall using the named
// `awg-manager` firewalld service (installed in /usr/lib/firewalld/services/awg-manager.xml)
// rather than raw anonymous zone ports. If server.listen_port differs from the
// service's current port, stale ports are replaced cleanly on the service definition.
func ApplyFirewall(ctx context.Context, runner sysutil.Runner, cfg *config.Config, dryRun bool) (StepOutcome, error) {
	if cfg.Host.Firewall == "none" {
		return StepOutcome{Name: "firewall", Status: "skipped", Detail: "host.firewall = none"}, nil
	}
	if cfg.Host.Firewall != "firewalld" {
		return StepOutcome{}, fmt.Errorf("unsupported firewall backend %q", cfg.Host.Firewall)
	}

	zone := cfg.Host.FirewallZone
	wantPort := fmt.Sprintf("%d/udp", cfg.Server.ListenPort)
	iface := cfg.Server.Interface

	serviceExists := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-service="+FirewalldServiceName) == nil
	if !serviceExists {
		// If the package installed /usr/lib/firewalld/services/awg-manager.xml while firewalld
		// was already running, a reload exposes it without duplicating into /etc/firewalld/services/.
		if _, err := os.Stat(vendorServiceXMLPath); err == nil && !dryRun {
			_ = runner.Run(ctx, "firewall-cmd", "--reload")
			serviceExists = runner.Run(ctx, "firewall-cmd", "--permanent", "--info-service="+FirewalldServiceName) == nil
		}
	}

	var currentPorts []string
	if serviceExists {
		if out, err := runner.Output(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--get-ports"); err == nil {
			currentPorts = strings.Fields(string(out))
		}
	}

	needCreateService := !serviceExists
	needPortSync := !serviceExists || len(currentPorts) != 1 || currentPorts[0] != wantPort
	needZoneService := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-service="+FirewalldServiceName) != nil
	needMasquerade := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-masquerade") != nil
	needInterface := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-interface="+iface) != nil

	var changes []string
	if needCreateService {
		changes = append(changes, fmt.Sprintf("create service %s (%s)", FirewalldServiceName, wantPort))
	} else if needPortSync {
		changes = append(changes, fmt.Sprintf("set service %s port to %s", FirewalldServiceName, wantPort))
	}
	if needZoneService {
		changes = append(changes, "service "+FirewalldServiceName)
	}
	if needMasquerade {
		changes = append(changes, "masquerade")
	}
	if needInterface {
		changes = append(changes, "interface "+iface)
	}

	if len(changes) == 0 {
		return StepOutcome{
			Name:   "firewall",
			Status: "ok",
			Detail: fmt.Sprintf("firewalld zone %q already has service %s (%s), masquerade, and %s", zone, FirewalldServiceName, wantPort, iface),
		}, nil
	}

	if dryRun {
		return StepOutcome{
			Name:   "firewall",
			Status: "planned",
			Detail: fmt.Sprintf("would configure firewalld zone %q (%s) and reload", zone, strings.Join(changes, ", ")),
		}, nil
	}

	if needCreateService {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--new-service="+FirewalldServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld create service %s: %w", FirewalldServiceName, err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--set-short=AmneziaWG"); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set service short name: %w", err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--set-description=AmneziaWG VPN tunnel managed by awg-manager."); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set service description: %w", err)
		}
	}

	if needPortSync {
		hasWant := false
		for _, p := range currentPorts {
			if p == wantPort {
				hasWant = true
				continue
			}
			if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--remove-port="+p); err != nil {
				return StepOutcome{}, fmt.Errorf("firewalld remove stale service port %s: %w", p, err)
			}
		}
		if !hasWant {
			if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--add-port="+wantPort); err != nil {
				return StepOutcome{}, fmt.Errorf("firewalld set service port %s: %w", wantPort, err)
			}
		}
	}

	if needZoneService {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--add-service="+FirewalldServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add service %s: %w", FirewalldServiceName, err)
		}
	}
	if needMasquerade {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--add-masquerade"); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add masquerade: %w", err)
		}
	}
	if needInterface {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--add-interface="+iface); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add interface %s: %w", iface, err)
		}
	}
	if err := runner.Run(ctx, "firewall-cmd", "--reload"); err != nil {
		return StepOutcome{}, fmt.Errorf("firewalld reload: %w", err)
	}

	return StepOutcome{
		Name:   "firewall",
		Status: "changed",
		Detail: fmt.Sprintf("configured firewalld zone %q (%s) and reloaded", zone, strings.Join(changes, ", ")),
	}, nil
}

// CheckFirewall inspects the named `awg-manager` firewalld service and zone binding for doctor diagnostics.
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
	wantPort := fmt.Sprintf("%d/udp", cfg.Server.ListenPort)
	iface := cfg.Server.Interface

	var issues []string
	out, err := runner.Output(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--get-ports")
	if err != nil {
		issues = append(issues, fmt.Sprintf("service %s missing", FirewalldServiceName))
	} else {
		ports := strings.Fields(string(out))
		if len(ports) != 1 || ports[0] != wantPort {
			issues = append(issues, fmt.Sprintf("service %s ports=%v (want %s)", FirewalldServiceName, ports, wantPort))
		}
	}
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-service="+FirewalldServiceName); err != nil {
		issues = append(issues, "service "+FirewalldServiceName+" not in zone")
	}
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-masquerade"); err != nil {
		issues = append(issues, "masquerade")
	}
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--query-interface="+iface); err != nil {
		issues = append(issues, "interface "+iface)
	}
	if len(issues) > 0 {
		return CheckResult{
			Name:   "firewall",
			Status: "warn",
			Detail: fmt.Sprintf("zone %q issues: %s (run `sudo awg-manager setup`)", zone, strings.Join(issues, ", ")),
		}
	}
	return CheckResult{
		Name:   "firewall",
		Status: "pass",
		Detail: fmt.Sprintf("firewalld zone %q allows service %s (%s), masquerade, %s", zone, FirewalldServiceName, wantPort, iface),
	}
}
