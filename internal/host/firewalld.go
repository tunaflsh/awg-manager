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
	FirewalldZoneName    = "awg-manager"
	FirewalldPolicyName  = "awg-manager-forward"

	vendorServiceXMLPath = "/usr/lib/firewalld/services/awg-manager.xml"
	vendorZoneXMLPath    = "/usr/lib/firewalld/zones/awg-manager.xml"
	vendorPolicyXMLPath  = "/usr/lib/firewalld/policies/awg-manager-forward.xml"

	firewalldServiceShort = "AmneziaWG"
	firewalldServiceDesc  = "AmneziaWG VPN tunnel managed by awg-manager."
	firewalldZoneShort    = "AmneziaWG VPN"
	firewalldZoneDesc     = "Dedicated zone for the AmneziaWG tunnel interface managed by awg-manager."
	firewalldPolicyShort  = "AmneziaWG VPN forwarding"
	firewalldPolicyDesc   = "Forwards and masquerades internet traffic from the awg-manager zone while isolating private LAN and link-local subnets."
	firewalldPolicyTarget = "ACCEPT"
	firewalldPolicyEgress = "ANY"
)

// firewalldPolicyRichRules are canonical firewalld rich-rule strings matching
// firewalld/policies/awg-manager-forward.xml (PMTU TCP MSS clamp + private/link-local isolation).
var firewalldPolicyRichRules = []string{
	`rule tcp-mss-clamp value="pmtu"`,
	`rule family="ipv4" destination address="10.0.0.0/8" reject`,
	`rule family="ipv4" destination address="100.64.0.0/10" reject`,
	`rule family="ipv4" destination address="169.254.0.0/16" reject`,
	`rule family="ipv4" destination address="172.16.0.0/12" reject`,
	`rule family="ipv4" destination address="192.168.0.0/16" reject`,
	`rule family="ipv6" destination address="fc00::/7" reject`,
	`rule family="ipv6" destination address="fe80::/10" reject`,
}

func vendorXMLPresent(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ApplyFirewall idempotently configures firewalld using the packaged vendor definitions:
//   - service "awg-manager" (port synced to server.listen_port/udp), enabled in host.firewall_zone
//   - isolated zone "awg-manager" containing server.interface
//   - forwarding policy "awg-manager-forward" (awg-manager -> ANY, ACCEPT, masquerade, PMTU clamp, LAN/link-local rejects)
func ApplyFirewall(ctx context.Context, runner sysutil.Runner, cfg *config.Config, dryRun bool) (StepOutcome, error) {
	if cfg.Host.Firewall == "none" {
		return StepOutcome{Name: "firewall", Status: "skipped", Detail: "host.firewall = none"}, nil
	}
	if cfg.Host.Firewall != "firewalld" {
		return StepOutcome{}, fmt.Errorf("unsupported firewall backend %q", cfg.Host.Firewall)
	}

	hostZone := cfg.Host.FirewallZone
	wantPort := fmt.Sprintf("%d/udp", cfg.Server.ListenPort)
	iface := cfg.Server.Interface

	serviceExists := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-service="+FirewalldServiceName) == nil
	zoneExists := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-zone="+FirewalldZoneName) == nil
	policyExists := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-policy="+FirewalldPolicyName) == nil

	// If packaged vendor XMLs were installed while firewalld was already running,
	// reload once so firewalld picks them up without duplicating them into /etc/firewalld/.
	needReloadForVendor := (!serviceExists && vendorXMLPresent(vendorServiceXMLPath)) ||
		(!zoneExists && vendorXMLPresent(vendorZoneXMLPath)) ||
		(!policyExists && vendorXMLPresent(vendorPolicyXMLPath))
	if needReloadForVendor && !dryRun {
		_ = runner.Run(ctx, "firewall-cmd", "--reload")
		if !serviceExists {
			serviceExists = runner.Run(ctx, "firewall-cmd", "--permanent", "--info-service="+FirewalldServiceName) == nil
		}
		if !zoneExists {
			zoneExists = runner.Run(ctx, "firewall-cmd", "--permanent", "--info-zone="+FirewalldZoneName) == nil
		}
		if !policyExists {
			policyExists = runner.Run(ctx, "firewall-cmd", "--permanent", "--info-policy="+FirewalldPolicyName) == nil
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
	needHostZoneService := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--query-service="+FirewalldServiceName) != nil

	needCreateZone := !zoneExists
	hasIfaceInVPNZone := false
	var staleVPNIfaces []string
	if zoneExists {
		if out, err := runner.Output(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--list-interfaces"); err == nil {
			for _, cur := range strings.Fields(string(out)) {
				if cur == iface {
					hasIfaceInVPNZone = true
				} else {
					staleVPNIfaces = append(staleVPNIfaces, cur)
				}
			}
		}
	}
	ifaceInHostZone := false
	if hostZone != FirewalldZoneName {
		ifaceInHostZone = runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--query-interface="+iface) == nil
	}
	needChangeInterface := !hasIfaceInVPNZone || ifaceInHostZone

	needCreatePolicy := !policyExists
	needPolicyTarget := true
	needPolicyIngress := true
	needPolicyEgress := true
	needPolicyMasquerade := true
	var missingRichRules []string
	if policyExists {
		if out, err := runner.Output(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--get-target"); err == nil {
			needPolicyTarget = strings.TrimSpace(string(out)) != firewalldPolicyTarget
		}
		needPolicyIngress = runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-ingress-zone="+FirewalldZoneName) != nil
		needPolicyEgress = runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-egress-zone="+firewalldPolicyEgress) != nil
		needPolicyMasquerade = runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-masquerade") != nil
		for _, rule := range firewalldPolicyRichRules {
			if runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-rich-rule="+rule) != nil {
				missingRichRules = append(missingRichRules, rule)
			}
		}
	} else {
		missingRichRules = append([]string(nil), firewalldPolicyRichRules...)
	}

	var changes []string
	if needCreateService {
		changes = append(changes, fmt.Sprintf("create service %s (%s)", FirewalldServiceName, wantPort))
	} else if needPortSync {
		changes = append(changes, fmt.Sprintf("set service %s port to %s", FirewalldServiceName, wantPort))
	}
	if needHostZoneService {
		changes = append(changes, fmt.Sprintf("allow service %s in zone %s", FirewalldServiceName, hostZone))
	}
	if needCreateZone {
		changes = append(changes, fmt.Sprintf("create zone %s", FirewalldZoneName))
	}
	if ifaceInHostZone {
		changes = append(changes, fmt.Sprintf("move interface %s from zone %s to %s", iface, hostZone, FirewalldZoneName))
	} else if !hasIfaceInVPNZone {
		changes = append(changes, fmt.Sprintf("bind interface %s to zone %s", iface, FirewalldZoneName))
	}
	for _, stale := range staleVPNIfaces {
		changes = append(changes, fmt.Sprintf("remove stale interface %s from zone %s", stale, FirewalldZoneName))
	}
	if needCreatePolicy {
		changes = append(changes, fmt.Sprintf("create policy %s", FirewalldPolicyName))
	} else {
		if needPolicyTarget {
			changes = append(changes, fmt.Sprintf("set policy %s target=%s", FirewalldPolicyName, firewalldPolicyTarget))
		}
		if needPolicyIngress {
			changes = append(changes, fmt.Sprintf("add ingress-zone %s to policy %s", FirewalldZoneName, FirewalldPolicyName))
		}
		if needPolicyEgress {
			changes = append(changes, fmt.Sprintf("add egress-zone %s to policy %s", firewalldPolicyEgress, FirewalldPolicyName))
		}
		if needPolicyMasquerade {
			changes = append(changes, fmt.Sprintf("enable masquerade on policy %s", FirewalldPolicyName))
		}
		if len(missingRichRules) > 0 {
			changes = append(changes, fmt.Sprintf("add %d rich rule(s) to policy %s", len(missingRichRules), FirewalldPolicyName))
		}
	}

	if len(changes) == 0 {
		return StepOutcome{
			Name:   "firewall",
			Status: "ok",
			Detail: fmt.Sprintf("firewalld already configured (service %s %s in %s, %s in zone %s, policy %s)", FirewalldServiceName, wantPort, hostZone, iface, FirewalldZoneName, FirewalldPolicyName),
		}, nil
	}

	if dryRun {
		return StepOutcome{
			Name:   "firewall",
			Status: "planned",
			Detail: fmt.Sprintf("would configure firewalld (%s) and reload", strings.Join(changes, ", ")),
		}, nil
	}

	// 1. Service definition and port sync.
	if needCreateService {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--new-service="+FirewalldServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld create service %s: %w", FirewalldServiceName, err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--set-short="+firewalldServiceShort); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set service short name: %w", err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--service="+FirewalldServiceName, "--set-description="+firewalldServiceDesc); err != nil {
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

	// 2. Allow inbound tunnel UDP service in hostZone (never add masquerade or tunnel interface here).
	if needHostZoneService {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--add-service="+FirewalldServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add service %s to zone %s: %w", FirewalldServiceName, hostZone, err)
		}
	}

	// 3. Isolated VPN zone.
	if needCreateZone {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--new-zone="+FirewalldZoneName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld create zone %s: %w", FirewalldZoneName, err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--set-short="+firewalldZoneShort); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set zone short name: %w", err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--set-description="+firewalldZoneDesc); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set zone description: %w", err)
		}
	}

	// 4. Bind server.interface to the isolated zone and clean up hostZone / stale interfaces.
	if ifaceInHostZone {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--remove-interface="+iface); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld remove interface %s from zone %s: %w", iface, hostZone, err)
		}
	}
	if needChangeInterface {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--change-interface="+iface); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld move interface %s to zone %s: %w", iface, FirewalldZoneName, err)
		}
	}
	for _, stale := range staleVPNIfaces {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--remove-interface="+stale); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld remove stale interface %s from zone %s: %w", stale, FirewalldZoneName, err)
		}
	}

	// 5. Forwarding & peer-isolation policy.
	if needCreatePolicy {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--new-policy="+FirewalldPolicyName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld create policy %s: %w", FirewalldPolicyName, err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--set-short="+firewalldPolicyShort); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set policy short name: %w", err)
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--set-description="+firewalldPolicyDesc); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set policy description: %w", err)
		}
	}
	if needPolicyTarget {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--set-target="+firewalldPolicyTarget); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld set policy %s target: %w", FirewalldPolicyName, err)
		}
	}
	if needPolicyIngress {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--add-ingress-zone="+FirewalldZoneName); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add ingress-zone %s to policy %s: %w", FirewalldZoneName, FirewalldPolicyName, err)
		}
	}
	if needPolicyEgress {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--add-egress-zone="+firewalldPolicyEgress); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add egress-zone %s to policy %s: %w", firewalldPolicyEgress, FirewalldPolicyName, err)
		}
	}
	if needPolicyMasquerade {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--add-masquerade"); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add masquerade to policy %s: %w", FirewalldPolicyName, err)
		}
	}
	for _, rule := range missingRichRules {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--add-rich-rule="+rule); err != nil {
			return StepOutcome{}, fmt.Errorf("firewalld add rich rule %q to policy %s: %w", rule, FirewalldPolicyName, err)
		}
	}

	// 6. Reload firewalld to activate permanent changes.
	if err := runner.Run(ctx, "firewall-cmd", "--reload"); err != nil {
		return StepOutcome{}, fmt.Errorf("firewalld reload: %w", err)
	}

	return StepOutcome{
		Name:   "firewall",
		Status: "changed",
		Detail: fmt.Sprintf("configured firewalld (%s) and reloaded", strings.Join(changes, ", ")),
	}, nil
}

// CheckFirewall inspects the awg-manager service, isolated zone, and forwarding policy for doctor diagnostics.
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

	hostZone := cfg.Host.FirewallZone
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
	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--query-service="+FirewalldServiceName); err != nil {
		issues = append(issues, fmt.Sprintf("service %s not in zone %s", FirewalldServiceName, hostZone))
	}

	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-zone="+FirewalldZoneName); err != nil {
		issues = append(issues, fmt.Sprintf("zone %s missing", FirewalldZoneName))
	} else {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+FirewalldZoneName, "--query-interface="+iface); err != nil {
			issues = append(issues, fmt.Sprintf("interface %s not in zone %s", iface, FirewalldZoneName))
		}
	}
	if hostZone != FirewalldZoneName {
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--zone="+hostZone, "--query-interface="+iface); err == nil {
			issues = append(issues, fmt.Sprintf("interface %s still in zone %s", iface, hostZone))
		}
	}

	if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--info-policy="+FirewalldPolicyName); err != nil {
		issues = append(issues, fmt.Sprintf("policy %s missing", FirewalldPolicyName))
	} else {
		if targetOut, err := runner.Output(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--get-target"); err != nil || strings.TrimSpace(string(targetOut)) != firewalldPolicyTarget {
			got := ""
			if err == nil {
				got = strings.TrimSpace(string(targetOut))
			}
			issues = append(issues, fmt.Sprintf("policy %s target=%q (want %s)", FirewalldPolicyName, got, firewalldPolicyTarget))
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-ingress-zone="+FirewalldZoneName); err != nil {
			issues = append(issues, fmt.Sprintf("policy %s missing ingress-zone %s", FirewalldPolicyName, FirewalldZoneName))
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-egress-zone="+firewalldPolicyEgress); err != nil {
			issues = append(issues, fmt.Sprintf("policy %s missing egress-zone %s", FirewalldPolicyName, firewalldPolicyEgress))
		}
		if err := runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-masquerade"); err != nil {
			issues = append(issues, fmt.Sprintf("policy %s missing masquerade", FirewalldPolicyName))
		}
		missingRules := 0
		for _, rule := range firewalldPolicyRichRules {
			if runner.Run(ctx, "firewall-cmd", "--permanent", "--policy="+FirewalldPolicyName, "--query-rich-rule="+rule) != nil {
				missingRules++
			}
		}
		if missingRules > 0 {
			issues = append(issues, fmt.Sprintf("policy %s missing %d rich rule(s)", FirewalldPolicyName, missingRules))
		}
	}

	if len(issues) > 0 {
		return CheckResult{
			Name:   "firewall",
			Status: "warn",
			Detail: fmt.Sprintf("firewalld issues: %s (run `sudo awg-manager setup`)", strings.Join(issues, ", ")),
		}
	}
	return CheckResult{
		Name:   "firewall",
		Status: "pass",
		Detail: fmt.Sprintf("firewalld ok (service %s %s in %s, %s in zone %s, policy %s with peer isolation)", FirewalldServiceName, wantPort, hostZone, iface, FirewalldZoneName, FirewalldPolicyName),
	}
}
