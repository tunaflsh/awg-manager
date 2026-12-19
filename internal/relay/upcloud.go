package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// CreateServerRequest defines parameters for provisioning a new cloud relay VPS.
type CreateServerRequest struct {
	RelayName    string
	Hostname     string
	Title        string
	Zone         string
	Plan         string
	OS           string
	SSHPublicKey string
}

// CloudProvider abstracts cloud VPS lifecycle operations for relay rotation.
type CloudProvider interface {
	Name() string
	CreateServer(ctx context.Context, runner sysutil.Runner, req CreateServerRequest) (ManagedInstance, error)
	DisableFirewall(ctx context.Context, runner sysutil.Runner, serverID string) error
	DeleteServer(ctx context.Context, runner sysutil.Runner, serverID string) error
}

// LookupProvider returns the CloudProvider implementation for the given provider name.
func LookupProvider(name string) (CloudProvider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "upcloud":
		return UpCloudProvider{}, nil
	default:
		return nil, fmt.Errorf("unsupported relay cloud provider %q (supported: upcloud)", name)
	}
}

// UpCloudProvider manages ephemeral UpCloud relay VMs via the `upctl` CLI.
type UpCloudProvider struct{}

// Name returns "upcloud".
func (UpCloudProvider) Name() string { return "upcloud" }

type upcloudServerJSON struct {
	UUID        string             `json:"uuid"`
	Hostname    string             `json:"hostname"`
	Zone        string             `json:"zone"`
	Plan        string             `json:"plan"`
	IPAddresses []upcloudIPAddress `json:"ip_addresses"`
	Networking  struct {
		Interfaces []struct {
			Type        string             `json:"type"`
			IPAddresses []upcloudIPAddress `json:"ip_addresses"`
		} `json:"interfaces"`
	} `json:"networking"`
}

type upcloudIPAddress struct {
	Access  string `json:"access"`
	Address string `json:"address"`
	Family  string `json:"family"`
}

// BuildUpCloudCreateArgs returns the exact `upctl` argument slice for creating a dual-stack relay VM.
func BuildUpCloudCreateArgs(req CreateServerRequest) ([]string, error) {
	zone := strings.TrimSpace(req.Zone)
	if zone == "" {
		return nil, fmt.Errorf("upcloud zone is required (e.g. se-sto1, fi-hel1, pl-waw1, de-fra1, nl-ams1)")
	}
	plan := strings.TrimSpace(req.Plan)
	if plan == "" {
		plan = "STARTER-1xCPU-1GB"
	}
	osName := strings.TrimSpace(req.OS)
	if osName == "" {
		osName = "Debian GNU/Linux 12 (Bookworm)"
	}
	sshPub := strings.TrimSpace(req.SSHPublicKey)
	if sshPub == "" {
		return nil, fmt.Errorf("SSH public key is required for upcloud server creation (set relays.<name>.ssh_public_key or --ssh-public-key)")
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = sanitizeHostname(fmt.Sprintf("awg-relay-%s", zone))
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.RelayName != "" {
			title = fmt.Sprintf("awg-relay-%s-%s", req.RelayName, zone)
		} else {
			title = hostname
		}
	}

	return []string{
		"server", "create",
		"--title", title,
		"--hostname", hostname,
		"--zone", zone,
		"--plan", plan,
		"--os", osName,
		"--network", "family=IPv4,type=public",
		"--network", "family=IPv6,type=public",
		"--ssh-keys", sshPub,
		"--password-delivery", "none",
		"--wait",
		"--no-colours",
		"-o", "json",
	}, nil
}

// CreateServer provisions a dual-stack UpCloud server via `upctl server create --wait -o json`.
func (UpCloudProvider) CreateServer(ctx context.Context, runner sysutil.Runner, req CreateServerRequest) (ManagedInstance, error) {
	if _, err := runner.LookPath("upctl"); err != nil {
		return ManagedInstance{}, fmt.Errorf("upctl binary not found in PATH (install upcloud-cli first): %w", err)
	}
	args, err := BuildUpCloudCreateArgs(req)
	if err != nil {
		return ManagedInstance{}, err
	}
	out, err := runner.Output(ctx, "upctl", args...)
	if err != nil {
		return ManagedInstance{}, fmt.Errorf("upctl server create failed: %w", err)
	}
	inst, err := parseUpCloudServerJSON(out, req)
	if err != nil {
		return ManagedInstance{}, err
	}
	return inst, nil
}

// DisableFirewall disables UpCloud's outer cloud firewall so the VM's nftables controls UDP ports.
func (UpCloudProvider) DisableFirewall(ctx context.Context, runner sysutil.Runner, serverID string) error {
	if strings.TrimSpace(serverID) == "" {
		return fmt.Errorf("server ID is required to disable upcloud firewall")
	}
	if _, err := runner.LookPath("upctl"); err != nil {
		return fmt.Errorf("upctl binary not found in PATH: %w", err)
	}
	if err := runner.Run(ctx, "upctl", "server", "modify", serverID, "--disable-firewall", "--no-colours"); err != nil {
		if strings.Contains(err.Error(), "TRIAL_FIREWALL") {
			return fmt.Errorf("upcloud account is in Free Trial mode (TRIAL_FIREWALL blocks inbound relay UDP ports); upgrade out of Free Trial in UpCloud Control Panel, or pass --keep-provider-firewall for TCP-only testing: %w", err)
		}
		return fmt.Errorf("upctl disable firewall on %s: %w", serverID, err)
	}
	return nil
}

// DeleteServer stops and permanently deletes an UpCloud server and its attached storage disks.
func (UpCloudProvider) DeleteServer(ctx context.Context, runner sysutil.Runner, serverID string) error {
	if strings.TrimSpace(serverID) == "" {
		return fmt.Errorf("server ID is required to delete upcloud server")
	}
	if _, err := runner.LookPath("upctl"); err != nil {
		return fmt.Errorf("upctl binary not found in PATH: %w", err)
	}
	if err := runner.Run(ctx, "upctl", "server", "delete", "--stop", "--delete-storages", "--no-colours", serverID); err != nil {
		return fmt.Errorf("upctl delete server %s: %w", serverID, err)
	}
	return nil
}

func parseUpCloudServerJSON(raw []byte, req CreateServerRequest) (ManagedInstance, error) {
	idx := bytes.IndexByte(raw, '{')
	if idx < 0 {
		return ManagedInstance{}, fmt.Errorf("upctl server create did not return JSON output: %q", strings.TrimSpace(string(raw)))
	}
	var srv upcloudServerJSON
	if err := json.Unmarshal(raw[idx:], &srv); err != nil {
		return ManagedInstance{}, fmt.Errorf("parse upctl server JSON: %w", err)
	}
	if strings.TrimSpace(srv.UUID) == "" {
		return ManagedInstance{}, fmt.Errorf("upctl server JSON missing uuid")
	}

	var ipv4, ipv6 string
	for _, ip := range srv.IPAddresses {
		if ip.Access != "" && !strings.EqualFold(ip.Access, "public") {
			continue
		}
		switch strings.ToUpper(ip.Family) {
		case "IPV4":
			if ipv4 == "" {
				ipv4 = strings.TrimSpace(ip.Address)
			}
		case "IPV6":
			if ipv6 == "" {
				ipv6 = strings.TrimSpace(ip.Address)
			}
		}
	}
	if ipv4 == "" || ipv6 == "" {
		for _, iface := range srv.Networking.Interfaces {
			if !strings.EqualFold(iface.Type, "public") {
				continue
			}
			for _, ip := range iface.IPAddresses {
				switch strings.ToUpper(ip.Family) {
				case "IPV4":
					if ipv4 == "" {
						ipv4 = strings.TrimSpace(ip.Address)
					}
				case "IPV6":
					if ipv6 == "" {
						ipv6 = strings.TrimSpace(ip.Address)
					}
				}
			}
		}
	}
	if ipv4 == "" && ipv6 == "" {
		return ManagedInstance{}, fmt.Errorf("upctl server %s has no public IPv4 or IPv6 address", srv.UUID)
	}

	plan := srv.Plan
	if plan == "" {
		plan = req.Plan
	}
	zone := srv.Zone
	if zone == "" {
		zone = req.Zone
	}
	return ManagedInstance{
		Name:      req.RelayName,
		Provider:  "upcloud",
		ServerID:  srv.UUID,
		Hostname:  srv.Hostname,
		Zone:      zone,
		Plan:      plan,
		OS:        req.OS,
		IPv4:      ipv4,
		IPv6:      ipv6,
		CreatedAt: time.Now().UTC(),
	}, nil
}

func sanitizeHostname(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		case r == '_' || r == '.' || r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "awg-relay"
	}
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}
