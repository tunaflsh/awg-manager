package relay

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// RotateOptions configures an end-to-end relay rotation operation.
type RotateOptions struct {
	RelayName            string
	RelayCfg             config.RelayConfig
	RelayOpts            Options
	StateStore           *StateStore
	Zone                 string
	Plan                 string
	OS                   string
	SSHPublicKey         string
	SSHIdentity          string
	KeepOld              bool
	KeepFailed           bool
	KeepProviderFirewall bool
	DryRun               bool
	SSHWaitTimeout       time.Duration
	SSHWaitInterval      time.Duration
	Log                  io.Writer
	Provider             CloudProvider
}

// RotateResult describes the completed (or dry-run planned) relay rotation.
type RotateResult struct {
	RelayName        string           `json:"relay_name"`
	Provider         string           `json:"provider,omitempty"`
	DryRun           bool             `json:"dry_run"`
	PlannedSteps     []string         `json:"planned_steps,omitempty"`
	Instance         *ManagedInstance `json:"instance,omitempty"`
	PreviousInstance *ManagedInstance `json:"previous_instance,omitempty"`
	PreviousDeleted  bool             `json:"previous_deleted,omitempty"`
	DeleteWarning    string           `json:"delete_warning,omitempty"`
	ActiveEndpoint   string           `json:"active_endpoint,omitempty"`
	Diff             *DiffResult      `json:"diff,omitempty"`
}

func logf(w io.Writer, format string, args ...any) {
	if w != nil {
		fmt.Fprintf(w, format+"\n", args...)
	}
}

// Rotate provisions a fresh cloud relay VM (when RelayCfg.Provider is set), disables its
// outer cloud firewall, reconciles realm/nftables/DDNS watcher over SSH, verifies zero drift,
// promotes it as the active relay in StateStore, and tears down the previous VM unless KeepOld is set.
func Rotate(ctx context.Context, runner sysutil.Runner, opts RotateOptions) (*RotateResult, error) {
	if opts.StateStore == nil {
		return nil, fmt.Errorf("relay state store is required")
	}
	if strings.TrimSpace(opts.RelayName) == "" {
		return nil, fmt.Errorf("relay name is required")
	}
	validatedRelay, err := opts.RelayOpts.Validate()
	if err != nil {
		return nil, err
	}

	st, err := opts.StateStore.Load()
	if err != nil {
		return nil, err
	}

	providerName := strings.ToLower(strings.TrimSpace(opts.RelayCfg.Provider))
	res := &RotateResult{
		RelayName: opts.RelayName,
		Provider:  providerName,
		DryRun:    opts.DryRun,
	}

	// Static relay (no cloud provider): simply activate it in runtime state.
	if providerName == "" {
		ep := strings.TrimSpace(opts.RelayCfg.Endpoint)
		if validatedRelay.ListenFamily == "ipv6" && strings.TrimSpace(opts.RelayCfg.EndpointIPv6) != "" {
			ep = strings.TrimSpace(opts.RelayCfg.EndpointIPv6)
		}
		if ep == "" {
			ep = strings.TrimSpace(opts.RelayCfg.EndpointIPv6)
		}
		if ep == "" {
			return nil, fmt.Errorf("relay %q has no endpoint configured", opts.RelayName)
		}
		res.ActiveEndpoint = ep
		if opts.DryRun {
			res.PlannedSteps = []string{
				fmt.Sprintf("set active_relay = %q (%s) in %s", opts.RelayName, ep, opts.StateStore.Path()),
			}
			return res, nil
		}
		if err := opts.StateStore.Update(func(s *RuntimeState) error {
			s.ActiveRelay = opts.RelayName
			return nil
		}); err != nil {
			return nil, err
		}
		return res, nil
	}

	provider := opts.Provider
	if provider == nil {
		provider, err = LookupProvider(providerName)
		if err != nil {
			return nil, err
		}
	}

	zone := strings.TrimSpace(opts.Zone)
	if zone == "" {
		zone = strings.TrimSpace(opts.RelayCfg.Zone)
	}
	plan := strings.TrimSpace(opts.Plan)
	if plan == "" {
		plan = opts.RelayCfg.EffectivePlan()
	}
	osName := strings.TrimSpace(opts.OS)
	if osName == "" {
		osName = opts.RelayCfg.EffectiveOS()
	}
	sshPub := config.ExpandHome(opts.SSHPublicKey)
	if sshPub == "" {
		sshPub = opts.RelayCfg.EffectiveSSHPublicKey()
	}
	sshIdentity := config.ExpandHome(opts.SSHIdentity)
	if sshIdentity == "" {
		sshIdentity = opts.RelayCfg.EffectiveSSHIdentity()
	}

	var oldInst *ManagedInstance
	if existing, ok := st.Instances[opts.RelayName]; ok && existing.ServerID != "" {
		copyInst := existing
		oldInst = &copyInst
		res.PreviousInstance = oldInst
	}

	hostname := sanitizeHostname(fmt.Sprintf("awg-relay-%s-%d", zone, time.Now().UTC().Unix()%100000))
	createReq := CreateServerRequest{
		RelayName:    opts.RelayName,
		Hostname:     hostname,
		Title:        fmt.Sprintf("awg-relay-%s-%s", opts.RelayName, zone),
		Zone:         zone,
		Plan:         plan,
		OS:           osName,
		SSHPublicKey: sshPub,
	}

	disableFW := opts.RelayCfg.ShouldDisableProviderFirewall() && !opts.KeepProviderFirewall

	if opts.DryRun {
		var steps []string
		if provider.Name() == "upcloud" {
			args, err := BuildUpCloudCreateArgs(createReq)
			if err != nil {
				return nil, err
			}
			steps = append(steps, "upctl "+strings.Join(args, " "))
			if disableFW {
				steps = append(steps, "upctl server modify <NEW_UUID> --disable-firewall --no-colours")
			}
		} else {
			steps = append(steps, fmt.Sprintf("create %s server in zone %s (plan=%s, os=%s)", provider.Name(), zone, plan, osName))
		}
		steps = append(steps,
			fmt.Sprintf("wait for SSH on root@<NEW_IP> (port %d)", validatedRelay.SSHPort),
			fmt.Sprintf("awg-manager relay setup -> upstream %s ports %s family=%s", net.JoinHostPort(validatedRelay.RemoteHost, strconv.Itoa(validatedRelay.RemotePort)), FormatPorts(validatedRelay.Ports), FormatFamilyArrow(validatedRelay.ListenFamily, validatedRelay.RemoteFamily)),
			"awg-manager relay diff (verify realm.service active and zero drift)",
			fmt.Sprintf("record active_relay = %q in %s", opts.RelayName, opts.StateStore.Path()),
		)
		if oldInst != nil && !opts.KeepOld {
			steps = append(steps, fmt.Sprintf("delete previous %s server %s (%s)", oldInst.Provider, oldInst.ServerID, FormatDDNSAddrs(oldInst.IPv4, oldInst.IPv6)))
		}
		res.PlannedSteps = steps
		return res, nil
	}

	logf(opts.Log, "==> Creating %s relay VM in zone %s (plan=%s)...", provider.Name(), zone, plan)
	newInst, err := provider.CreateServer(ctx, runner, createReq)
	if err != nil {
		return nil, err
	}
	logf(opts.Log, "    created %s (ipv4=%s, ipv6=%s)", newInst.ServerID, newInst.IPv4, newInst.IPv6)

	recordFailed := func() string {
		key := opts.RelayName
		if oldInst != nil && oldInst.ServerID != "" {
			key = opts.RelayName + "-failed"
		}
		_ = opts.StateStore.Update(func(s *RuntimeState) error {
			s.Instances[key] = newInst
			return nil
		})
		return key
	}

	rollbackNew := func(cause error) error {
		if opts.KeepFailed {
			key := recordFailed()
			return fmt.Errorf("%w (kept failed server %s in relay state as %q; run `sudo awg-manager relay down %s` to delete it)", cause, newInst.ServerID, key, key)
		}
		logf(opts.Log, "==> Rolling back failed VM %s to avoid idle charges...", newInst.ServerID)
		if delErr := provider.DeleteServer(ctx, runner, newInst.ServerID); delErr != nil {
			key := recordFailed()
			return fmt.Errorf("%w (rollback delete of %s ALSO failed: %v; run `sudo awg-manager relay down %s`)", cause, newInst.ServerID, delErr, key)
		}
		return cause
	}

	var activeEndpoint string
	switch validatedRelay.ListenFamily {
	case "ipv4":
		activeEndpoint = strings.TrimSpace(newInst.IPv4)
		if activeEndpoint == "" {
			return nil, rollbackNew(fmt.Errorf("created %s server %s has no public IPv4 address for listen_family=%q", provider.Name(), newInst.ServerID, validatedRelay.ListenFamily))
		}
	case "ipv6":
		activeEndpoint = strings.TrimSpace(newInst.IPv6)
		if activeEndpoint == "" {
			return nil, rollbackNew(fmt.Errorf("created %s server %s has no public IPv6 address for listen_family=%q", provider.Name(), newInst.ServerID, validatedRelay.ListenFamily))
		}
	case "dual":
		activeEndpoint = strings.TrimSpace(newInst.IPv4)
		if activeEndpoint == "" {
			activeEndpoint = strings.TrimSpace(newInst.IPv6)
		}
		if activeEndpoint == "" {
			return nil, rollbackNew(fmt.Errorf("created %s server %s has no public IPv4 or IPv6 address for listen_family=%q", provider.Name(), newInst.ServerID, validatedRelay.ListenFamily))
		}
	}

	if disableFW {
		logf(opts.Log, "==> Disabling %s outer cloud firewall on %s...", provider.Name(), newInst.ServerID)
		if err := provider.DisableFirewall(ctx, runner, newInst.ServerID); err != nil {
			return nil, rollbackNew(err)
		}
	}

	newInst.ListenFamily = validatedRelay.ListenFamily

	target := TargetOptions{
		SSHTarget:        newInst.PreferredSSHTargetForFamily(validatedRelay.RemoteFamily),
		SSHIdentity:      sshIdentity,
		SSHPort:          validatedRelay.SSHPort,
		AcceptNewHostKey: true,
	}

	logf(opts.Log, "==> Waiting for SSH on %s...", target.SSHTarget)
	if err := WaitForSSH(ctx, runner, target, opts.SSHWaitTimeout, opts.SSHWaitInterval); err != nil {
		return nil, rollbackNew(err)
	}

	logf(opts.Log, "==> Provisioning realm + DDNS watcher + nftables on %s...", target.SSHTarget)
	if _, err := Setup(ctx, runner, SetupOptions{
		Target: target,
		Relay:  validatedRelay,
	}); err != nil {
		return nil, rollbackNew(fmt.Errorf("relay setup failed: %w", err))
	}

	logf(opts.Log, "==> Verifying live relay state via diff...")
	diffRes, err := Diff(ctx, runner, DiffOptions{
		Target: target,
		Relay:  validatedRelay,
	})
	if err != nil {
		return nil, rollbackNew(fmt.Errorf("relay diff verification failed: %w", err))
	}
	if diffRes.HasDrift {
		return nil, rollbackNew(fmt.Errorf("relay verification reported drift or inactive service on %s", target.SSHTarget))
	}

	if err := opts.StateStore.Update(func(s *RuntimeState) error {
		s.Instances[opts.RelayName] = newInst
		s.ActiveRelay = opts.RelayName
		return nil
	}); err != nil {
		return nil, rollbackNew(fmt.Errorf("save relay state: %w", err))
	}

	res.Instance = &newInst
	res.ActiveEndpoint = activeEndpoint
	res.Diff = diffRes

	if oldInst != nil && oldInst.ServerID != newInst.ServerID && !opts.KeepOld {
		logf(opts.Log, "==> Destroying previous %s VM %s (%s)...", oldInst.Provider, oldInst.ServerID, FormatDDNSAddrs(oldInst.IPv4, oldInst.IPv6))
		oldProv := provider
		if oldInst.Provider != "" && oldInst.Provider != provider.Name() {
			if p, lookupErr := LookupProvider(oldInst.Provider); lookupErr == nil {
				oldProv = p
			}
		}
		if delErr := oldProv.DeleteServer(ctx, runner, oldInst.ServerID); delErr != nil {
			res.DeleteWarning = fmt.Sprintf("new relay is active, but deleting previous VM %s failed: %v", oldInst.ServerID, delErr)
			logf(opts.Log, "WARNING: %s", res.DeleteWarning)
		} else {
			res.PreviousDeleted = true
		}
	}

	return res, nil
}

// DownOptions configures tearing down a cloud-provisioned relay VM.
type DownOptions struct {
	RelayName     string
	FallbackRelay string
	StateStore    *StateStore
	DryRun        bool
	Log           io.Writer
	Provider      CloudProvider
}

// DownResult describes the outcome of tearing down a managed cloud relay VM.
type DownResult struct {
	RelayName     string           `json:"relay_name"`
	DryRun        bool             `json:"dry_run"`
	Deleted       *ManagedInstance `json:"deleted,omitempty"`
	ActiveRelay   string           `json:"active_relay,omitempty"`
	ActiveChanged bool             `json:"active_changed,omitempty"`
	PlannedSteps  []string         `json:"planned_steps,omitempty"`
	AlreadyAbsent bool             `json:"already_absent,omitempty"`
}

// Down destroys the managed cloud VM tracked for RelayName, removes it from StateStore,
// and falls back ActiveRelay to FallbackRelay if the torn-down relay was active.
func Down(ctx context.Context, runner sysutil.Runner, opts DownOptions) (*DownResult, error) {
	if opts.StateStore == nil {
		return nil, fmt.Errorf("relay state store is required")
	}
	st, err := opts.StateStore.Load()
	if err != nil {
		return nil, err
	}
	inst, ok := st.Instances[opts.RelayName]
	if !ok || inst.ServerID == "" {
		return &DownResult{
			RelayName:     opts.RelayName,
			DryRun:        opts.DryRun,
			ActiveRelay:   st.ActiveRelay,
			AlreadyAbsent: true,
		}, nil
	}

	nextActive := st.ActiveRelay
	activeChanged := false
	if nextActive == opts.RelayName {
		activeChanged = true
		if opts.FallbackRelay != "" && opts.FallbackRelay != opts.RelayName {
			nextActive = opts.FallbackRelay
		} else {
			nextActive = ""
		}
	}

	if opts.DryRun {
		steps := []string{
			fmt.Sprintf("delete %s server %s (%s, zone=%s) and attached storage", inst.Provider, inst.ServerID, FormatDDNSAddrs(inst.IPv4, inst.IPv6), inst.Zone),
			fmt.Sprintf("remove %q from %s (active_relay -> %q)", opts.RelayName, opts.StateStore.Path(), nextActive),
		}
		return &DownResult{
			RelayName:     opts.RelayName,
			DryRun:        true,
			Deleted:       &inst,
			ActiveRelay:   nextActive,
			ActiveChanged: activeChanged,
			PlannedSteps:  steps,
		}, nil
	}

	provider := opts.Provider
	if provider == nil {
		provider, err = LookupProvider(inst.Provider)
		if err != nil {
			return nil, err
		}
	}

	logf(opts.Log, "==> Destroying %s server %s (%s) and storage...", inst.Provider, inst.ServerID, FormatDDNSAddrs(inst.IPv4, inst.IPv6))
	if err := provider.DeleteServer(ctx, runner, inst.ServerID); err != nil {
		return nil, err
	}

	if err := opts.StateStore.Update(func(s *RuntimeState) error {
		delete(s.Instances, opts.RelayName)
		if s.ActiveRelay == opts.RelayName {
			s.ActiveRelay = nextActive
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return &DownResult{
		RelayName:     opts.RelayName,
		Deleted:       &inst,
		ActiveRelay:   nextActive,
		ActiveChanged: activeChanged,
	}, nil
}
