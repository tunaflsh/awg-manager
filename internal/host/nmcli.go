package host

import (
	"context"
	"fmt"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

// ApplyIPv6Token idempotently configures a static IPv6 interface ID token on the active
// NetworkManager connection bound to tokCfg.Interface.
func ApplyIPv6Token(ctx context.Context, runner sysutil.Runner, tokCfg config.IPv6TokenConfig, dryRun bool) (StepOutcome, error) {
	if !tokCfg.Enabled {
		return StepOutcome{Name: "ipv6-token", Status: "skipped", Detail: "host.ipv6_token.enabled = false"}, nil
	}

	conn, err := activeNMConnectionForDevice(ctx, runner, tokCfg.Interface)
	if err != nil {
		return StepOutcome{}, err
	}

	wantTok := tokCfg.NormalizedToken()
	curMode, curTok, err := currentNMIPv6Token(ctx, runner, conn)
	if err != nil {
		return StepOutcome{}, err
	}
	if curMode == "eui64" && curTok == wantTok {
		return StepOutcome{
			Name:   "ipv6-token",
			Status: "ok",
			Detail: fmt.Sprintf("NetworkManager connection %q (%s) already uses token %s", conn, tokCfg.Interface, wantTok),
		}, nil
	}

	if dryRun {
		return StepOutcome{
			Name:   "ipv6-token",
			Status: "planned",
			Detail: fmt.Sprintf("would set NetworkManager connection %q (%s) ipv6.addr-gen-mode=eui64 ipv6.token=%s", conn, tokCfg.Interface, wantTok),
		}, nil
	}

	if err := runner.Run(ctx, "nmcli", "connection", "modify", conn, "ipv6.addr-gen-mode", "eui64", "ipv6.token", wantTok); err != nil {
		return StepOutcome{}, fmt.Errorf("modify NetworkManager connection %q: %w", conn, err)
	}
	if err := runner.Run(ctx, "nmcli", "connection", "up", conn); err != nil {
		return StepOutcome{}, fmt.Errorf("reactivate NetworkManager connection %q: %w", conn, err)
	}
	return StepOutcome{
		Name:   "ipv6-token",
		Status: "changed",
		Detail: fmt.Sprintf("configured NetworkManager connection %q (%s) with ipv6.token %s", conn, tokCfg.Interface, wantTok),
	}, nil
}

// CheckIPv6Token inspects the active NetworkManager IPv6 token configuration for doctor diagnostics.
func CheckIPv6Token(ctx context.Context, runner sysutil.Runner, tokCfg config.IPv6TokenConfig) CheckResult {
	if !tokCfg.Enabled {
		return CheckResult{Name: "ipv6-token", Status: "pass", Detail: "disabled in config"}
	}
	conn, err := activeNMConnectionForDevice(ctx, runner, tokCfg.Interface)
	if err != nil {
		return CheckResult{Name: "ipv6-token", Status: "fail", Detail: err.Error()}
	}
	wantTok := tokCfg.NormalizedToken()
	curMode, curTok, err := currentNMIPv6Token(ctx, runner, conn)
	if err != nil {
		return CheckResult{Name: "ipv6-token", Status: "fail", Detail: err.Error()}
	}
	if curMode != "eui64" || curTok != wantTok {
		return CheckResult{
			Name:   "ipv6-token",
			Status: "warn",
			Detail: fmt.Sprintf("connection %q has mode=%q token=%q (want eui64 %s; run `sudo awg-manager setup`)", conn, curMode, curTok, wantTok),
		}
	}
	return CheckResult{
		Name:   "ipv6-token",
		Status: "pass",
		Detail: fmt.Sprintf("connection %q (%s) uses eui64 token %s", conn, tokCfg.Interface, wantTok),
	}
}

func activeNMConnectionForDevice(ctx context.Context, runner sysutil.Runner, device string) (string, error) {
	out, err := runner.Output(ctx, "nmcli", "-t", "-f", "NAME,DEVICE", "connection", "show", "--active")
	if err != nil {
		return "", fmt.Errorf("list active NetworkManager connections: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		name, dev, ok := splitNMCliTersePair(line)
		if ok && dev == device {
			return name, nil
		}
	}
	return "", fmt.Errorf("no active NetworkManager connection found for interface %q", device)
}

func currentNMIPv6Token(ctx context.Context, runner sysutil.Runner, conn string) (mode, token string, err error) {
	modeOut, err := runner.Output(ctx, "nmcli", "-g", "ipv6.addr-gen-mode", "connection", "show", conn)
	if err != nil {
		return "", "", fmt.Errorf("read ipv6.addr-gen-mode for %q: %w", conn, err)
	}
	tokOut, err := runner.Output(ctx, "nmcli", "-g", "ipv6.token", "connection", "show", conn)
	if err != nil {
		return "", "", fmt.Errorf("read ipv6.token for %q: %w", conn, err)
	}
	mode = strings.TrimSpace(string(modeOut))
	token = strings.ReplaceAll(strings.TrimSpace(string(tokOut)), `\:`, `:`)
	token = strings.ReplaceAll(token, `\\`, `\`)
	if token == "--" {
		token = ""
	}
	return mode, token, nil
}

// splitNMCliTersePair splits `NAME:DEVICE` where literal colons inside NAME are escaped as `\:`.
func splitNMCliTersePair(line string) (string, string, bool) {
	var left strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) {
			left.WriteByte(line[i+1])
			i++
			continue
		}
		if line[i] == ':' {
			return left.String(), line[i+1:], true
		}
		left.WriteByte(line[i])
	}
	return "", "", false
}
