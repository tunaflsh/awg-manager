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

const DDNSServiceName = "awg-manager-ddns.service"

// SystemdPaths allows overriding systemd unit paths in tests.
type SystemdPaths struct {
	SystemEtcDir    string
	SystemUsrLibDir string
}

// DefaultSystemdPaths returns standard Linux systemd unit directories.
func DefaultSystemdPaths() SystemdPaths {
	return SystemdPaths{
		SystemEtcDir:    "/etc/systemd/system",
		SystemUsrLibDir: "/usr/lib/systemd/system",
	}
}

// DDNSUnitOptions configures systemd unit generation for the DDNS daemon.
type DDNSUnitOptions struct {
	BinaryPath string
	ConfigPath string
	Scope      string // "system" or "user"
	Domains    []string
	Token      config.TokenConfig
}

// RenderDDNSUnit renders a systemd service file for `awg-manager ddns run`.
func RenderDDNSUnit(opts DDNSUnitOptions) string {
	bin := opts.BinaryPath
	if bin == "" {
		bin = "/usr/bin/awg-manager"
	}
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		cfgPath = config.DefaultSystemConfigPath
	}
	desc := "awg-manager dynamic DNS updater"
	if len(opts.Domains) > 0 {
		desc = fmt.Sprintf("awg-manager dynamic DNS updater (%s)", strings.Join(opts.Domains, ", "))
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", desc)
	b.WriteString("After=network-online.target\n")
	if opts.Scope != "user" {
		b.WriteString("Wants=network-online.target\n")
	}

	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s ddns run --config %s\n", bin, cfgPath)
	b.WriteString("ExecReload=/bin/kill -HUP $MAINPID\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=30\n")

	if opts.Scope != "user" {
		if opts.Token.Credential != "" {
			fmt.Fprintf(&b, "LoadCredentialEncrypted=%s:%s\n", opts.Token.Credential, opts.Token.EffectiveCredentialPath())
		}
		b.WriteString("NoNewPrivileges=yes\n")
		b.WriteString("PrivateTmp=yes\n")
		b.WriteString("ProtectSystem=strict\n")
	}

	b.WriteString("\n[Install]\n")
	if opts.Scope == "user" {
		b.WriteString("WantedBy=default.target\n")
	} else {
		b.WriteString("WantedBy=multi-user.target\n")
	}
	return b.String()
}

// ApplyDDNSService installs (when needed), enables, and restarts the DDNS systemd unit.
func ApplyDDNSService(
	ctx context.Context,
	runner sysutil.Runner,
	cfg *config.Config,
	binPath, configPath string,
	paths SystemdPaths,
	dryRun bool,
) (StepOutcome, error) {
	if !cfg.DDNS.Enabled {
		return StepOutcome{Name: "ddns-service", Status: "skipped", Detail: "ddns.enabled = false"}, nil
	}
	if cfg.DDNS.ServiceScope == "user" {
		return StepOutcome{
			Name:   "ddns-service",
			Status: "skipped",
			Detail: "ddns.service_scope = user; install as your user via `awg-manager ddns unit --user > ~/.config/systemd/user/awg-manager-ddns.service && systemctl --user enable --now awg-manager-ddns.service`",
		}, nil
	}

	unitContent := RenderDDNSUnit(DDNSUnitOptions{
		BinaryPath: binPath,
		ConfigPath: configPath,
		Scope:      "system",
		Domains:    cfg.DDNS.Domains,
		Token:      cfg.DDNS.Token,
	})

	etcUnit := filepath.Join(paths.SystemEtcDir, DDNSServiceName)
	usrUnit := filepath.Join(paths.SystemUsrLibDir, DDNSServiceName)

	needWrite := true
	if cur, err := os.ReadFile(etcUnit); err == nil && string(cur) == unitContent {
		needWrite = false
	} else if _, err := os.Stat(etcUnit); os.IsNotExist(err) {
		if usrCur, err := os.ReadFile(usrUnit); err == nil && string(usrCur) == unitContent {
			needWrite = false
		}
	}

	isEnabled := runner.Run(ctx, "systemctl", "is-enabled", "--quiet", DDNSServiceName) == nil
	isActive := runner.Run(ctx, "systemctl", "is-active", "--quiet", DDNSServiceName) == nil

	if !needWrite && isEnabled && isActive {
		return StepOutcome{Name: "ddns-service", Status: "ok", Detail: fmt.Sprintf("%s already installed, enabled, and active", DDNSServiceName)}, nil
	}

	if dryRun {
		var actions []string
		if needWrite {
			actions = append(actions, "write "+etcUnit, "daemon-reload")
		}
		if !isEnabled {
			actions = append(actions, "enable "+DDNSServiceName)
		}
		if needWrite || !isActive {
			actions = append(actions, "restart "+DDNSServiceName)
		}
		return StepOutcome{Name: "ddns-service", Status: "planned", Detail: "would " + strings.Join(actions, ", ")}, nil
	}

	if needWrite {
		if err := sysutil.EnsureDir(paths.SystemEtcDir, 0o755); err != nil {
			return StepOutcome{}, err
		}
		if err := sysutil.WriteFileAtomic(etcUnit, []byte(unitContent), 0o644); err != nil {
			return StepOutcome{}, err
		}
		if err := runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return StepOutcome{}, fmt.Errorf("systemctl daemon-reload: %w", err)
		}
	}
	if !isEnabled {
		if err := runner.Run(ctx, "systemctl", "enable", DDNSServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("enable %s: %w", DDNSServiceName, err)
		}
	}
	if needWrite || !isActive {
		if err := runner.Run(ctx, "systemctl", "restart", DDNSServiceName); err != nil {
			return StepOutcome{}, fmt.Errorf("restart %s: %w", DDNSServiceName, err)
		}
	}
	return StepOutcome{Name: "ddns-service", Status: "changed", Detail: fmt.Sprintf("installed and started %s", DDNSServiceName)}, nil
}
