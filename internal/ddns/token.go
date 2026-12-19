package ddns

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

const commandTokenTimeout = 30 * time.Second

var defaultCredstoreDirs = []string{
	"/etc/credstore.encrypted",
	"/run/credstore.encrypted",
	"/usr/lib/credstore.encrypted",
}

// TokenResolver loads DDNS and relay provider API tokens from systemd credentials, files, env vars, or commands.
type TokenResolver struct {
	cfg           config.TokenConfig
	runner        sysutil.Runner
	logger        *slog.Logger
	credstoreDirs []string
}

// NewTokenResolver creates a TokenResolver.
func NewTokenResolver(cfg config.TokenConfig, runner sysutil.Runner, logger *slog.Logger) *TokenResolver {
	if logger == nil {
		logger = slog.Default()
	}
	return &TokenResolver{cfg: cfg, runner: runner, logger: logger}
}

// SourceDescription returns a safe human-readable description of the configured token backend
// (never including the secret value).
func (r *TokenResolver) SourceDescription() string {
	switch {
	case r.cfg.Credential != "":
		return fmt.Sprintf("systemd credential %q", r.cfg.Credential)
	case r.cfg.File != "":
		return fmt.Sprintf("file %s", r.cfg.File)
	case r.cfg.Env != "":
		return fmt.Sprintf("env $%s", r.cfg.Env)
	case len(r.cfg.Command) > 0:
		return fmt.Sprintf("command %q", strings.Join(r.cfg.Command, " "))
	default:
		return "unconfigured"
	}
}

// Resolve reads and returns the trimmed secret token from the configured backend.
func (r *TokenResolver) Resolve(ctx context.Context) (string, error) {
	switch {
	case r.cfg.Credential != "":
		if dir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")); dir != "" {
			path := filepath.Join(dir, r.cfg.Credential)
			raw, err := os.ReadFile(path)
			if err == nil {
				tok := strings.TrimSpace(string(raw))
				if tok == "" {
					return "", fmt.Errorf("systemd credential %s is empty", r.cfg.Credential)
				}
				return tok, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("read systemd credential %s: %w", path, err)
			}
			// Fall through to credstoreDirs when CREDENTIALS_DIRECTORY doesn't include this credential.
		}
		dirs := r.credstoreDirs
		if len(dirs) == 0 {
			dirs = defaultCredstoreDirs
		}
		var (
			permErr  error
			permPath string
		)
		for _, dir := range dirs {
			credPath := filepath.Join(dir, r.cfg.Credential)
			if _, err := os.Stat(credPath); err != nil {
				if errors.Is(err, os.ErrPermission) && permErr == nil {
					permErr = err
					permPath = credPath
				}
				continue
			}
			if r.runner == nil {
				return "", fmt.Errorf("CREDENTIALS_DIRECTORY is not set and no command runner is available to decrypt %s", credPath)
			}
			cmdCtx, cancel := context.WithTimeout(ctx, commandTokenTimeout)
			defer cancel()
			out, err := r.runner.Output(cmdCtx, "systemd-creds", "decrypt", "--name="+r.cfg.Credential, credPath, "-")
			if err != nil {
				return "", fmt.Errorf("decrypt systemd credential %s: %w", credPath, err)
			}
			tok := strings.TrimSpace(string(out))
			if tok == "" {
				return "", fmt.Errorf("systemd credential %s is empty", r.cfg.Credential)
			}
			return tok, nil
		}
		if permErr != nil {
			return "", fmt.Errorf("stat systemd credential %s: %w", permPath, permErr)
		}
		return "", fmt.Errorf("systemd credential %q not found (CREDENTIALS_DIRECTORY is unset and /etc/credstore.encrypted/%s does not exist)", r.cfg.Credential, r.cfg.Credential)

	case r.cfg.Env != "":
		tok := strings.TrimSpace(os.Getenv(r.cfg.Env))
		if tok == "" {
			return "", fmt.Errorf("environment variable %s is empty or unset", r.cfg.Env)
		}
		return tok, nil

	case r.cfg.File != "":
		info, err := os.Stat(r.cfg.File)
		if err != nil {
			return "", fmt.Errorf("stat token file %s: %w", r.cfg.File, err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			r.logger.Warn("token file has wide permissions; recommend chmod 0600", "path", r.cfg.File, "mode", fmt.Sprintf("%04o", perm))
		}
		raw, err := os.ReadFile(r.cfg.File)
		if err != nil {
			return "", fmt.Errorf("read token file %s: %w", r.cfg.File, err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fmt.Errorf("token file %s is empty", r.cfg.File)
		}
		return tok, nil

	case len(r.cfg.Command) > 0:
		if r.runner == nil {
			return "", fmt.Errorf("no command runner is available to execute token command %q", r.cfg.Command[0])
		}
		cmdCtx, cancel := context.WithTimeout(ctx, commandTokenTimeout)
		defer cancel()
		out, err := r.runner.Output(cmdCtx, r.cfg.Command[0], r.cfg.Command[1:]...)
		if err != nil {
			return "", fmt.Errorf("token command failed: %w", err)
		}
		return extractTokenFromOutput(out, r.cfg.CommandRegex)

	default:
		return "", fmt.Errorf("no token source configured")
	}
}

func extractTokenFromOutput(out []byte, pattern string) (string, error) {
	if pattern != "" {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return "", fmt.Errorf("compile command_regex: %w", err)
		}
		m := re.FindSubmatch(out)
		if len(m) < 2 {
			return "", fmt.Errorf("command_regex did not match token command output")
		}
		tok := strings.TrimSpace(string(m[1]))
		if tok == "" {
			return "", fmt.Errorf("command_regex captured empty token")
		}
		return tok, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			return line, nil
		}
	}
	return "", fmt.Errorf("token command produced empty output")
}
