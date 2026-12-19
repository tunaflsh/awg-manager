package ddns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
)

const defaultRelayPollInterval = 5 * time.Second

// RelayTarget describes one relay DNS record set to publish (IPv4 A, IPv6 AAAA, or both).
type RelayTarget struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	IPv4    string   `json:"ipv4,omitempty"`
	IPv6    string   `json:"ipv6,omitempty"`
}

// RelayOutcome records the sync result for a single RelayTarget.
type RelayOutcome struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	IPv4    string   `json:"ipv4,omitempty"`
	IPv6    string   `json:"ipv6,omitempty"`
	Updated bool     `json:"updated"`
	Skipped bool     `json:"skipped"`
	Message string   `json:"message"`
}

// Outcome describes the result of a single DDNS synchronization attempt.
type Outcome struct {
	Addresses netwatch.AddressSet `json:"addresses"`
	Updated   bool                `json:"updated"`
	Skipped   bool                `json:"skipped"`
	Message   string              `json:"message"`
	Relays    []RelayOutcome      `json:"relays,omitempty"`
}

// Daemon watches kernel address changes and keeps host and relay DDNS records updated.
type Daemon struct {
	cfg      config.DDNSConfig
	ipFamily string
	provider Provider
	tokens   *TokenResolver
	selector netwatch.Selector
	watcher  netwatch.Watcher
	logger   *slog.Logger

	relayTargetsFn    func() ([]RelayTarget, error)
	relayStatePath    string
	relayPollInterval time.Duration

	cachedToken  string
	lastAddrs    netwatch.AddressSet
	hasLast      bool
	lastRelayIPs map[string]string
}

// NewDaemon constructs a DDNS Daemon using ipFamily ("ipv4", "ipv6", or "dual"; defaults to "ipv4").
func NewDaemon(
	cfg config.DDNSConfig,
	ipFamily string,
	provider Provider,
	tokens *TokenResolver,
	selector netwatch.Selector,
	watcher netwatch.Watcher,
	logger *slog.Logger,
) *Daemon {
	if logger == nil {
		logger = slog.Default()
	}
	fam := strings.ToLower(strings.TrimSpace(ipFamily))
	if fam == "" {
		fam = "ipv4"
	}
	return &Daemon{
		cfg:               cfg,
		ipFamily:          fam,
		provider:          provider,
		tokens:            tokens,
		selector:          selector,
		watcher:           watcher,
		logger:            logger,
		relayPollInterval: defaultRelayPollInterval,
		lastRelayIPs:      make(map[string]string),
	}
}

// SetRelayTargets configures a callback returning relay IPv4/IPv6 targets to publish alongside host DDNS.
func (d *Daemon) SetRelayTargets(fn func() ([]RelayTarget, error)) {
	d.relayTargetsFn = fn
}

// SetRelayStatePath configures the relay state file path monitored for rotation changes during Run.
func (d *Daemon) SetRelayStatePath(path string) {
	d.relayStatePath = path
}

// SetRelayPollInterval overrides how often Run checks the relay state file mtime (useful for tests).
func (d *Daemon) SetRelayPollInterval(interval time.Duration) {
	if interval > 0 {
		d.relayPollInterval = interval
	}
}

// ClearTokenCache discards the cached API token (called on SIGHUP or provider auth rejection).
func (d *Daemon) ClearTokenCache() {
	d.cachedToken = ""
}

func (d *Daemon) ensureToken(ctx context.Context) (string, error) {
	if d.cachedToken == "" {
		tok, err := d.tokens.Resolve(ctx)
		if err != nil {
			return "", fmt.Errorf("load token: %w", err)
		}
		d.cachedToken = tok
	}
	return d.cachedToken, nil
}

// RunRelaysOnce publishes only the configured relay DDNS targets (A, AAAA, or both per listen_family).
// Resolves targets before loading the API token so configs with no active relay targets
// succeed without requiring credentials.
func (d *Daemon) RunRelaysOnce(ctx context.Context, force bool) ([]RelayOutcome, error) {
	if d.relayTargetsFn == nil {
		return nil, nil
	}
	return d.syncRelays(ctx, force)
}

func (d *Daemon) syncRelays(ctx context.Context, force bool) ([]RelayOutcome, error) {
	targets, err := d.relayTargetsFn()
	if err != nil {
		return nil, fmt.Errorf("resolve relay ddns targets: %w", err)
	}
	if len(targets) == 0 {
		return nil, nil
	}

	outcomes := make([]RelayOutcome, 0, len(targets))
	var errs []error
	for _, t := range targets {
		v4 := strings.TrimSpace(t.IPv4)
		v6 := strings.TrimSpace(t.IPv6)
		if len(t.Domains) == 0 || (v4 == "" && v6 == "") {
			continue
		}
		key := strings.Join(t.Domains, ",")
		valSig := v4 + "|" + v6
		if !force && d.lastRelayIPs[key] == valSig {
			outcomes = append(outcomes, RelayOutcome{
				Name:    t.Name,
				Domains: t.Domains,
				IPv4:    v4,
				IPv6:    v6,
				Skipped: true,
				Message: fmt.Sprintf("unchanged (ipv4=%q ipv6=%q)", v4, v6),
			})
			continue
		}
		tok, err := d.ensureToken(ctx)
		if err != nil {
			errs = append(errs, err)
			break
		}
		res, err := d.provider.Update(ctx, UpdateRequest{
			Domains: t.Domains,
			Token:   tok,
			IPv4:    v4,
			IPv6:    v6,
		})
		if err != nil {
			if errors.Is(err, ErrAuthRejected) {
				d.cachedToken = ""
			}
			errs = append(errs, fmt.Errorf("relay %s (%s): %w", t.Name, key, err))
			continue
		}
		d.lastRelayIPs[key] = valSig
		outcomes = append(outcomes, RelayOutcome{
			Name:    t.Name,
			Domains: t.Domains,
			IPv4:    v4,
			IPv6:    v6,
			Updated: res.Changed,
			Message: res.Summary,
		})
	}
	return outcomes, errors.Join(errs...)
}

// RunOnce checks current host and relay addresses and updates the provider if changed or force is true.
func (d *Daemon) RunOnce(ctx context.Context, force bool) (Outcome, error) {
	var (
		out     Outcome
		hostErr error
	)

	if len(d.cfg.Domains) > 0 {
		addrs, err := d.selector.Select(d.ipFamily, d.cfg.Interface, d.cfg.PreferStable())
		if err != nil {
			hostErr = err
		} else {
			out.Addresses = addrs
			if d.hasLast && addrs == d.lastAddrs && !force {
				out.Skipped = true
				out.Message = fmt.Sprintf("unchanged (ipv4=%q ipv6=%q)", addrs.IPv4, addrs.IPv6)
			} else {
				tok, err := d.ensureToken(ctx)
				if err != nil {
					hostErr = err
				} else {
					res, err := d.provider.Update(ctx, UpdateRequest{
						Domains: d.cfg.Domains,
						Token:   tok,
						IPv4:    addrs.IPv4,
						IPv6:    addrs.IPv6,
					})
					if err != nil {
						if errors.Is(err, ErrAuthRejected) {
							d.cachedToken = ""
						}
						hostErr = err
					} else {
						d.lastAddrs = addrs
						d.hasLast = true
						out.Updated = res.Changed
						out.Message = res.Summary
					}
				}
			}
		}
	}

	var relayErr error
	if d.relayTargetsFn != nil {
		relays, err := d.syncRelays(ctx, force)
		out.Relays = relays
		relayErr = err
	}

	return out, errors.Join(hostErr, relayErr)
}

type fileSignature struct {
	exists  bool
	modTime int64
	size    int64
}

func statSignature(path string) fileSignature {
	if path == "" {
		return fileSignature{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileSignature{}
	}
	return fileSignature{
		exists:  true,
		modTime: info.ModTime().UnixNano(),
		size:    info.Size(),
	}
}

// Run runs the continuous Netlink-driven DDNS loop until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context, sighupCh <-chan os.Signal) error {
	refreshInterval, err := d.cfg.RefreshDuration()
	if err != nil {
		return fmt.Errorf("parse refresh_interval: %w", err)
	}
	retryInterval, err := d.cfg.RetryDuration()
	if err != nil {
		return fmt.Errorf("parse retry_interval: %w", err)
	}

	var changeCh <-chan struct{}
	if len(d.cfg.Domains) > 0 {
		ch, err := d.watcher.Watch(ctx, d.ipFamily, 500*time.Millisecond)
		if err != nil {
			return fmt.Errorf("start address watcher: %w", err)
		}
		changeCh = ch
	}

	if len(d.cfg.Domains) > 0 {
		d.logger.Info("watching for address changes",
			"provider", d.provider.Name(),
			"domains", d.cfg.Domains,
			"relay_domains", d.cfg.RelayDomains,
			"endpoint_family", d.ipFamily,
			"interface", d.cfg.Interface,
			"refresh_interval", refreshInterval.String(),
		)
	} else {
		d.logger.Info("starting relay-only ddns daemon",
			"provider", d.provider.Name(),
			"relay_domains", d.cfg.RelayDomains,
			"relay_state", d.relayStatePath,
			"refresh_interval", refreshInterval.String(),
		)
	}

	var (
		lastState  string
		lastErrMsg string
	)

	timer := time.NewTimer(0)
	defer timer.Stop()

	var (
		relayTicker   *time.Ticker
		relayTickCh   <-chan time.Time
		lastRelaySig  fileSignature
	)
	if d.relayTargetsFn != nil && d.relayStatePath != "" {
		lastRelaySig = statSignature(d.relayStatePath)
		relayTicker = time.NewTicker(d.relayPollInterval)
		defer relayTicker.Stop()
		relayTickCh = relayTicker.C
	}

	runAttempt := func(forceNow bool) {
		out, err := d.RunOnce(ctx, forceNow)
		if err == nil {
			relayUpdated := false
			for _, r := range out.Relays {
				if r.Updated {
					relayUpdated = true
					break
				}
			}
			if out.Updated || relayUpdated || lastState != "ok" {
				if len(d.cfg.Domains) > 0 {
					d.logger.Info("ddns sync ok",
						"updated", out.Updated,
						"ipv4", out.Addresses.IPv4,
						"ipv6", out.Addresses.IPv6,
						"message", out.Message,
						"relays", len(out.Relays),
					)
				}
				for _, r := range out.Relays {
					if r.Updated || lastState != "ok" {
						d.logger.Info("relay ddns sync ok",
							"relay", r.Name,
							"domains", r.Domains,
							"ipv4", r.IPv4,
							"ipv6", r.IPv6,
							"updated", r.Updated,
							"message", r.Message,
						)
					}
				}
			}
			lastState = "ok"
			lastErrMsg = ""
			resetTimer(timer, refreshInterval)
			return
		}
		if ctx.Err() != nil {
			return
		}
		errMsg := err.Error()
		if lastState != "fail" || errMsg != lastErrMsg {
			d.logger.Warn("ddns sync failed", "error", errMsg, "retry_in", retryInterval.String())
		}
		lastState = "fail"
		lastErrMsg = errMsg
		resetTimer(timer, retryInterval)
	}

	for {
		select {
		case <-ctx.Done():
			d.logger.Info("stopping ddns daemon")
			return nil
		case <-sighupCh:
			d.logger.Info("received SIGHUP; reloading token and forcing sync")
			d.ClearTokenCache()
			if d.relayStatePath != "" {
				lastRelaySig = statSignature(d.relayStatePath)
			}
			runAttempt(true)
		case _, ok := <-changeCh:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("netlink address watcher closed unexpectedly")
			}
			runAttempt(false)
		case <-relayTickCh:
			sig := statSignature(d.relayStatePath)
			if sig != lastRelaySig {
				lastRelaySig = sig
				d.logger.Info("relay state changed; syncing relay ddns", "path", d.relayStatePath)
				runAttempt(false)
			}
		case <-timer.C:
			runAttempt(true)
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}
