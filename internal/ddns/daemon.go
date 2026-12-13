package ddns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/netwatch"
)

// Outcome describes the result of a single DDNS synchronization attempt.
type Outcome struct {
	Addresses netwatch.AddressSet `json:"addresses"`
	Updated   bool                `json:"updated"`
	Skipped   bool                `json:"skipped"`
	Message   string              `json:"message"`
}

// Daemon watches kernel address changes and keeps DDNS records updated.
type Daemon struct {
	cfg      config.DDNSConfig
	provider Provider
	tokens   *TokenResolver
	selector netwatch.Selector
	watcher  netwatch.Watcher
	logger   *slog.Logger

	cachedToken string
	lastAddrs   netwatch.AddressSet
	hasLast     bool
}

// NewDaemon constructs a DDNS Daemon.
func NewDaemon(
	cfg config.DDNSConfig,
	provider Provider,
	tokens *TokenResolver,
	selector netwatch.Selector,
	watcher netwatch.Watcher,
	logger *slog.Logger,
) *Daemon {
	if logger == nil {
		logger = slog.Default()
	}
	return &Daemon{
		cfg:      cfg,
		provider: provider,
		tokens:   tokens,
		selector: selector,
		watcher:  watcher,
		logger:   logger,
	}
}

// ClearTokenCache discards the cached API token (called on SIGHUP or provider auth rejection).
func (d *Daemon) ClearTokenCache() {
	d.cachedToken = ""
}

// RunOnce checks current addresses and updates the provider if changed or force is true.
func (d *Daemon) RunOnce(ctx context.Context, force bool) (Outcome, error) {
	if d.cachedToken == "" {
		tok, err := d.tokens.Resolve(ctx)
		if err != nil {
			return Outcome{}, fmt.Errorf("load token: %w", err)
		}
		d.cachedToken = tok
	}

	addrs, err := d.selector.Select(d.cfg.IPFamily, d.cfg.Interface, d.cfg.PreferStable())
	if err != nil {
		return Outcome{}, err
	}

	if d.hasLast && addrs == d.lastAddrs && !force {
		return Outcome{
			Addresses: addrs,
			Skipped:   true,
			Message:   fmt.Sprintf("unchanged (ipv4=%q ipv6=%q)", addrs.IPv4, addrs.IPv6),
		}, nil
	}

	res, err := d.provider.Update(ctx, UpdateRequest{
		Domains: d.cfg.Domains,
		Token:   d.cachedToken,
		IPv4:    addrs.IPv4,
		IPv6:    addrs.IPv6,
	})
	if err != nil {
		if errors.Is(err, ErrAuthRejected) {
			d.cachedToken = ""
		}
		return Outcome{Addresses: addrs}, err
	}

	d.lastAddrs = addrs
	d.hasLast = true
	return Outcome{
		Addresses: addrs,
		Updated:   res.Changed,
		Message:   res.Summary,
	}, nil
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

	changeCh, err := d.watcher.Watch(ctx, d.cfg.IPFamily, 500*time.Millisecond)
	if err != nil {
		return fmt.Errorf("start address watcher: %w", err)
	}

	d.logger.Info("watching for address changes",
		"provider", d.provider.Name(),
		"domains", d.cfg.Domains,
		"ip_family", d.cfg.IPFamily,
		"interface", d.cfg.Interface,
		"refresh_interval", refreshInterval.String(),
	)

	var (
		lastState  string
		lastErrMsg string
		force      = true
	)

	timer := time.NewTimer(0)
	defer timer.Stop()

	runAttempt := func(forceNow bool) {
		out, err := d.RunOnce(ctx, forceNow)
		if err == nil {
			if out.Updated || lastState != "ok" {
				d.logger.Info("ddns sync ok",
					"updated", out.Updated,
					"ipv4", out.Addresses.IPv4,
					"ipv6", out.Addresses.IPv6,
					"message", out.Message,
				)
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
			runAttempt(true)
		case _, ok := <-changeCh:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("netlink address watcher closed unexpectedly")
			}
			runAttempt(false)
		case <-timer.C:
			f := force
			force = true // subsequent timer ticks act as periodic backstop/retry
			runAttempt(f)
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
