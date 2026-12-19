package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tunaflsh/awg-manager/internal/config"
	"github.com/tunaflsh/awg-manager/internal/sysutil"
)

const CurrentStateVersion = 1

// RuntimeState holds non-secret runtime relay metadata (active relay selection and
// live cloud-provisioned relay instances).
type RuntimeState struct {
	Version     int                        `json:"version"`
	ActiveRelay string                     `json:"active_relay,omitempty"`
	Instances   map[string]ManagedInstance `json:"instances,omitempty"`
}

// ManagedInstance tracks a live cloud-provisioned relay VPS managed by awg-manager.
type ManagedInstance struct {
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	ServerID  string    `json:"server_id"`
	Hostname  string    `json:"hostname,omitempty"`
	Zone      string    `json:"zone,omitempty"`
	Plan      string    `json:"plan,omitempty"`
	OS        string    `json:"os,omitempty"`
	IPv4         string    `json:"ipv4,omitempty"`
	IPv6         string    `json:"ipv6,omitempty"`
	ListenFamily string    `json:"listen_family,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// PreferredSSHTarget returns the preferred root@<host> SSH target for this instance
// (IPv6 first when available, falling back to IPv4).
func (m ManagedInstance) PreferredSSHTarget() string {
	return m.PreferredSSHTargetForFamily("")
}

// PreferredSSHTargetForFamily returns the preferred root@<host> SSH target for this instance,
// preferring IPv4 first when remoteFamily is "ipv4", and IPv6 first otherwise.
func (m ManagedInstance) PreferredSSHTargetForFamily(remoteFamily string) string {
	if strings.EqualFold(strings.TrimSpace(remoteFamily), "ipv4") {
		if v4 := strings.TrimSpace(m.IPv4); v4 != "" {
			return "root@" + v4
		}
		if v6 := strings.TrimSpace(m.IPv6); v6 != "" {
			return "root@" + v6
		}
		return ""
	}
	if v6 := strings.TrimSpace(m.IPv6); v6 != "" {
		return "root@" + v6
	}
	if v4 := strings.TrimSpace(m.IPv4); v4 != "" {
		return "root@" + v4
	}
	return ""
}

// StateStore manages atomic, flock-serialized persistence of RuntimeState.
type StateStore struct {
	path string
}

// NewStateStore creates a StateStore backed by the given file path.
func NewStateStore(path string) *StateStore {
	return &StateStore{path: path}
}

// Path returns the path to the relay runtime state JSON file.
func (s *StateStore) Path() string {
	return s.path
}

// Load reads the relay runtime state under a shared lock when available.
// If the file does not exist yet, an empty RuntimeState is returned.
func (s *StateStore) Load() (*RuntimeState, error) {
	if _, err := os.Stat(s.path); errors.Is(err, os.ErrNotExist) {
		return &RuntimeState{
			Version:   CurrentStateVersion,
			Instances: make(map[string]ManagedInstance),
		}, nil
	}
	lockFile, err := os.OpenFile(s.lockPath(), os.O_RDONLY, 0)
	if err == nil {
		defer lockFile.Close()
		if lockErr := unix.Flock(int(lockFile.Fd()), unix.LOCK_SH); lockErr == nil {
			defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()
		}
	}
	return s.readUnlocked()
}

// Update acquires an exclusive flock, loads RuntimeState, invokes fn, and writes atomically.
func (s *StateStore) Update(fn func(*RuntimeState) error) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create relay state dir: %w", err)
	}
	lockFile, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open relay state lock %s: %w", s.lockPath(), err)
	}
	defer lockFile.Close()

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock relay state %s: %w", s.lockPath(), err)
	}
	defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()

	st, err := s.readUnlocked()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}

	st.Version = CurrentStateVersion
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal relay state: %w", err)
	}
	raw = append(raw, '\n')
	return sysutil.WriteFileAtomic(s.path, raw, 0o644)
}

func (s *StateStore) lockPath() string {
	return s.path + ".lock"
}

func (s *StateStore) readUnlocked() (*RuntimeState, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return &RuntimeState{
			Version:   CurrentStateVersion,
			Instances: make(map[string]ManagedInstance),
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read relay state %s: %w", s.path, err)
	}
	var st RuntimeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse relay state %s: %w", s.path, err)
	}
	if st.Version == 0 {
		st.Version = CurrentStateVersion
	}
	if st.Version > CurrentStateVersion {
		return nil, fmt.Errorf("unsupported relay state version %d (max supported: %d)", st.Version, CurrentStateVersion)
	}
	if st.Instances == nil {
		st.Instances = make(map[string]ManagedInstance)
	}
	return &st, nil
}

// DefaultRelayName returns ddns.relay_default if configured; otherwise, when exactly
// one static relay (provider == "") is defined in [relays.*], it auto-defaults to that relay.
func DefaultRelayName(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if rd := strings.TrimSpace(cfg.DDNS.RelayDefault); rd != "" {
		return rd
	}
	var staticNames []string
	for _, name := range cfg.RelayNames() {
		r := cfg.Relays[name]
		if strings.TrimSpace(r.Provider) == "" && (strings.TrimSpace(r.Endpoint) != "" || strings.TrimSpace(r.EndpointIPv6) != "") {
			staticNames = append(staticNames, name)
		}
	}
	if len(staticNames) == 1 {
		return staticNames[0]
	}
	return ""
}

// ActiveRelayName returns the effective active relay name: runtime state first,
// falling back to DefaultRelayName (ddns.relay_default or sole static relay).
func ActiveRelayName(cfg *config.Config, st *RuntimeState) string {
	if st != nil && strings.TrimSpace(st.ActiveRelay) != "" {
		return strings.TrimSpace(st.ActiveRelay)
	}
	return DefaultRelayName(cfg)
}

// EffectiveEndpoint returns the preferred client-facing endpoint host for relay name,
// honoring listen_family ("ipv6" prefers IPv6; "ipv4"/"dual" prefer IPv4).
func EffectiveEndpoint(cfg *config.Config, st *RuntimeState, name string) string {
	preferV6 := false
	if st != nil {
		if inst, ok := st.Instances[name]; ok && strings.TrimSpace(inst.ListenFamily) != "" {
			preferV6 = strings.EqualFold(strings.TrimSpace(inst.ListenFamily), "ipv6")
		} else if cfg != nil {
			if r, ok := cfg.Relays[name]; ok && r.EffectiveListenFamily() == "ipv6" {
				preferV6 = true
			}
		}
	} else if cfg != nil {
		if r, ok := cfg.Relays[name]; ok && r.EffectiveListenFamily() == "ipv6" {
			preferV6 = true
		}
	}
	if st != nil {
		if inst, ok := st.Instances[name]; ok {
			if preferV6 {
				if v6 := strings.TrimSpace(inst.IPv6); v6 != "" {
					return v6
				}
			}
			if v4 := strings.TrimSpace(inst.IPv4); v4 != "" {
				return v4
			}
			if v6 := strings.TrimSpace(inst.IPv6); v6 != "" {
				return v6
			}
		}
	}
	if cfg != nil {
		if r, ok := cfg.Relays[name]; ok {
			if preferV6 {
				if v6 := strings.TrimSpace(r.EndpointIPv6); v6 != "" {
					return v6
				}
			}
			if ep := strings.TrimSpace(r.Endpoint); ep != "" {
				return ep
			}
			if v6 := strings.TrimSpace(r.EndpointIPv6); v6 != "" {
				return v6
			}
		}
	}
	return ""
}

// EffectiveIPs returns the literal IPv4 and/or IPv6 addresses available for relay name.
func EffectiveIPs(cfg *config.Config, st *RuntimeState, name string) (ipv4, ipv6 string) {
	if st != nil {
		if inst, ok := st.Instances[name]; ok {
			if addr, err := netip.ParseAddr(strings.TrimSpace(inst.IPv4)); err == nil && addr.Is4() {
				ipv4 = addr.String()
			}
			if addr, err := netip.ParseAddr(strings.TrimSpace(inst.IPv6)); err == nil && addr.Is6() {
				ipv6 = addr.String()
			}
			if ipv4 != "" || ipv6 != "" {
				return ipv4, ipv6
			}
		}
	}
	if cfg != nil {
		if r, ok := cfg.Relays[name]; ok {
			if addr, err := netip.ParseAddr(strings.TrimSpace(r.Endpoint)); err == nil {
				if addr.Is4() {
					ipv4 = addr.String()
				} else if addr.Is6() {
					ipv6 = addr.String()
				}
			}
			if ipv6 == "" {
				if addr, err := netip.ParseAddr(strings.TrimSpace(r.EndpointIPv6)); err == nil && addr.Is6() {
					ipv6 = addr.String()
				}
			}
		}
	}
	return ipv4, ipv6
}

// EffectiveDDNSAddrs returns the IPv4 and/or IPv6 addresses to publish for relay name
// according to its configured listen_family ("ipv4" -> A only, "ipv6" -> AAAA only, "dual" -> A + AAAA).
func EffectiveDDNSAddrs(cfg *config.Config, st *RuntimeState, name string) (ipv4, ipv6 string, ok bool) {
	v4, v6 := EffectiveIPs(cfg, st, name)
	var lf string
	if st != nil {
		if inst, exists := st.Instances[name]; exists && strings.TrimSpace(inst.ListenFamily) != "" {
			lf = strings.ToLower(strings.TrimSpace(inst.ListenFamily))
		}
	}
	if lf == "" && cfg != nil {
		if r, exists := cfg.Relays[name]; exists {
			lf = r.EffectiveListenFamily()
		}
	}
	switch lf {
	case "ipv4":
		return v4, "", v4 != ""
	case "ipv6":
		return "", v6, v6 != ""
	case "dual":
		return v4, v6, v4 != "" || v6 != ""
	default:
		return "", "", false
	}
}

// EffectiveSSHTarget returns the SSH target for relay name: live ManagedInstance
// preferred SSH target (matching remote_family when known) if running, else config ssh, else root@<endpoint>.
func EffectiveSSHTarget(cfg *config.Config, st *RuntimeState, name string) string {
	var remoteFam string
	if cfg != nil {
		if r, ok := cfg.Relays[name]; ok {
			remoteFam = r.EffectiveRemoteFamily(cfg.Server.EffectiveEndpointFamily())
		}
	}
	if st != nil {
		if inst, ok := st.Instances[name]; ok {
			if target := inst.PreferredSSHTargetForFamily(remoteFam); target != "" {
				return target
			}
		}
	}
	if cfg != nil {
		if r, ok := cfg.Relays[name]; ok {
			if s := strings.TrimSpace(r.SSH); s != "" {
				return s
			}
			if ep := strings.TrimSpace(r.Endpoint); ep != "" {
				return "root@" + ep
			}
			if ep6 := strings.TrimSpace(r.EndpointIPv6); ep6 != "" {
				return "root@" + ep6
			}
		}
	}
	return ""
}

// DDNSTarget describes one relay DNS mapping to publish via DDNS (A, AAAA, or both per listen_family).
type DDNSTarget struct {
	RelayName string   `json:"relay_name"`
	Domains   []string `json:"domains"`
	IPv4      string   `json:"ipv4,omitempty"`
	IPv6      string   `json:"ipv6,omitempty"`
}

// FormatDDNSAddrs formats non-empty IPv4/IPv6 addresses for display (e.g. "203.0.113.10" or "203.0.113.10, 2001:db8::1").
func FormatDDNSAddrs(ipv4, ipv6 string) string {
	switch {
	case ipv4 != "" && ipv6 != "":
		return ipv4 + ", " + ipv6
	case ipv4 != "":
		return ipv4
	default:
		return ipv6
	}
}

// ResolveDDNSTargets computes all relay DDNS targets to publish from config + runtime state:
//  1. [ddns].relay_domains -> IP(s) of the currently active relay (state.ActiveRelay, ddns.relay_default,
//     or the sole configured static relay) filtered by its listen_family. Silently skipped when no active relay or running IP exists.
//  2. Per-relay [relays.<name>].ddns_domains -> IP(s) of that relay filtered by its listen_family.
func ResolveDDNSTargets(cfg *config.Config, st *RuntimeState) ([]DDNSTarget, error) {
	if cfg == nil {
		return nil, nil
	}
	var targets []DDNSTarget

	if len(cfg.DDNS.RelayDomains) > 0 {
		active := ActiveRelayName(cfg, st)
		if active != "" {
			if v4, v6, ok := EffectiveDDNSAddrs(cfg, st, active); ok {
				doms := make([]string, len(cfg.DDNS.RelayDomains))
				copy(doms, cfg.DDNS.RelayDomains)
				targets = append(targets, DDNSTarget{
					RelayName: active,
					Domains:   doms,
					IPv4:      v4,
					IPv6:      v6,
				})
			} else if r, exists := cfg.Relays[active]; exists {
				if strings.TrimSpace(r.Provider) == "" {
					return nil, fmt.Errorf("active static relay %q has no %s address to publish to ddns.relay_domains", active, r.EffectiveListenFamily())
				}
				if st != nil {
					if _, running := st.Instances[active]; running {
						return nil, fmt.Errorf("active cloud relay %q is running but has no %s address to publish to ddns.relay_domains", active, r.EffectiveListenFamily())
					}
				}
			}
		}
	}

	for _, name := range cfg.RelayNames() {
		r := cfg.Relays[name]
		if len(r.DDNSDomains) == 0 {
			continue
		}
		v4, v6, ok := EffectiveDDNSAddrs(cfg, st, name)
		if !ok {
			if strings.TrimSpace(r.Provider) == "" {
				return nil, fmt.Errorf("static relay %q has no %s address to publish to relays.%s.ddns_domains", name, r.EffectiveListenFamily(), name)
			}
			if st != nil {
				if _, running := st.Instances[name]; running {
					return nil, fmt.Errorf("cloud relay %q is running but has no %s address to publish to relays.%s.ddns_domains", name, r.EffectiveListenFamily(), name)
				}
			}
			// A dynamic cloud relay that isn't currently running has no IP to publish; skip cleanly.
			continue
		}
		doms := make([]string, len(r.DDNSDomains))
		copy(doms, r.DDNSDomains)
		targets = append(targets, DDNSTarget{
			RelayName: name,
			Domains:   doms,
			IPv4:      v4,
			IPv6:      v6,
		})
	}

	return targets, nil
}
