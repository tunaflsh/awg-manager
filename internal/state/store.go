package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tunaflsh/awg-manager/internal/sysutil"
	"github.com/tunaflsh/awg-manager/internal/wgcrypto"
)

const (
	CurrentVersion = 1
	stateFileName  = "state.json"
	lockFileName   = "state.lock"
)

var peerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// State holds machine-local server key material and the peer registry.
type State struct {
	Version int        `json:"version"`
	Server  ServerKeys `json:"server"`
	Peers   []Peer     `json:"peers"`
}

// ServerKeys holds the server's X25519 keypair.
type ServerKeys struct {
	PrivateKey string    `json:"private_key,omitempty"`
	PublicKey  string    `json:"public_key,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

// Peer represents a single VPN client entry.
type Peer struct {
	Name         string    `json:"name"`
	IP           string    `json:"ip"`
	PrivateKey   string    `json:"private_key"`
	PublicKey    string    `json:"public_key"`
	PresharedKey string    `json:"preshared_key,omitempty"`
	AllowedIPs   []string  `json:"allowed_ips,omitempty"`
	Comment      string    `json:"comment,omitempty"`
	Disabled     bool      `json:"disabled,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// ValidatePeerName enforces safe, clean peer identifiers.
func ValidatePeerName(name string) error {
	if !peerNameRe.MatchString(name) {
		return fmt.Errorf("invalid peer name %q: must start with alphanumeric and contain 1..64 [A-Za-z0-9_-] characters", name)
	}
	return nil
}

// EnsureServerKeys generates a server keypair if missing, or derives the public key if absent.
func (s *State) EnsureServerKeys() (bool, error) {
	if s.Server.PrivateKey == "" {
		priv, pub, err := wgcrypto.GenerateKeyPair()
		if err != nil {
			return false, fmt.Errorf("generate server keypair: %w", err)
		}
		s.Server = ServerKeys{
			PrivateKey: priv,
			PublicKey:  pub,
			CreatedAt:  time.Now().UTC(),
		}
		return true, nil
	}
	if s.Server.PublicKey == "" {
		pub, err := wgcrypto.PublicKey(s.Server.PrivateKey)
		if err != nil {
			return false, fmt.Errorf("derive server public key: %w", err)
		}
		s.Server.PublicKey = pub
		return true, nil
	}
	return false, nil
}

// FindPeer returns a pointer to the named peer and its index, or (nil, -1).
func (s *State) FindPeer(name string) (*Peer, int) {
	for i := range s.Peers {
		if s.Peers[i].Name == name {
			return &s.Peers[i], i
		}
	}
	return nil, -1
}

// UsedIPs returns the set of IPv4 addresses currently assigned to all peers (including disabled ones).
func (s *State) UsedIPs() map[netip.Addr]struct{} {
	used := make(map[netip.Addr]struct{}, len(s.Peers))
	for _, p := range s.Peers {
		if addr, err := netip.ParseAddr(p.IP); err == nil {
			used[addr] = struct{}{}
		}
	}
	return used
}

// AddPeer appends a validated peer if no peer with the same name or IP exists.
func (s *State) AddPeer(p Peer) error {
	if err := ValidatePeerName(p.Name); err != nil {
		return err
	}
	if existing, _ := s.FindPeer(p.Name); existing != nil {
		return fmt.Errorf("peer already exists: %s", p.Name)
	}
	for _, other := range s.Peers {
		if other.IP == p.IP {
			return fmt.Errorf("address %s is already assigned to peer %s", p.IP, other.Name)
		}
	}
	s.Peers = append(s.Peers, p)
	return nil
}

// RemovePeer deletes the named peer and returns its former record.
func (s *State) RemovePeer(name string) (Peer, error) {
	p, idx := s.FindPeer(name)
	if p == nil {
		return Peer{}, fmt.Errorf("no such peer: %s", name)
	}
	removed := *p
	s.Peers = append(s.Peers[:idx], s.Peers[idx+1:]...)
	return removed, nil
}

// SetPeerDisabled updates a peer's disabled state and reports whether it changed.
func (s *State) SetPeerDisabled(name string, disabled bool) (bool, error) {
	p, _ := s.FindPeer(name)
	if p == nil {
		return false, fmt.Errorf("no such peer: %s", name)
	}
	if p.Disabled == disabled {
		return false, nil
	}
	p.Disabled = disabled
	return true, nil
}

// Store manages atomic, flock-serialized persistence of State inside a 0700 directory.
type Store struct {
	dir string
}

// NewStore creates a Store backed by dir.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// Path returns the full path to state.json.
func (s *Store) Path() string {
	return filepath.Join(s.dir, stateFileName)
}

// Load reads state.json under a shared lock when available.
// If the state file does not yet exist, an empty initialized State is returned.
func (s *Store) Load() (*State, error) {
	if _, err := os.Stat(s.Path()); errors.Is(err, os.ErrNotExist) {
		return &State{Version: CurrentVersion}, nil
	}
	lockFile, err := os.OpenFile(filepath.Join(s.dir, lockFileName), os.O_RDONLY, 0)
	if err == nil {
		defer lockFile.Close()
		if lockErr := unix.Flock(int(lockFile.Fd()), unix.LOCK_SH); lockErr == nil {
			defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()
		}
	}
	return s.readUnlocked()
}

// Update acquires an exclusive flock, loads state.json, runs fn, and atomically writes the updated state.
func (s *Store) Update(fn func(*State) error) error {
	if err := sysutil.EnsureDir(s.dir, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(s.dir, lockFileName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	defer lockFile.Close()

	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("acquire exclusive lock %s: %w", lockPath, err)
	}
	defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()

	st, err := s.readUnlocked()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}

	st.Version = CurrentVersion
	sort.Slice(st.Peers, func(i, j int) bool {
		return st.Peers[i].Name < st.Peers[j].Name
	})

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	raw = append(raw, '\n')
	return sysutil.WriteFileAtomic(s.Path(), raw, 0o600)
}

func (s *Store) readUnlocked() (*State, error) {
	raw, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return &State{Version: CurrentVersion}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state %s: %w", s.Path(), err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", s.Path(), err)
	}
	if st.Version == 0 {
		st.Version = CurrentVersion
	}
	if st.Version > CurrentVersion {
		return nil, fmt.Errorf("unsupported state version %d (max supported: %d)", st.Version, CurrentVersion)
	}
	return &st, nil
}
