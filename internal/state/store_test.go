package state

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStoreCRUDAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	store := NewStore(dir)

	// Load on missing file returns empty state.
	st, err := store.Load()
	if err != nil {
		t.Fatalf("Load on empty dir failed: %v", err)
	}
	if len(st.Peers) != 0 {
		t.Fatalf("expected 0 peers, got %d", len(st.Peers))
	}

	err = store.Update(func(s *State) error {
		changed, err := s.EnsureServerKeys()
		if err != nil || !changed {
			return fmt.Errorf("EnsureServerKeys: changed=%v err=%v", changed, err)
		}
		return s.AddPeer(Peer{
			Name:       "phone",
			IP:         "10.9.0.42",
			PrivateKey: "priv",
			PublicKey:  "pub",
			CreatedAt:  time.Now().UTC(),
		})
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	info, err := os.Stat(store.Path())
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("state.json perm = %o, want 0600", got)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat state dir: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("state dir perm = %o, want 0700", got)
	}

	// Disable and re-enable peer.
	err = store.Update(func(s *State) error {
		changed, err := s.SetPeerDisabled("phone", true)
		if err != nil || !changed {
			return fmt.Errorf("disable: changed=%v err=%v", changed, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("disable peer failed: %v", err)
	}
	st, err = store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	p, _ := st.FindPeer("phone")
	if p == nil || !p.Disabled {
		t.Fatalf("expected disabled peer phone, got %+v", p)
	}

	// Remove peer.
	err = store.Update(func(s *State) error {
		_, err := s.RemovePeer("phone")
		return err
	})
	if err != nil {
		t.Fatalf("RemovePeer failed: %v", err)
	}
	st, _ = store.Load()
	if len(st.Peers) != 0 {
		t.Fatalf("expected 0 peers after remove, got %d", len(st.Peers))
	}
}

func TestStoreConcurrentUpdates(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "state"))
	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := store.Update(func(s *State) error {
				return s.AddPeer(Peer{
					Name:       fmt.Sprintf("peer-%02d", idx),
					IP:         fmt.Sprintf("10.9.0.%d", idx+2),
					PrivateKey: "priv",
					PublicKey:  "pub",
					CreatedAt:  time.Now().UTC(),
				})
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent update error: %v", err)
	}
	st, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(st.Peers) != workers {
		t.Fatalf("expected %d peers, got %d", workers, len(st.Peers))
	}
}

func TestValidatePeerName(t *testing.T) {
	for _, valid := range []string{"phone", "laptop-1", "a_b_c", "A9"} {
		if err := ValidatePeerName(valid); err != nil {
			t.Fatalf("expected valid name %q, got %v", valid, err)
		}
	}
	for _, bad := range []string{"", ".hidden", "-dash", "a/b", "has space", "foo.bar"} {
		if err := ValidatePeerName(bad); err == nil {
			t.Fatalf("expected error for invalid name %q", bad)
		}
	}
}
