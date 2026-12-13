package ipalloc

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestServerIPAndPoolBounds(t *testing.T) {
	cases := []struct {
		cidr      string
		wantSrv   string
		wantFirst string
		wantLast  string
		wantSize  uint32
	}{
		{"10.9.0.0/24", "10.9.0.1", "10.9.0.2", "10.9.0.254", 253},
		{"10.9.0.5/24", "10.9.0.1", "10.9.0.2", "10.9.0.254", 253},
		{"10.9.0.0/30", "10.9.0.1", "10.9.0.2", "10.9.0.2", 1},
		{"10.9.0.0/29", "10.9.0.1", "10.9.0.2", "10.9.0.6", 5},
		{"10.20.0.0/16", "10.20.0.1", "10.20.0.2", "10.20.255.254", 65533},
	}

	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		srv, err := ServerIP(p)
		if err != nil {
			t.Fatalf("%s ServerIP: %v", tc.cidr, err)
		}
		if srv.String() != tc.wantSrv {
			t.Fatalf("%s ServerIP = %s, want %s", tc.cidr, srv, tc.wantSrv)
		}
		first, last, size, err := PoolBounds(p)
		if err != nil {
			t.Fatalf("%s PoolBounds: %v", tc.cidr, err)
		}
		if first.String() != tc.wantFirst || last.String() != tc.wantLast || size != tc.wantSize {
			t.Fatalf("%s bounds = (%s..%s, %d), want (%s..%s, %d)",
				tc.cidr, first, last, size, tc.wantFirst, tc.wantLast, tc.wantSize)
		}
	}
}

func TestAllocateDeterminismCollisionAndExhaustion(t *testing.T) {
	p := netip.MustParsePrefix("10.9.0.0/29") // 5 peer slots: .2 .. .6
	used := map[netip.Addr]struct{}{}

	firstIP, err := Allocate(p, "phone", used)
	if err != nil {
		t.Fatalf("Allocate phone: %v", err)
	}
	again, err := Allocate(p, "phone", used)
	if err != nil || again != firstIP {
		t.Fatalf("Allocate not deterministic: %s vs %s (err=%v)", firstIP, again, err)
	}

	// Fill all 5 slots, forcing collisions and wrap-around.
	for i := range 5 {
		ip, err := Allocate(p, fmt.Sprintf("peer-%d", i), used)
		if err != nil {
			t.Fatalf("Allocate peer-%d failed: %v", i, err)
		}
		used[ip] = struct{}{}
	}
	if len(used) != 5 {
		t.Fatalf("expected 5 unique IPs, got %d", len(used))
	}
	if _, err := Allocate(p, "overflow", used); err == nil {
		t.Fatal("expected exhaustion error on full /29")
	}
}

func TestValidateExplicit(t *testing.T) {
	p := netip.MustParsePrefix("10.9.0.0/24")
	used := map[netip.Addr]struct{}{
		netip.MustParseAddr("10.9.0.10"): {},
	}
	for _, bad := range []string{"10.9.0.0", "10.9.0.1", "10.9.0.255", "10.9.0.10", "10.10.0.5", "2001:db8::2"} {
		if err := ValidateExplicit(p, netip.MustParseAddr(bad), used); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	if err := ValidateExplicit(p, netip.MustParseAddr("10.9.0.11"), used); err != nil {
		t.Fatalf("unexpected error for valid IP: %v", err)
	}
}
