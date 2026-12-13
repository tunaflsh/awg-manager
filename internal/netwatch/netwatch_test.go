package netwatch

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSelectFromListIPv6PriorityAndFiltering(t *testing.T) {
	addrs := []AddrInfo{
		// Loopback & link-local & ULA should be ignored.
		{InterfaceIndex: 1, InterfaceName: "lo", Addr: netip.MustParseAddr("::1"), Scope: unix.RT_SCOPE_HOST},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("fe80::1"), Scope: unix.RT_SCOPE_LINK},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("fd12:3456::1"), Scope: unix.RT_SCOPE_UNIVERSE},
		// Deprecated & tentative & DAD-failed should be ignored.
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::10"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: unix.IFA_F_DEPRECATED},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::11"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: unix.IFA_F_TENTATIVE},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::12"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: unix.IFA_F_DADFAILED},
		// Temporary privacy address appears BEFORE stable tokenized address.
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::aaaa"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: unix.IFA_F_TEMPORARY},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::beef"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: 0},
		// Private vs public IPv4.
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("192.168.178.20"), Scope: unix.RT_SCOPE_UNIVERSE},
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("100.64.0.10"), Scope: unix.RT_SCOPE_UNIVERSE},
		{InterfaceIndex: 3, InterfaceName: "eth0", Addr: netip.MustParseAddr("198.51.100.42"), Scope: unix.RT_SCOPE_UNIVERSE},
	}

	// Prefer stable IPv6 picks ::beef over temporary ::aaaa.
	got, err := SelectFromList(addrs, "ipv6", "", true)
	if err != nil {
		t.Fatalf("SelectFromList ipv6 failed: %v", err)
	}
	if got.IPv6 != "2001:db8::beef" {
		t.Fatalf("IPv6 = %q, want 2001:db8::beef", got.IPv6)
	}

	// Dual stack picks both public IPv4 and stable IPv6.
	got, err = SelectFromList(addrs, "dual", "", true)
	if err != nil {
		t.Fatalf("SelectFromList dual failed: %v", err)
	}
	if got.IPv4 != "198.51.100.42" || got.IPv6 != "2001:db8::beef" {
		t.Fatalf("dual = %+v, want v4=198.51.100.42 v6=2001:db8::beef", got)
	}

	// Interface filter excludes eth0's IPv4.
	if _, err := SelectFromList(addrs, "ipv4", "wlan0", true); err == nil {
		t.Fatal("expected error when wlan0 has no public IPv4")
	}

	// Falls back to temporary IPv6 if no stable address exists.
	tempOnly := []AddrInfo{
		{InterfaceIndex: 2, InterfaceName: "wlan0", Addr: netip.MustParseAddr("2001:db8::aaaa"), Scope: unix.RT_SCOPE_UNIVERSE, Flags: unix.IFA_F_TEMPORARY},
	}
	got, err = SelectFromList(tempOnly, "ipv6", "", true)
	if err != nil || got.IPv6 != "2001:db8::aaaa" {
		t.Fatalf("fallback to temporary IPv6 failed: got=%+v err=%v", got, err)
	}
}

func TestKernelNetlinkSmoke(t *testing.T) {
	if _, err := ListKernelAddresses(); err != nil {
		t.Fatalf("ListKernelAddresses failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	ch, err := (NetlinkWatcher{}).Watch(ctx, "ipv6", 20*time.Millisecond)
	if err != nil {
		t.Fatalf("NetlinkWatcher.Watch failed: %v", err)
	}
	for range ch {
	}
}
