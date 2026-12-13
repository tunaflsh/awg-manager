package ipalloc

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// ServerIP returns the first usable host address in prefix (network + 1).
func ServerIP(prefix netip.Prefix) (netip.Addr, error) {
	if err := validatePrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	netU32 := addrToUint32(prefix.Masked().Addr())
	return uint32ToAddr(netU32 + 1), nil
}

// PoolBounds returns the inclusive [first, last] peer address range and pool size
// (excluding network address, server .1, and broadcast address).
func PoolBounds(prefix netip.Prefix) (first, last netip.Addr, size uint32, err error) {
	if err := validatePrefix(prefix); err != nil {
		return netip.Addr{}, netip.Addr{}, 0, err
	}
	masked := prefix.Masked()
	hostBits := 32 - masked.Bits()
	netU32 := addrToUint32(masked.Addr())
	bcastU32 := netU32 + (uint32(1) << hostBits) - 1

	firstU32 := netU32 + 2
	lastU32 := bcastU32 - 1
	if firstU32 > lastU32 {
		return netip.Addr{}, netip.Addr{}, 0, fmt.Errorf("subnet %s has no usable peer addresses", prefix)
	}
	return uint32ToAddr(firstU32), uint32ToAddr(lastU32), lastU32 - firstU32 + 1, nil
}

// Allocate deterministically maps name into the peer IP pool of prefix,
// probing linearly forward on collision.
func Allocate(prefix netip.Prefix, name string, used map[netip.Addr]struct{}) (netip.Addr, error) {
	first, _, size, err := PoolBounds(prefix)
	if err != nil {
		return netip.Addr{}, err
	}
	firstU32 := addrToUint32(first)

	sum := sha256.Sum256([]byte("awg-manager:ip:" + name))
	start := binary.BigEndian.Uint32(sum[:4]) % size

	for i := range size {
		candidate := uint32ToAddr(firstU32 + (start+i)%size)
		if _, taken := used[candidate]; !taken {
			return candidate, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free peer addresses remaining in %s", prefix)
}

// ValidateExplicit verifies that ip is a valid, unallocated peer host address inside prefix.
func ValidateExplicit(prefix netip.Prefix, ip netip.Addr, used map[netip.Addr]struct{}) error {
	if !ip.Is4() {
		return fmt.Errorf("address %s must be an IPv4 address", ip)
	}
	first, last, _, err := PoolBounds(prefix)
	if err != nil {
		return err
	}
	ipU32 := addrToUint32(ip)
	if ipU32 < addrToUint32(first) || ipU32 > addrToUint32(last) {
		return fmt.Errorf("address %s must be within peer pool %s-%s of %s", ip, first, last, prefix.Masked())
	}
	if _, taken := used[ip]; taken {
		return fmt.Errorf("address %s is already assigned to another peer", ip)
	}
	return nil
}

func validatePrefix(prefix netip.Prefix) error {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return fmt.Errorf("invalid IPv4 subnet %q", prefix)
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return fmt.Errorf("subnet %s prefix length must be between /8 and /30", prefix)
	}
	return nil
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
