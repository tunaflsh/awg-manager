package netwatch

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// AddrInfo represents an interface address and its Linux kernel Netlink metadata.
type AddrInfo struct {
	InterfaceIndex int
	InterfaceName  string
	Addr           netip.Addr
	Scope          uint8
	Flags          uint32
}

// IsDeprecated reports whether IFA_F_DEPRECATED is set.
func (a AddrInfo) IsDeprecated() bool { return a.Flags&unix.IFA_F_DEPRECATED != 0 }

// IsTentative reports whether IFA_F_TENTATIVE is set.
func (a AddrInfo) IsTentative() bool { return a.Flags&unix.IFA_F_TENTATIVE != 0 }

// IsDADFailed reports whether IFA_F_DADFAILED is set.
func (a AddrInfo) IsDADFailed() bool { return a.Flags&unix.IFA_F_DADFAILED != 0 }

// IsTemporary reports whether IFA_F_TEMPORARY (privacy extension) is set.
func (a AddrInfo) IsTemporary() bool { return a.Flags&unix.IFA_F_TEMPORARY != 0 }

// IsPermanent reports whether IFA_F_PERMANENT is set.
func (a AddrInfo) IsPermanent() bool { return a.Flags&unix.IFA_F_PERMANENT != 0 }

// AddressSet holds the selected global IPv4 and/or IPv6 addresses.
type AddressSet struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// Selector chooses the best address(es) for DDNS updates.
type Selector interface {
	Select(family, ifaceName string, preferStableIPv6 bool) (AddressSet, error)
}

// KernelSelector reads interface addresses directly from Linux Netlink RTM_GETADDR.
type KernelSelector struct{}

// Select queries live kernel addresses and applies SelectFromList.
func (KernelSelector) Select(family, ifaceName string, preferStableIPv6 bool) (AddressSet, error) {
	addrs, err := ListKernelAddresses()
	if err != nil {
		return AddressSet{}, err
	}
	return SelectFromList(addrs, family, ifaceName, preferStableIPv6)
}

// ListKernelAddresses queries all IPv4 and IPv6 addresses with kernel IFA_FLAGS via Netlink.
func ListKernelAddresses() ([]AddrInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	ifaceNames := make(map[int]string, len(ifaces))
	ifaceLoopback := make(map[int]bool, len(ifaces))
	for _, ifi := range ifaces {
		ifaceNames[ifi.Index] = ifi.Name
		ifaceLoopback[ifi.Index] = ifi.Flags&net.FlagLoopback != 0
	}

	rib, err := syscall.NetlinkRIB(unix.RTM_GETADDR, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("netlink RTM_GETADDR: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, fmt.Errorf("parse netlink messages: %w", err)
	}

	var out []AddrInfo
	for _, m := range msgs {
		if m.Header.Type == unix.NLMSG_DONE {
			break
		}
		if m.Header.Type != unix.RTM_NEWADDR {
			continue
		}
		if len(m.Data) < unix.SizeofIfAddrmsg {
			continue
		}
		ifm := (*unix.IfAddrmsg)(unsafe.Pointer(&m.Data[0]))
		idx := int(ifm.Index)
		if ifaceLoopback[idx] {
			continue
		}

		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}

		flags := uint32(ifm.Flags)
		var localBytes, addrBytes []byte
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.IFA_LOCAL:
				localBytes = a.Value
			case unix.IFA_ADDRESS:
				addrBytes = a.Value
			case unix.IFA_FLAGS:
				if len(a.Value) == 4 {
					flags = binary.NativeEndian.Uint32(a.Value)
				}
			}
		}

		rawIP := localBytes
		if len(rawIP) == 0 {
			rawIP = addrBytes
		}
		ip, ok := netip.AddrFromSlice(rawIP)
		if !ok {
			continue
		}
		ip = ip.Unmap()

		out = append(out, AddrInfo{
			InterfaceIndex: idx,
			InterfaceName:  ifaceNames[idx],
			Addr:           ip,
			Scope:          ifm.Scope,
			Flags:          flags,
		})
	}
	return out, nil
}

// SelectFromList chooses the best global IPv4 and/or IPv6 addresses from addrs.
func SelectFromList(addrs []AddrInfo, family, ifaceName string, preferStableIPv6 bool) (AddressSet, error) {
	var v4Candidates, v6Candidates []AddrInfo

	for _, a := range addrs {
		if a.InterfaceName == "lo" {
			continue
		}
		if ifaceName != "" && a.InterfaceName != ifaceName {
			continue
		}
		if a.Scope != unix.RT_SCOPE_UNIVERSE {
			continue
		}
		if a.IsDeprecated() || a.IsTentative() || a.IsDADFailed() {
			continue
		}
		if !a.Addr.IsValid() || !a.Addr.IsGlobalUnicast() {
			continue
		}
		if a.Addr.Is6() {
			if a.Addr.IsPrivate() { // excludes fc00::/7 ULA
				continue
			}
			v6Candidates = append(v6Candidates, a)
		} else if a.Addr.Is4() {
			if a.Addr.IsPrivate() || cgnatPrefix.Contains(a.Addr) {
				continue
			}
			v4Candidates = append(v4Candidates, a)
		}
	}

	sortCandidates := func(list []AddrInfo, preferStable bool) {
		sort.Slice(list, func(i, j int) bool {
			if preferStable && list[i].IsTemporary() != list[j].IsTemporary() {
				return !list[i].IsTemporary()
			}
			if list[i].IsPermanent() != list[j].IsPermanent() {
				return list[i].IsPermanent()
			}
			if list[i].InterfaceIndex != list[j].InterfaceIndex {
				return list[i].InterfaceIndex < list[j].InterfaceIndex
			}
			return list[i].Addr.Less(list[j].Addr)
		})
	}

	sortCandidates(v6Candidates, preferStableIPv6)
	sortCandidates(v4Candidates, false)

	var set AddressSet
	switch family {
	case "ipv6":
		if len(v6Candidates) == 0 {
			return set, fmt.Errorf("no global IPv6 address found")
		}
		set.IPv6 = v6Candidates[0].Addr.String()
	case "ipv4":
		if len(v4Candidates) == 0 {
			return set, fmt.Errorf("no public global IPv4 address found")
		}
		set.IPv4 = v4Candidates[0].Addr.String()
	case "dual":
		if len(v6Candidates) > 0 {
			set.IPv6 = v6Candidates[0].Addr.String()
		}
		if len(v4Candidates) > 0 {
			set.IPv4 = v4Candidates[0].Addr.String()
		}
		if set.IPv4 == "" && set.IPv6 == "" {
			return set, fmt.Errorf("no global IPv4 or IPv6 address found")
		}
	default:
		return set, fmt.Errorf("unsupported address family %q", family)
	}
	return set, nil
}
