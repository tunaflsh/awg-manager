package netwatch

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Watcher emits notifications whenever kernel interface addresses change.
type Watcher interface {
	Watch(ctx context.Context, family string, debounce time.Duration) (<-chan struct{}, error)
}

// NetlinkWatcher subscribes to Linux Netlink RTMGRP_*_IFADDR multicast notifications.
type NetlinkWatcher struct{}

// Watch opens a non-blocking Netlink route socket and emits debounced change signals on address events.
func (NetlinkWatcher) Watch(ctx context.Context, family string, debounce time.Duration) (<-chan struct{}, error) {
	var groups uint32
	switch family {
	case "ipv6":
		groups = unix.RTMGRP_IPV6_IFADDR
	case "ipv4":
		groups = unix.RTMGRP_IPV4_IFADDR
	case "dual":
		groups = unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR
	default:
		return nil, fmt.Errorf("unsupported address family %q", family)
	}
	if debounce <= 0 {
		debounce = 500 * time.Millisecond
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open netlink socket: %w", err)
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: groups,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind netlink socket: %w", err)
	}

	ch := make(chan struct{}, 1)
	go func() {
		defer close(ch)
		defer func() { _ = unix.Close(fd) }()

		buf := make([]byte, 64*1024)
		var pending bool
		var fireAt time.Time

		for {
			if ctx.Err() != nil {
				return
			}

			timeoutMs := 250
			if pending {
				rem := time.Until(fireAt)
				if rem <= 0 {
					select {
					case ch <- struct{}{}:
					default:
					}
					pending = false
					continue
				}
				if ms := int(rem.Milliseconds()); ms < timeoutMs {
					if ms < 1 {
						ms = 1
					}
					timeoutMs = ms
				}
			}

			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, timeoutMs)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if n == 0 || fds[0].Revents&unix.POLLIN == 0 {
				continue
			}

			// Drain all queued netlink packets.
			relevant := false
			for {
				nr, _, rerr := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
				if rerr != nil {
					if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
						break
					}
					if errors.Is(rerr, unix.ENOBUFS) {
						// Kernel dropped packets; still trigger a refresh.
						relevant = true
						break
					}
					return
				}
				msgs, perr := syscall.ParseNetlinkMessage(buf[:nr])
				if perr != nil {
					relevant = true
					continue
				}
				for _, m := range msgs {
					if m.Header.Type == unix.RTM_NEWADDR || m.Header.Type == unix.RTM_DELADDR {
						relevant = true
					}
				}
			}

			if relevant {
				pending = true
				fireAt = time.Now().Add(debounce)
			}
		}
	}()

	return ch, nil
}
