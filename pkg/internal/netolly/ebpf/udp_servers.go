// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"log/slog"
	"net/netip"
)

// udpBindAddrs resolves the addresses of UDP sockets' bound local ends, and
// remembers the addresses of each network namespace it reads.
type udpBindAddrs struct {
	log *slog.Logger
	// netNSAddrs returns every address of the network namespace that process
	// pid runs in.
	netNSAddrs func(pid uint32) ([]netip.Addr, error)
	// byNetNS holds the addresses of each network namespace read so far, by
	// its inode number
	byNetNS map[uint32][]netip.Addr
}

func newUDPBindAddrs(log *slog.Logger, netNSAddrs func(pid uint32) ([]netip.Addr, error)) *udpBindAddrs {
	return &udpBindAddrs{
		log:        log,
		netNSAddrs: netNSAddrs,
		byNetNS:    map[uint32][]netip.Addr{},
	}
}

// udpServerKeys turns the UDP binds the iterators found, each keyed by its
// local end and holding the tgid of a process that holds it, into udp_servers
// keys. A bind to an address is kept as is. A wildcard bind is expanded to
// every address of its network namespace.
func (r *udpBindAddrs) udpServerKeys(binds map[NetSkListenerKey]uint32) map[NetSkUdpServerKeyT]struct{} {
	keys := map[NetSkUdpServerKeyT]struct{}{}

	for bind, pid := range binds {
		for _, addr := range r.addrs(bind, pid) {
			keys[udpServerKey(addr, bind.Port)] = struct{}{}
		}
	}

	return keys
}

func (r *udpBindAddrs) addrs(bind NetSkListenerKey, pid uint32) []netip.Addr {
	netNSAddrs := r.netNS(bind.Netns, pid)

	addr := netip.AddrFrom16(bind.Addr.In6U.U6Addr8)
	if !addr.IsUnspecified() {
		return []netip.Addr{addr}
	}

	return netNSAddrs
}

// netNS returns the addresses of network namespace netns, read through
// process pid on first use.
func (r *udpBindAddrs) netNS(netns, pid uint32) []netip.Addr {
	if addrs, ok := r.byNetNS[netns]; ok {
		return addrs
	}

	addrs, err := r.netNSAddrs(pid)
	if err != nil {
		// the process may have exited since the walk; another one in the
		// namespace may still be read
		r.log.Debug("can't read a network namespace's addresses",
			"netns", netns, "pid", pid, "error", err)
		return nil
	}
	r.byNetNS[netns] = addrs

	return addrs
}

// localAddrs returns local_addrs keys: every address of the network
// namespaces read so far.
func (r *udpBindAddrs) localAddrs() map[[16]byte]struct{} {
	keys := map[[16]byte]struct{}{}
	for _, addrs := range r.byNetNS {
		for _, addr := range addrs {
			keys[addr.As16()] = struct{}{}
		}
	}

	return keys
}

// udpServerKey encodes the address as flow_id does, IPv4 addresses IPv4-mapped.
func udpServerKey(addr netip.Addr, port uint16) NetSkUdpServerKeyT {
	key := NetSkUdpServerKeyT{Port: port}
	key.Addr.In6U.U6Addr8 = addr.As16()

	return key
}
