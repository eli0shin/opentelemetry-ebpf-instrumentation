// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"context"
	"net/netip"
)

// PodIPsFunc returns the IP addresses of the Kubernetes pod a process runs
// in, or nil if it runs in none.
type PodIPsFunc func(ctx context.Context, pid uint32) []netip.Addr

// udpBindAddrs resolves the addresses of a UDP socket's bound local end.
type udpBindAddrs struct {
	hostNetNS uint32
	hostAddrs []netip.Addr
	podIPs    func(pid uint32) []netip.Addr
}

// udpServerKeys turns the UDP binds the iterators found, each keyed by its
// local end and holding the tgid of a process that holds it, into udp_servers
// keys. A bind to an address is kept as is. A wildcard bind is expanded to the
// host's addresses in the host's network namespace and to the pod's addresses
// in a pod's. Wildcard binds in other namespaces are dropped.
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
	addr := netip.AddrFrom16(bind.Addr.In6U.U6Addr8)
	if !addr.IsUnspecified() {
		return []netip.Addr{addr}
	}

	if bind.Netns == r.hostNetNS {
		return r.hostAddrs
	}

	if r.podIPs == nil {
		return nil
	}

	return r.podIPs(pid)
}

// udpServerKey encodes the address as flow_id does, IPv4 addresses IPv4-mapped.
func udpServerKey(addr netip.Addr, port uint16) NetSkUdpServerKeyT {
	key := NetSkUdpServerKeyT{Port: port}
	key.Addr.In6U.U6Addr8 = addr.As16()

	return key
}
