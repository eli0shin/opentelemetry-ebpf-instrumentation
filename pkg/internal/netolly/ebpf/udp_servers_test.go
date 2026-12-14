// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	testHostNetNS = 4026531840
	testPodNetNS  = 4026532001
	testLXCNetNS  = 4026532002
	testPodPID    = 1234
	testLXCPID    = 5678
)

func listenerKey(addr netip.Addr, netns uint32, port uint16) NetSkListenerKey {
	key := NetSkListenerKey{Netns: netns, Port: port}
	key.Addr.In6U.U6Addr8 = addr.As16()

	return key
}

func TestUDPServerKeys(t *testing.T) {
	hostAddrs := []netip.Addr{netip.MustParseAddr("10.77.10.5"), netip.MustParseAddr("fd00::5")}
	podAddr := netip.MustParseAddr("10.244.1.7")

	resolver := udpBindAddrs{
		hostNetNS: testHostNetNS,
		hostAddrs: hostAddrs,
		podIPs: func(pid uint32) []netip.Addr {
			if pid == testPodPID {
				return []netip.Addr{podAddr}
			}
			return nil
		},
	}

	wildcard := netip.IPv6Unspecified()
	explicit := netip.MustParseAddr("192.168.1.20")

	keys := resolver.udpServerKeys(map[NetSkListenerKey]uint32{
		listenerKey(wildcard, testHostNetNS, 53):   1,
		listenerKey(wildcard, testPodNetNS, 5353):  testPodPID,
		listenerKey(wildcard, testLXCNetNS, 1900):  testLXCPID,
		listenerKey(explicit, testLXCNetNS, 51820): testLXCPID,
	})

	assert.Equal(t, map[NetSkUdpServerKeyT]struct{}{
		udpServerKey(hostAddrs[0], 53): {},
		udpServerKey(hostAddrs[1], 53): {},
		udpServerKey(podAddr, 5353):    {},
		udpServerKey(explicit, 51820):  {},
	}, keys)
}

func TestUDPServerKeysWithoutKubernetes(t *testing.T) {
	resolver := udpBindAddrs{hostNetNS: testHostNetNS}

	keys := resolver.udpServerKeys(map[NetSkListenerKey]uint32{
		listenerKey(netip.IPv6Unspecified(), testPodNetNS, 5353): testPodPID,
	})

	assert.Empty(t, keys)
}

func TestUDPServerKeyMapsIPv4(t *testing.T) {
	key := udpServerKey(netip.MustParseAddr("10.0.0.1"), 53)

	assert.Equal(t, [16]uint8{10: 0xff, 11: 0xff, 12: 10, 15: 1}, key.Addr.In6U.U6Addr8)
	assert.Equal(t, uint16(53), key.Port)
}
