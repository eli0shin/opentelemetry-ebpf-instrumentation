// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"errors"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	testHostNetNS    = 4026531840
	testPodNetNS     = 4026532001
	testMacvlanNetNS = 4026532002
	testHostPID      = 1
	testPodPID       = 1234
	testMacvlanPID   = 5678
	testExitedPID    = 9999
)

func listenerKey(addr netip.Addr, netns uint32, port uint16) NetSkListenerKey {
	key := NetSkListenerKey{Netns: netns, Port: port}
	key.Addr.In6U.U6Addr8 = addr.As16()

	return key
}

var (
	hostAddrs = []netip.Addr{netip.MustParseAddr("10.77.10.5"), netip.MustParseAddr("fd00::5")}
	podAddr   = netip.MustParseAddr("10.244.1.7")
	// a pod with a macvlan leg on the LAN besides its Kubernetes address
	macvlanPodAddrs = []netip.Addr{netip.MustParseAddr("10.244.1.8"), netip.MustParseAddr("10.77.30.55")}
)

func testNetNSAddrs(pid uint32) ([]netip.Addr, error) {
	switch pid {
	case testHostPID:
		return hostAddrs, nil
	case testPodPID:
		return []netip.Addr{podAddr}, nil
	case testMacvlanPID:
		return macvlanPodAddrs, nil
	default:
		return nil, errors.New("no such process")
	}
}

func TestUDPServerKeys(t *testing.T) {
	resolver := newUDPBindAddrs(slog.Default(), testNetNSAddrs)

	wildcard := netip.IPv6Unspecified()
	explicit := netip.MustParseAddr("192.168.1.20")

	keys := resolver.udpServerKeys(map[NetSkListenerKey]uint32{
		listenerKey(wildcard, testHostNetNS, 53):      testHostPID,
		listenerKey(wildcard, testPodNetNS, 5353):     testPodPID,
		listenerKey(wildcard, testMacvlanNetNS, 5540): testMacvlanPID,
		listenerKey(explicit, testPodNetNS, 51820):    testPodPID,
	})

	assert.Equal(t, map[NetSkUdpServerKeyT]struct{}{
		udpServerKey(hostAddrs[0], 53):         {},
		udpServerKey(hostAddrs[1], 53):         {},
		udpServerKey(podAddr, 5353):            {},
		udpServerKey(macvlanPodAddrs[0], 5540): {},
		udpServerKey(macvlanPodAddrs[1], 5540): {},
		udpServerKey(explicit, 51820):          {},
	}, keys)
}

func TestUDPServerKeysSkipANamespaceThatCantBeRead(t *testing.T) {
	resolver := newUDPBindAddrs(slog.Default(), testNetNSAddrs)
	explicit := netip.MustParseAddr("10.244.1.9")

	keys := resolver.udpServerKeys(map[NetSkListenerKey]uint32{
		listenerKey(netip.IPv6Unspecified(), testPodNetNS, 5353): testExitedPID,
		listenerKey(explicit, testPodNetNS, 51820):               testExitedPID,
	})

	assert.Equal(t, map[NetSkUdpServerKeyT]struct{}{udpServerKey(explicit, 51820): {}}, keys)
	assert.Empty(t, resolver.localAddrs())
}

func TestLocalAddrsCoverEveryNamespaceRead(t *testing.T) {
	resolver := newUDPBindAddrs(slog.Default(), testNetNSAddrs)
	resolver.netNS(testHostNetNS, testHostPID)

	resolver.udpServerKeys(map[NetSkListenerKey]uint32{
		listenerKey(netip.MustParseAddr("10.77.30.55"), testMacvlanNetNS, 5540): testMacvlanPID,
	})

	assert.Equal(t, map[[16]byte]struct{}{
		hostAddrs[0].As16():       {},
		hostAddrs[1].As16():       {},
		macvlanPodAddrs[0].As16(): {},
		macvlanPodAddrs[1].As16(): {},
	}, resolver.localAddrs())
}

func TestUDPServerKeyMapsIPv4(t *testing.T) {
	key := udpServerKey(netip.MustParseAddr("10.0.0.1"), 53)

	assert.Equal(t, [16]uint8{10: 0xff, 11: 0xff, 12: 10, 15: 1}, key.Addr.In6U.U6Addr8)
	assert.Equal(t, uint16(53), key.Port)
}
