// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A pod with its Kubernetes address on eth0 and a macvlan leg on the LAN
const testFibTrie = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.77.30.0/24 2 0 2
        |-- 10.77.30.0
           /24 link UNICAST
        |-- 10.77.30.55
           /32 host LOCAL
        |-- 10.77.30.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     |-- 10.244.1.7
        /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.77.30.55
        /32 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 10.244.1.7
        /32 host LOCAL
`

const testIfInet6 = `00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000a8bbccfffedd0011 02 40 20 80     eth0
fd000000000000000000000000000055 03 40 00 80     net1
`

func TestFibTrieLocalAddrs(t *testing.T) {
	addrs, err := fibTrieLocalAddrs(strings.NewReader(testFibTrie))
	require.NoError(t, err)

	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("10.77.30.55"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("10.244.1.7"),
	}, addrs)
}

func TestIfInet6Addrs(t *testing.T) {
	addrs, err := ifInet6Addrs(strings.NewReader(testIfInet6))
	require.NoError(t, err)

	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("fe80::a8bb:ccff:fedd:11"),
		netip.MustParseAddr("fd00::55"),
	}, addrs)
}

func TestIfInet6AddrsRejectsAMalformedLine(t *testing.T) {
	_, err := ifInet6Addrs(strings.NewReader("fe80 02 40 20 80 eth0\n"))
	assert.Error(t, err)
}
