// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Nothing reads the filter's socket, so a packet queued on it stays there
// until the socket fills and the kernel drops every later packet.
func TestSocketFilterQueuesNoPacketsOnItsSocket(t *testing.T) {
	peerNS := newPeerNetNS(t)

	client := netip.AddrPortFrom(testPeerAddr, 40004)
	server := netip.AddrPortFrom(testHostAddr, 5354)

	serverConn, err := net.ListenPacket("udp4", server.String())
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })

	var clientConn *net.UDPConn
	inNetNS(t, peerNS, func() {
		var err error
		clientConn, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(client), net.UDPAddrFromAddrPort(server))
		require.NoError(t, err)
	})
	t.Cleanup(func() { clientConn.Close() })

	fetcher := newTestSockFlowFetcher(t)
	// packets that arrived before the filter was attached are queued whole
	drainSocket(t, fetcher.packetSock)

	exchangeUDP(t, clientConn, serverConn)
	waitForFlows(t, fetcher, [][2]netip.AddrPort{{client, server}, {server, client}})

	buf := make([]byte, 1)
	_, _, err = unix.Recvfrom(fetcher.packetSock, buf, unix.MSG_DONTWAIT)
	require.ErrorIs(t, err, unix.EAGAIN, "the socket filter queued a packet on its socket")
}

func drainSocket(t *testing.T, fd int) {
	t.Helper()

	buf := make([]byte, 1)
	for {
		_, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			require.ErrorIs(t, err, unix.EAGAIN)
			return
		}
	}
}

// Evicting the flows map while the fetcher closes it must not race. Run under
// -race.
func TestLookupAndDeleteMapWhileTheFetcherCloses(t *testing.T) {
	fetcher := newTestSockFlowFetcher(t)

	closed := make(chan struct{})
	evicted := make(chan struct{})
	go func() {
		defer close(evicted)
		for {
			select {
			case <-closed:
				return
			default:
				fetcher.LookupAndDeleteMap()
			}
		}
	}()

	require.NoError(t, fetcher.Close())
	close(closed)
	<-evicted

	assert.Empty(t, fetcher.LookupAndDeleteMap())
}
