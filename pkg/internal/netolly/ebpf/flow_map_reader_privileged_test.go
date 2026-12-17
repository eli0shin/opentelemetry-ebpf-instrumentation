// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"io"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	segmentLen         = 1000
	segmentsDuringRead = 3
)

// A read deletes a flow, then the flow's next packet starts a new entry on
// one CPU while the read goes on to a flow with a later packet. Only that
// CPU's slot holds the flow's initiator, as the others start empty when
// later packets land on them.
func TestReadKeepsTheInitiatorOfAFlowWhosePacketsArriveDuringIt(t *testing.T) {
	cpuA, cpuB := twoCPUs(t)
	peerNS := newPeerNetNS(t)
	fetcher := newTestSockFlowFetcher(t)

	server := netip.AddrPortFrom(testHostAddr, 8080)
	ln, err := net.Listen("tcp4", server.String())
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	var clientConn net.Conn
	inNetNS(t, peerNS, func() {
		var err error
		clientConn, err = net.Dial("tcp4", server.String())
		require.NoError(t, err)
	})
	t.Cleanup(func() { clientConn.Close() })
	client := netip.MustParseAddrPort(clientConn.LocalAddr().String())

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })

	exchangeTCP(t, clientConn, serverConn)

	flowMap := &midReadMap{t: t, Map: fetcher.objects.AggregatedFlows}
	flowMap.duringRead = func() (src, dst netip.AddrPort) {
		onCPU(t, cpuA, func() {
			for range segmentsDuringRead {
				sendSegment(t, clientConn, serverConn)
			}
		})
		// the reply's flow, whose packet comes after them, is read later
		sendSegment(t, serverConn, clientConn)
		return server, client
	}
	reader := newTestBatchReader(flowMap)
	_, err = reader.lookupAndDeleteMap()
	require.NoError(t, err)

	onCPU(t, cpuB, func() {
		sendSegment(t, clientConn, serverConn)
	})

	flows, err := reader.lookupAndDeleteMap()
	require.NoError(t, err)
	request := flowMetrics(flows, client, server)
	require.NotNil(t, request, "request flow not read")
	assert.Equal(t, uint8(InitiatorSrc), request.Initiator)
	assert.GreaterOrEqual(t, request.Bytes, uint64((segmentsDuringRead+1)*segmentLen),
		"the segments sent during the first read are counted")
}

// midReadMap runs duringRead once, inside a read: after the read's first
// batch has deleted the flows it returned. The read then also returns the
// flow from src to dst that duringRead names, as a read returns the flows it
// reaches after packets arrive.
type midReadMap struct {
	*ebpf.Map
	t          *testing.T
	duringRead func() (src, dst netip.AddrPort)
}

func (m *midReadMap) BatchLookupAndDelete(cursor *ebpf.MapBatchCursor, keysOut, valuesOut any, opts *ebpf.BatchOptions) (int, error) {
	n, err := m.Map.BatchLookupAndDelete(cursor, keysOut, valuesOut, opts)
	if m.duringRead == nil {
		return n, err
	}
	src, dst := m.duringRead()
	m.duringRead = nil

	key, perCPU := m.takeFlow(src, dst)
	keys := keysOut.([]NetFlowId)
	values := valuesOut.([]NetFlowMetrics)
	keys[n] = key
	copy(values[n*len(perCPU):], perCPU)
	return n + 1, err
}

func (m *midReadMap) takeFlow(src, dst netip.AddrPort) (NetFlowId, []NetFlowMetrics) {
	var key NetFlowId
	var perCPU []NetFlowMetrics
	for entries := m.Iterate(); entries.Next(&key, &perCPU); {
		if isFlow(key, src, dst) {
			require.NoError(m.t, m.Delete(&key))
			return key, perCPU
		}
	}
	require.FailNow(m.t, "flow not in the map", "%s -> %s", src, dst)
	return key, nil
}

func newTestBatchReader(flowMap ebpfBatchMap) *flowMapBatchReader {
	possibleCPUs := ebpf.MustPossibleCPU()
	return &flowMapBatchReader{
		flowMap:      flowMap,
		cacheMaxSize: testCacheMax,
		possibleCPUs: possibleCPUs,
		cachedKeys:   make([]NetFlowId, defaultReadBatchLen),
		cachedValues: make([]NetFlowMetrics, defaultReadBatchLen*possibleCPUs),
	}
}

// sendSegment sends a segment from one end and waits for the other to read
// it, so the packet has passed the socket filter.
func sendSegment(t *testing.T, from, to net.Conn) {
	t.Helper()

	buf := make([]byte, segmentLen)
	_, err := from.Write(buf)
	require.NoError(t, err)
	_, err = io.ReadFull(to, buf)
	require.NoError(t, err)
}

func flowMetrics(flows map[NetFlowId]*NetFlowMetrics, src, dst netip.AddrPort) *NetFlowMetrics {
	for id, metrics := range flows {
		if isFlow(id, src, dst) {
			return metrics
		}
	}
	return nil
}

func twoCPUs(t *testing.T) (int, int) {
	t.Helper()

	var allowed unix.CPUSet
	require.NoError(t, unix.SchedGetaffinity(0, &allowed))
	var cpus []int
	for cpu := 0; cpu < len(allowed)*bits.UintSize && len(cpus) < 2; cpu++ {
		if allowed.IsSet(cpu) {
			cpus = append(cpus, cpu)
		}
	}
	if len(cpus) < 2 {
		t.Skip("needs two CPUs")
	}
	return cpus[0], cpus[1]
}

// onCPU runs fn on a thread bound to cpu. A packet sent through a veth is
// received on the sender's CPU, where the socket filter counts it.
func onCPU(t *testing.T, cpu int, fn func()) {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var original unix.CPUSet
	require.NoError(t, unix.SchedGetaffinity(0, &original))
	var selected unix.CPUSet
	selected.Set(cpu)
	require.NoError(t, unix.SchedSetaffinity(0, &selected))
	defer func() { require.NoError(t, unix.SchedSetaffinity(0, &original)) }()

	fn()
}
