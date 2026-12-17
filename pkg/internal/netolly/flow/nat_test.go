// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/netolly/flow/transport"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// A pod's connection to the API server through the kubernetes Service, as
// talos-worker-07's conntrack lists it: DNAT'd to a control plane and
// masqueraded to the worker's address.
var (
	natPod          = mapped("10.244.10.213", 47694)
	natService      = mapped("10.96.0.1", 443)
	natControlPlane = mapped("10.77.10.51", 6443)
	natWorker       = mapped("10.77.10.68", 56020)

	apiServerEntry = NATEntry{
		Original: NATTuple{Protocol: uint8(transport.TCP), Src: natPod, Dst: natService},
		Reply:    NATTuple{Protocol: uint8(transport.TCP), Src: natControlPlane, Dst: natWorker},
	}
)

// The interfaces the worker's packet socket sees the connection on
const (
	vethIfIndex = 21
	cni0IfIndex = 11
	eth0IfIndex = 2
)

func mapped(addr string, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16(netip.MustParseAddr(addr).As16()), port)
}

func tcpRecord(ifIndex uint32, src, dst netip.AddrPort, initiator uint8) *ebpf.Record {
	id := ebpf.NetFlowId{
		IfIndex:           ifIndex,
		SrcPort:           src.Port(),
		DstPort:           dst.Port(),
		TransportProtocol: uint8(transport.TCP),
	}
	id.SrcIp.In6U.U6Addr8 = src.Addr().As16()
	id.DstIp.In6U.U6Addr8 = dst.Addr().As16()

	return ebpf.NewRecord(id, ebpf.NetFlowMetrics{Bytes: 100, Initiator: initiator})
}

func ends(r *ebpf.Record) [2]netip.AddrPort {
	return [2]netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom16(r.CommonAttrs.SrcAddr), r.CommonAttrs.SrcPort),
		netip.AddrPortFrom(netip.AddrFrom16(r.CommonAttrs.DstAddr), r.CommonAttrs.DstPort),
	}
}

func TestNATTableGivesEveryCopyTheTrueEnds(t *testing.T) {
	table := newNATTable([]NATEntry{apiServerEntry})

	request := [2]netip.AddrPort{natPod, natControlPlane}
	response := [2]netip.AddrPort{natControlPlane, natPod}

	for _, tc := range []struct {
		name      string
		src, dst  netip.AddrPort
		want      [2]netip.AddrPort
		initiator uint8
	}{
		{name: "request before NAT (veth)", src: natPod, dst: natService, want: request, initiator: ebpf.InitiatorSrc},
		{name: "request after DNAT (cni0)", src: natPod, dst: natControlPlane, want: request, initiator: ebpf.InitiatorSrc},
		{name: "request after SNAT (eth0)", src: natWorker, dst: natControlPlane, want: request, initiator: ebpf.InitiatorSrc},
		{name: "response before NAT (eth0)", src: natControlPlane, dst: natWorker, want: response, initiator: ebpf.InitiatorDst},
		{name: "response after NAT (cni0, veth)", src: natService, dst: natPod, want: response, initiator: ebpf.InitiatorDst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := tcpRecord(eth0IfIndex, tc.src, tc.dst, 0)
			table.resolve(record)

			assert.Equal(t, tc.want, ends(record))
			assert.Equal(t, tc.initiator, record.Metrics.Initiator)
		})
	}
}

func TestNATTableKeepsAKnownInitiator(t *testing.T) {
	table := newNATTable([]NATEntry{apiServerEntry})

	// the socket filter saw the connection's SYN on this copy
	record := tcpRecord(cni0IfIndex, natPod, natControlPlane, ebpf.InitiatorSrc)
	table.resolve(record)

	assert.Equal(t, uint8(ebpf.InitiatorSrc), record.Metrics.Initiator)
}

func TestNATTableLeavesOtherFlowsAlone(t *testing.T) {
	table := newNATTable([]NATEntry{apiServerEntry})

	other := tcpRecord(eth0IfIndex, natWorker, mapped("10.77.10.52", 6443), 0)
	table.resolve(other)
	assert.Equal(t, [2]netip.AddrPort{natWorker, mapped("10.77.10.52", 6443)}, ends(other))
	assert.Equal(t, uint8(0), other.Metrics.Initiator)

	// the same ends over UDP are another connection
	udp := tcpRecord(eth0IfIndex, natWorker, natControlPlane, 0)
	udp.NetAttrs.TransportProtocol = uint8(transport.UDP)
	table.resolve(udp)
	assert.Equal(t, [2]netip.AddrPort{natWorker, natControlPlane}, ends(udp))
}

// The copies of the pod's packets on its veth, cni0 and eth0 are counted
// once, at the pod and the control plane, and directed from the pod.
func TestNATResolverLetsTheDeduperCountEachPacketOnce(t *testing.T) {
	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	resolved := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	exported := output.Subscribe()

	resolver, err := NATResolverProvider(func() ([]NATEntry, error) {
		return []NATEntry{apiServerEntry}, nil
	}, input, resolved)(t.Context())
	require.NoError(t, err)
	deduper, err := DeduperProvider(&Deduper{Type: flowdef.DeduperFirstCome, FCTTL: time.Minute},
		resolved, output)(t.Context())
	require.NoError(t, err)
	go resolver(t.Context())
	go deduper(t.Context())

	input.Send([]*ebpf.Record{
		tcpRecord(vethIfIndex, natPod, natService, 0),
		tcpRecord(cni0IfIndex, natPod, natControlPlane, 0),
		tcpRecord(eth0IfIndex, natWorker, natControlPlane, 0),
		tcpRecord(eth0IfIndex, natControlPlane, natWorker, 0),
		tcpRecord(cni0IfIndex, natService, natPod, 0),
		tcpRecord(vethIfIndex, natService, natPod, 0),
	})

	records := testutil.ReadChannel(t, exported, timeout)
	require.Len(t, records, 2)
	assert.Equal(t, [2]netip.AddrPort{natPod, natControlPlane}, ends(records[0]))
	assert.Equal(t, uint8(ebpf.InitiatorSrc), records[0].Metrics.Initiator)
	assert.Equal(t, [2]netip.AddrPort{natControlPlane, natPod}, ends(records[1]))
	assert.Equal(t, uint8(ebpf.InitiatorDst), records[1].Metrics.Initiator)
}

// A NodePort connection routed back out the interface it came in on shows
// that interface its tuples before and after NAT, which resolve to the same
// ends. Whichever copy comes first, only it is counted.
func TestNATResolverLetsTheDeduperCountCopiesOnOneInterfaceOnce(t *testing.T) {
	client := mapped("192.168.1.50", 51000)
	nodePort := mapped("10.77.10.68", 30080)
	backend := mapped("10.244.2.9", 8080)
	masqueraded := mapped("10.77.10.68", 40001)

	nodePortEntry := NATEntry{
		Original: NATTuple{Protocol: uint8(transport.TCP), Src: client, Dst: nodePort},
		Reply:    NATTuple{Protocol: uint8(transport.TCP), Src: backend, Dst: masqueraded},
	}
	preNAT := func() *ebpf.Record { return tcpRecord(eth0IfIndex, client, nodePort, 0) }
	postNAT := func() *ebpf.Record { return tcpRecord(eth0IfIndex, masqueraded, backend, 0) }

	for _, tc := range []struct {
		name   string
		copies func() []*ebpf.Record
	}{
		{name: "before NAT first", copies: func() []*ebpf.Record { return []*ebpf.Record{preNAT(), postNAT()} }},
		{name: "after NAT first", copies: func() []*ebpf.Record { return []*ebpf.Record{postNAT(), preNAT()} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
			resolved := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
			output := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
			exported := output.Subscribe()

			resolver, err := NATResolverProvider(func() ([]NATEntry, error) {
				return []NATEntry{nodePortEntry}, nil
			}, input, resolved)(t.Context())
			require.NoError(t, err)
			deduper, err := DeduperProvider(&Deduper{Type: flowdef.DeduperFirstCome, FCTTL: time.Minute},
				resolved, output)(t.Context())
			require.NoError(t, err)
			go resolver(t.Context())
			go deduper(t.Context())

			// a second batch, as the next eviction period brings
			for range 2 {
				input.Send(tc.copies())

				records := testutil.ReadChannel(t, exported, timeout)
				require.Len(t, records, 1)
				assert.Equal(t, [2]netip.AddrPort{client, backend}, ends(records[0]))
				assert.Equal(t, uint8(ebpf.InitiatorSrc), records[0].Metrics.Initiator)
			}
		})
	}
}

func TestNATResolverPassesFlowsWhileConntrackCantBeRead(t *testing.T) {
	input := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	output := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(10))
	exported := output.Subscribe()

	resolver, err := NATResolverProvider(func() ([]NATEntry, error) {
		return nil, errors.New("operation not permitted")
	}, input, output)(t.Context())
	require.NoError(t, err)
	go resolver(t.Context())

	input.Send([]*ebpf.Record{tcpRecord(eth0IfIndex, natWorker, natControlPlane, 0)})

	records := testutil.ReadChannel(t, exported, timeout)
	require.Len(t, records, 1)
	assert.Equal(t, [2]netip.AddrPort{natWorker, natControlPlane}, ends(records[0]))
}
