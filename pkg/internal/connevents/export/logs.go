// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package export sends connection and listener event records out of the
// pipeline, as OTLP logs and to the standard output.
package export // import "go.opentelemetry.io/obi/pkg/internal/connevents/export"

import (
	"slices"
	"strconv"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

const scopeName = "go.opentelemetry.io/obi/connevents"

// The record's type. OpenObserve keeps the OTLP EventName field only for some
// streams, so the attribute is the source of truth and EventName mirrors it.
const attrEventName = "event.name"

// decorations renames the metadata the shared decorators set on the source and
// destination to the client and the server.
var decorations = []struct {
	from attr.Name
	to   string
}{
	{from: attr.K8sClusterName, to: "k8s.cluster.name"},
	{from: attr.SrcCIDR, to: "client.cidr"},
	{from: attr.DstCIDR, to: "server.cidr"},
	{from: attr.K8sSrcNamespace, to: "k8s.client.namespace"},
	{from: attr.K8sSrcOwnerName, to: "k8s.client.owner.name"},
	{from: attr.K8sSrcOwnerType, to: "k8s.client.owner.type"},
	{from: attr.K8sSrcNodeName, to: "k8s.client.node.name"},
	{from: attr.K8sDstNamespace, to: "k8s.server.namespace"},
	{from: attr.K8sDstOwnerName, to: "k8s.server.owner.name"},
	{from: attr.K8sDstOwnerType, to: "k8s.server.owner.type"},
	{from: attr.K8sDstNodeName, to: "k8s.server.node.name"},
}

// Logs converts records to one OTLP log record each.
func Logs(records []*connevents.Record) plog.Logs {
	logs := plog.NewLogs()
	scope := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	scope.Scope().SetName(scopeName)

	observed := pcommon.NewTimestampFromTime(time.Now())
	for _, r := range records {
		lr := scope.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(r.Time))
		lr.SetObservedTimestamp(observed)
		lr.SetEventName(string(r.Event))
		putAttributes(lr.Attributes(), r)
	}
	return logs
}

func putAttributes(m pcommon.Map, r *connevents.Record) {
	m.PutStr(attrEventName, string(r.Event))
	if r.Event == connevents.EventListener {
		putListener(m, r)
		return
	}

	m.PutStr("connection.role", r.Role.String())
	m.PutStr("network.transport", "tcp")
	m.PutStr("network.type", networkType(&r.Attrs.SrcAddr))

	m.PutStr("client.address", r.Attrs.SrcAddr.IP().String())
	m.PutStr("server.address", r.Attrs.DstAddr.IP().String())
	m.PutInt("server.port", int64(r.Attrs.DstPort))
	if r.ServerName != "" {
		m.PutStr("tls.client.server_name", r.ServerName)
	}

	putDecorations(m, r)
	putOwner(m, r)

	switch r.Event {
	case connevents.EventFailed:
		putFailure(m, r)
	case connevents.EventSummary:
		putBytes(m, r)
		putSummary(m, r)
	default:
		putBytes(m, r)
		putTCP(m, r)
		putIndividual(m, r)
	}
}

// putListener sets a listener's attributes. Its listening end is the server
// end of the connections it accepts.
func putListener(m pcommon.Map, r *connevents.Record) {
	m.PutStr("listener.id", strconv.FormatUint(r.ID, 10))
	m.PutStr("listener.state", r.ListenerState.String())
	m.PutBool("listener.preexisting", r.Preexisting)
	m.PutBool("listener.heartbeat", r.Heartbeat)
	m.PutStr("network.transport", "tcp")
	m.PutStr("network.type", networkType(&r.Attrs.DstAddr))
	m.PutStr("server.address", r.Attrs.DstAddr.IP().String())
	m.PutInt("server.port", int64(r.Attrs.DstPort))
	m.PutInt("network.namespace", int64(r.NetNS))

	putDecorations(m, r)
	putOwner(m, r)

	// A wildcard bind has no address of its own, but falls in a catch-all
	// entry such as 0.0.0.0/0.
	if r.Attrs.DstAddr.IP().IsUnspecified() {
		m.Remove("server.cidr")
	}
}

func putDecorations(m pcommon.Map, r *connevents.Record) {
	for _, d := range decorations {
		if v, ok := r.Attrs.Metadata[d.from]; ok && v != "" {
			m.PutStr(d.to, v)
		}
	}
}

func putBytes(m pcommon.Map, r *connevents.Record) {
	putCounter(m, "bytes.from_client", r.FromClient)
	putCounter(m, "bytes.from_server", r.FromServer)
}

func putCounter(m pcommon.Map, name string, c connevents.Counter) {
	m.PutInt(name+".delta", int64(c.Delta))
	m.PutInt(name+".total", int64(c.Total))
}

// putTCP sets an individual connection's TCP health.
func putTCP(m pcommon.Map, r *connevents.Record) {
	m.PutDouble("tcp.rtt", r.TCP.RTT.Seconds())
	m.PutDouble("tcp.rtt.variation", r.TCP.RTTVariation.Seconds())
	m.PutDouble("tcp.rtt.min", r.TCP.RTTMin.Seconds())
	putCounter(m, "tcp.retransmits", r.TCP.Retransmits)
	putCounter(m, "tcp.retransmitted_bytes", r.TCP.RetransmittedBytes)
	putCounter(m, "tcp.rto", r.TCP.RTOs)
	putCounter(m, "tcp.drops", r.TCP.Drops)
}

// putOwner sets the process, pod and unit that own the reporting socket, when
// they are known.
func putOwner(m pcommon.Map, r *connevents.Record) {
	if r.Owner.PID != 0 {
		m.PutInt("process.pid", int64(r.Owner.PID))
	}
	putNonEmpty(m, "process.executable.name", r.Owner.Comm)
	putNonEmpty(m, "container.id", r.OwnerNames.ContainerID)
	putNonEmpty(m, "k8s.pod.name", r.OwnerNames.PodName)
	putNonEmpty(m, "k8s.namespace.name", r.OwnerNames.PodNamespace)
	putNonEmpty(m, "systemd.unit", r.OwnerNames.Unit)
}

func putNonEmpty(m pcommon.Map, key, value string) {
	if value != "" {
		m.PutStr(key, value)
	}
}

func putIndividual(m pcommon.Map, r *connevents.Record) {
	m.PutStr("connection.id", strconv.FormatUint(r.ID, 10))
	m.PutStr("connection.role.source", r.RoleSource.String())
	m.PutInt("client.port", int64(r.Attrs.SrcPort))
	m.PutInt("network.namespace", int64(r.NetNS))

	switch r.Event {
	case connevents.EventOpened:
		m.PutStr("connection.opened_at", r.OpenedAt.UTC().Format(time.RFC3339Nano))
		m.PutBool("connection.preexisting", r.Preexisting)
	case connevents.EventClosed:
		m.PutDouble("connection.duration", r.Duration.Seconds())
		m.PutStr("connection.close.reason", r.CloseReason.String())
	}
}

func putSummary(m pcommon.Map, r *connevents.Record) {
	m.PutInt("connection.count", int64(r.Count))
	m.PutDouble("connection.duration.min", r.DurationMin.Seconds())
	m.PutDouble("connection.duration.max", r.DurationMax.Seconds())
	m.PutDouble("connection.duration.sum", r.DurationSum.Seconds())
	m.PutInt("connection.reset.count", int64(r.ResetCount))

	m.PutInt("tcp.retransmits.delta", int64(r.TCP.Retransmits.Delta))
	m.PutInt("tcp.retransmitted_bytes.delta", int64(r.TCP.RetransmittedBytes.Delta))
	m.PutInt("tcp.rto.delta", int64(r.TCP.RTOs.Delta))
	m.PutInt("tcp.drops.delta", int64(r.TCP.Drops.Delta))
	putRTTs(m, r.RTTs)
}

// putRTTs sets the count, min, max and sum of the RTTs of the folded
// connections that had an RTT sample. The mean is the sum over the count.
func putRTTs(m pcommon.Map, rtts []time.Duration) {
	if len(rtts) == 0 {
		return
	}

	var sum time.Duration
	for _, rtt := range rtts {
		sum += rtt
	}
	m.PutInt("tcp.rtt.count", int64(len(rtts)))
	m.PutDouble("tcp.rtt.min", slices.Min(rtts).Seconds())
	m.PutDouble("tcp.rtt.max", slices.Max(rtts).Seconds())
	m.PutDouble("tcp.rtt.sum", sum.Seconds())
}

func putFailure(m pcommon.Map, r *connevents.Record) {
	m.PutInt("connection.count", int64(r.Count))
	m.PutStr("connection.failure.reason", r.FailureReason.String())
	m.PutInt("tcp.syn_retransmits.sum", int64(r.SYNRetransmits))
}

func networkType(a *pipe.IPAddr) string {
	if a.IP().To4() != nil {
		return "ipv4"
	}
	return "ipv6"
}
