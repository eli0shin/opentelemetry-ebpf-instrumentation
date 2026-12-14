// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/plog"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

var at = time.Date(2026, 12, 14, 10, 1, 0, 0, time.UTC)

func ends(client, server string, clientPort, serverPort uint16) pipe.CommonAttrs {
	return pipe.CommonAttrs{
		SrcAddr: pipe.IPAddr(net.ParseIP(client).To16()),
		DstAddr: pipe.IPAddr(net.ParseIP(server).To16()),
		SrcPort: clientPort,
		DstPort: serverPort,
	}
}

func onlyRecord(t *testing.T, logs plog.Logs) plog.LogRecord {
	t.Helper()
	require.Equal(t, 1, logs.ResourceLogs().Len())
	scopes := logs.ResourceLogs().At(0).ScopeLogs()
	require.Equal(t, 1, scopes.Len())
	assert.Equal(t, scopeName, scopes.At(0).Scope().Name())
	require.Equal(t, 1, scopes.At(0).LogRecords().Len())
	return scopes.At(0).LogRecords().At(0)
}

func TestOpenedRecord(t *testing.T) {
	attrs := ends("10.0.0.1", "10.0.0.2", 40000, 443)
	attrs.Metadata = map[attr.Name]string{
		attr.K8sClusterName:  "homelab",
		attr.SrcCIDR:         "lan",
		attr.DstCIDR:         "pods",
		attr.K8sDstNamespace: "default",
		attr.K8sDstOwnerName: "web",
		attr.K8sDstOwnerType: "Deployment",
		attr.K8sDstNodeName:  "worker-1",
		attr.K8sDstName:      "web-abc",
	}

	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:      connevents.EventOpened,
		Time:       at,
		Attrs:      attrs,
		Role:       connevents.RoleClient,
		RoleSource: connevents.RoleSourceHandshake,
		ID:         42,
		NetNS:      4026531840,
		OpenedAt:   at.Add(-30 * time.Second),
		FromClient: connevents.Counter{Delta: 100, Total: 100},
		FromServer: connevents.Counter{Delta: 200, Total: 200},
		TCP: connevents.TCPHealth{
			RTT:                2 * time.Millisecond,
			RTTVariation:       500 * time.Microsecond,
			RTTMin:             time.Millisecond,
			Retransmits:        connevents.Counter{Delta: 1, Total: 3},
			RetransmittedBytes: connevents.Counter{Delta: 100, Total: 300},
			RTOs:               connevents.Counter{Delta: 0, Total: 1},
			Drops:              connevents.Counter{Delta: 2, Total: 2},
		},
		Preexisting: false,
	}}))

	assert.Equal(t, at, lr.Timestamp().AsTime())
	assert.Equal(t, "connection.opened", lr.EventName())
	assert.Equal(t, map[string]any{
		"event.name":                    "connection.opened",
		"connection.role":               "client",
		"connection.role.source":        "handshake",
		"connection.id":                 "42",
		"connection.opened_at":          "2026-12-14T10:00:30Z",
		"connection.preexisting":        false,
		"network.transport":             "tcp",
		"network.type":                  "ipv4",
		"network.namespace":             int64(4026531840),
		"client.address":                "10.0.0.1",
		"client.port":                   int64(40000),
		"server.address":                "10.0.0.2",
		"server.port":                   int64(443),
		"client.cidr":                   "lan",
		"server.cidr":                   "pods",
		"k8s.cluster.name":              "homelab",
		"k8s.server.namespace":          "default",
		"k8s.server.owner.name":         "web",
		"k8s.server.owner.type":         "Deployment",
		"k8s.server.node.name":          "worker-1",
		"bytes.from_client.delta":       int64(100),
		"bytes.from_client.total":       int64(100),
		"bytes.from_server.delta":       int64(200),
		"bytes.from_server.total":       int64(200),
		"tcp.rtt":                       0.002,
		"tcp.rtt.variation":             0.0005,
		"tcp.rtt.min":                   0.001,
		"tcp.retransmits.delta":         int64(1),
		"tcp.retransmits.total":         int64(3),
		"tcp.retransmitted_bytes.delta": int64(100),
		"tcp.retransmitted_bytes.total": int64(300),
		"tcp.rto.delta":                 int64(0),
		"tcp.rto.total":                 int64(1),
		"tcp.drops.delta":               int64(2),
		"tcp.drops.total":               int64(2),
	}, lr.Attributes().AsRaw())
}

func TestClosedRecord(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:       connevents.EventClosed,
		Time:        at,
		Attrs:       ends("2001:db8::1", "2001:db8::2", 40000, 443),
		Role:        connevents.RoleServer,
		RoleSource:  connevents.RoleSourceListener,
		ID:          7,
		Duration:    1500 * time.Millisecond,
		CloseReason: connevents.CloseReasonReset,
	}}))

	m := lr.Attributes().AsRaw()
	assert.Equal(t, "connection.closed", m["event.name"])
	assert.Equal(t, "server", m["connection.role"])
	assert.Equal(t, "listener", m["connection.role.source"])
	assert.Equal(t, "ipv6", m["network.type"])
	assert.Equal(t, "2001:db8::1", m["client.address"])
	assert.InDelta(t, 1.5, m["connection.duration"], 1e-9)
	assert.Equal(t, "reset", m["connection.close.reason"])
	assert.NotContains(t, m, "connection.opened_at")
}

func TestSummaryRecordHasNoClientPortNorID(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:       connevents.EventSummary,
		Time:        at,
		Attrs:       ends("10.0.0.1", "10.0.0.2", 0, 443),
		Role:        connevents.RoleClient,
		FromClient:  connevents.Counter{Delta: 40, Total: 40},
		FromServer:  connevents.Counter{Delta: 60, Total: 60},
		Count:       2,
		DurationMin: 2 * time.Second,
		DurationMax: 5 * time.Second,
		DurationSum: 7 * time.Second,
		ResetCount:  1,
		TCP: connevents.TCPHealth{
			Retransmits:        connevents.Counter{Delta: 3},
			RetransmittedBytes: connevents.Counter{Delta: 300},
			RTOs:               connevents.Counter{Delta: 1},
			Drops:              connevents.Counter{Delta: 4},
		},
		RTTs: []time.Duration{3 * time.Millisecond, time.Millisecond},
	}}))

	assert.Equal(t, map[string]any{
		"event.name":                    "connection.summary",
		"connection.role":               "client",
		"network.transport":             "tcp",
		"network.type":                  "ipv4",
		"client.address":                "10.0.0.1",
		"server.address":                "10.0.0.2",
		"server.port":                   int64(443),
		"connection.count":              int64(2),
		"connection.duration.min":       2.0,
		"connection.duration.max":       5.0,
		"connection.duration.sum":       7.0,
		"connection.reset.count":        int64(1),
		"bytes.from_client.delta":       int64(40),
		"bytes.from_client.total":       int64(40),
		"bytes.from_server.delta":       int64(60),
		"bytes.from_server.total":       int64(60),
		"tcp.retransmits.delta":         int64(3),
		"tcp.retransmitted_bytes.delta": int64(300),
		"tcp.rto.delta":                 int64(1),
		"tcp.drops.delta":               int64(4),
		"tcp.rtt.min":                   0.001,
		"tcp.rtt.max":                   0.003,
		"tcp.rtt.sum":                   0.004,
		"tcp.rtt.count":                 int64(2),
	}, lr.Attributes().AsRaw())
}

func TestFailedRecordHasACountAndReasonButNoBytes(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:          connevents.EventFailed,
		Time:           at,
		Attrs:          ends("10.0.0.1", "10.0.0.2", 0, 5432),
		Role:           connevents.RoleClient,
		Count:          3,
		FailureReason:  connevents.FailureReasonRefused,
		SYNRetransmits: 4,
	}}))

	assert.Equal(t, "connection.failed", lr.EventName())
	assert.Equal(t, map[string]any{
		"event.name":                "connection.failed",
		"connection.role":           "client",
		"network.transport":         "tcp",
		"network.type":              "ipv4",
		"client.address":            "10.0.0.1",
		"server.address":            "10.0.0.2",
		"server.port":               int64(5432),
		"connection.count":          int64(3),
		"connection.failure.reason": "refused",
		"tcp.syn_retransmits.sum":   int64(4),
	}, lr.Attributes().AsRaw())
}

func TestRecordCarriesTheTLSServerName(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:      connevents.EventSummary,
		Time:       at,
		Attrs:      ends("10.0.0.1", "10.0.0.2", 0, 8443),
		Role:       connevents.RoleClient,
		ServerName: "grafana.home.arpa",
		Count:      1,
	}}))

	assert.Equal(t, "grafana.home.arpa", lr.Attributes().AsRaw()["tls.client.server_name"])
}

func TestOwnerAttributes(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event: connevents.EventCheckpoint,
		Time:  at,
		Attrs: ends("10.0.0.1", "10.0.0.2", 40000, 443),
		Role:  connevents.RoleClient,
		Owner: connevents.Owner{PID: 1234, Comm: "curl", CgroupID: 99},
		OwnerNames: connevents.OwnerNames{
			ContainerID:  "40c03570b6f4c30bc8d69923d37ee698f5cfcced92c7b7df1c47f6f7887378a9",
			PodName:      "web-abc",
			PodNamespace: "default",
		},
	}}))

	m := lr.Attributes().AsRaw()
	assert.Equal(t, int64(1234), m["process.pid"])
	assert.Equal(t, "curl", m["process.executable.name"])
	assert.Equal(t, "40c03570b6f4c30bc8d69923d37ee698f5cfcced92c7b7df1c47f6f7887378a9", m["container.id"])
	assert.Equal(t, "web-abc", m["k8s.pod.name"])
	assert.Equal(t, "default", m["k8s.namespace.name"])
	assert.NotContains(t, m, "systemd.unit")
}

func TestUnitOwnedSummaryHasNoProcess(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:      connevents.EventSummary,
		Time:       at,
		Attrs:      ends("10.0.0.1", "10.0.0.2", 0, 443),
		Role:       connevents.RoleServer,
		OwnerNames: connevents.OwnerNames{Unit: "ssh.service"},
	}}))

	m := lr.Attributes().AsRaw()
	assert.Equal(t, "ssh.service", m["systemd.unit"])
	for _, k := range []string{"process.pid", "process.executable.name", "container.id", "k8s.pod.name", "k8s.namespace.name"} {
		assert.NotContains(t, m, k)
	}
}

func TestListenerRecord(t *testing.T) {
	attrs := pipe.CommonAttrs{DstAddr: pipe.IPAddr(net.ParseIP("10.0.0.2").To16()), DstPort: 8080}
	attrs.Metadata = map[attr.Name]string{
		attr.K8sClusterName:  "homelab",
		attr.DstCIDR:         "pods",
		attr.K8sDstNamespace: "default",
		attr.K8sDstOwnerName: "web",
		attr.K8sDstOwnerType: "Deployment",
		attr.K8sDstNodeName:  "worker-1",
	}

	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:         connevents.EventListener,
		Time:          at,
		Attrs:         attrs,
		ID:            42,
		NetNS:         4026531840,
		ListenerState: connevents.ListenerListening,
		Preexisting:   true,
		Owner:         connevents.Owner{PID: 1234, Comm: "web", CgroupID: 99},
		OwnerNames:    connevents.OwnerNames{PodName: "web-abc", PodNamespace: "default"},
	}}))

	assert.Equal(t, at, lr.Timestamp().AsTime())
	assert.Equal(t, "listener", lr.EventName())
	assert.Equal(t, map[string]any{
		"event.name":              "listener",
		"listener.id":             "42",
		"listener.state":          "listening",
		"listener.preexisting":    true,
		"listener.heartbeat":      false,
		"network.transport":       "tcp",
		"network.type":            "ipv4",
		"network.namespace":       int64(4026531840),
		"server.address":          "10.0.0.2",
		"server.port":             int64(8080),
		"server.cidr":             "pods",
		"k8s.cluster.name":        "homelab",
		"k8s.server.namespace":    "default",
		"k8s.server.owner.name":   "web",
		"k8s.server.owner.type":   "Deployment",
		"k8s.server.node.name":    "worker-1",
		"process.pid":             int64(1234),
		"process.executable.name": "web",
		"k8s.pod.name":            "web-abc",
		"k8s.namespace.name":      "default",
	}, lr.Attributes().AsRaw())
}

func TestStoppedWildcardListenerRecord(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:         connevents.EventListener,
		Time:          at,
		Attrs:         pipe.CommonAttrs{DstAddr: pipe.IPAddr(net.IPv6zero), DstPort: 22},
		ID:            7,
		ListenerState: connevents.ListenerStopped,
		OwnerNames:    connevents.OwnerNames{Unit: "ssh.service"},
	}}))

	m := lr.Attributes().AsRaw()
	assert.Equal(t, "stopped", m["listener.state"])
	assert.Equal(t, false, m["listener.preexisting"])
	assert.Equal(t, false, m["listener.heartbeat"])
	assert.Equal(t, "::", m["server.address"])
	assert.Equal(t, "ipv6", m["network.type"])
	assert.Equal(t, "ssh.service", m["systemd.unit"])
	for _, k := range []string{"connection.role", "client.address", "client.port", "connection.id"} {
		assert.NotContains(t, m, k)
	}
}

func TestWildcardListenerHasNoServerCIDR(t *testing.T) {
	for _, wildcard := range []net.IP{net.IPv4zero, net.IPv6zero} {
		t.Run(wildcard.String(), func(t *testing.T) {
			lr := onlyRecord(t, Logs([]*connevents.Record{{
				Event: connevents.EventListener,
				Time:  at,
				Attrs: pipe.CommonAttrs{
					DstAddr:  pipe.IPAddr(wildcard.To16()),
					DstPort:  22,
					Metadata: map[attr.Name]string{attr.DstCIDR: "internet"},
				},
				ListenerState: connevents.ListenerListening,
			}}))

			m := lr.Attributes().AsRaw()
			assert.Equal(t, wildcard.String(), m["server.address"])
			assert.NotContains(t, m, "server.cidr")
		})
	}
}

func TestListenerHeartbeatRecord(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:         connevents.EventListener,
		Time:          at,
		Attrs:         pipe.CommonAttrs{DstAddr: pipe.IPAddr(net.ParseIP("10.0.0.2").To16()), DstPort: 8080},
		ListenerState: connevents.ListenerListening,
		Heartbeat:     true,
	}}))

	m := lr.Attributes().AsRaw()
	assert.Equal(t, "listening", m["listener.state"])
	assert.Equal(t, true, m["listener.heartbeat"])
}

// summaryOf folds a short connection per RTT, all in one group, and returns
// the summary's attributes.
func summaryOf(t *testing.T, rtts ...time.Duration) map[string]any {
	t.Helper()
	tr := connevents.NewTracker(at, time.Minute, 5*time.Minute)
	for id, rtt := range rtts {
		tr.Close(&connevents.Socket{
			ID:          uint64(id + 1),
			Role:        connevents.RoleClient,
			RoleSource:  connevents.RoleSourceHandshake,
			LocalAddr:   pipe.IPAddr(net.ParseIP("10.0.0.1").To16()),
			RemoteAddr:  pipe.IPAddr(net.ParseIP("10.0.0.2").To16()),
			LocalPort:   uint16(40000 + id),
			RemotePort:  443,
			OpenedAt:    at,
			ClosedAt:    at.Add(time.Second),
			CloseReason: connevents.CloseReasonNormal,
			TCP:         connevents.TCPStats{RTT: rtt},
		})
	}

	return onlyRecord(t, Logs(tr.Tick(at.Add(time.Minute), nil))).Attributes().AsRaw()
}

func TestSummaryRTTsComeFromTheFoldedConnectionsWithASample(t *testing.T) {
	m := summaryOf(t, 0, 4*time.Millisecond, 2*time.Millisecond)

	assert.Equal(t, int64(3), m["connection.count"])
	assert.Equal(t, int64(2), m["tcp.rtt.count"], "the connections with an RTT sample")
	assert.InDelta(t, 0.002, m["tcp.rtt.min"], 1e-9, "not the 0 of the connection with no sample")
	assert.InDelta(t, 0.004, m["tcp.rtt.max"], 1e-9)
	assert.InDelta(t, 0.006, m["tcp.rtt.sum"], 1e-9)

	unsampled := summaryOf(t, 0, 0)
	assert.Equal(t, int64(2), unsampled["connection.count"])
	for _, name := range []string{"tcp.rtt.count", "tcp.rtt.min", "tcp.rtt.max", "tcp.rtt.sum"} {
		assert.NotContains(t, unsampled, name, "no connection had an RTT sample")
	}
}
