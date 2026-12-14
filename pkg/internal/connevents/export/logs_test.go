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
		Event:       connevents.EventOpened,
		Time:        at,
		Attrs:       attrs,
		Role:        connevents.RoleClient,
		RoleSource:  connevents.RoleSourceHandshake,
		ID:          42,
		NetNS:       4026531840,
		OpenedAt:    at.Add(-30 * time.Second),
		FromClient:  connevents.Bytes{Delta: 100, Total: 100},
		FromServer:  connevents.Bytes{Delta: 200, Total: 200},
		Preexisting: false,
	}}))

	assert.Equal(t, at, lr.Timestamp().AsTime())
	assert.Equal(t, "connection.opened", lr.EventName())
	assert.Equal(t, map[string]any{
		"event.name":              "connection.opened",
		"connection.role":         "client",
		"connection.role.source":  "handshake",
		"connection.id":           "42",
		"connection.opened_at":    "2026-12-14T10:00:30Z",
		"connection.preexisting":  false,
		"network.transport":       "tcp",
		"network.type":            "ipv4",
		"network.namespace":       int64(4026531840),
		"client.address":          "10.0.0.1",
		"client.port":             int64(40000),
		"server.address":          "10.0.0.2",
		"server.port":             int64(443),
		"client.cidr":             "lan",
		"server.cidr":             "pods",
		"k8s.cluster.name":        "homelab",
		"k8s.server.namespace":    "default",
		"k8s.server.owner.name":   "web",
		"k8s.server.owner.type":   "Deployment",
		"k8s.server.node.name":    "worker-1",
		"bytes.from_client.delta": int64(100),
		"bytes.from_client.total": int64(100),
		"bytes.from_server.delta": int64(200),
		"bytes.from_server.total": int64(200),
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
		FromClient:  connevents.Bytes{Delta: 40, Total: 40},
		FromServer:  connevents.Bytes{Delta: 60, Total: 60},
		Count:       2,
		DurationMin: 2 * time.Second,
		DurationMax: 5 * time.Second,
		DurationSum: 7 * time.Second,
		ResetCount:  1,
	}}))

	assert.Equal(t, map[string]any{
		"event.name":              "connection.summary",
		"connection.role":         "client",
		"network.transport":       "tcp",
		"network.type":            "ipv4",
		"client.address":          "10.0.0.1",
		"server.address":          "10.0.0.2",
		"server.port":             int64(443),
		"connection.count":        int64(2),
		"connection.duration.min": 2.0,
		"connection.duration.max": 5.0,
		"connection.duration.sum": 7.0,
		"connection.reset.count":  int64(1),
		"bytes.from_client.delta": int64(40),
		"bytes.from_client.total": int64(40),
		"bytes.from_server.delta": int64(60),
		"bytes.from_server.total": int64(60),
	}, lr.Attributes().AsRaw())
}

func TestFailedRecordHasACountAndReasonButNoBytes(t *testing.T) {
	lr := onlyRecord(t, Logs([]*connevents.Record{{
		Event:         connevents.EventFailed,
		Time:          at,
		Attrs:         ends("10.0.0.1", "10.0.0.2", 0, 5432),
		Role:          connevents.RoleClient,
		Count:         3,
		FailureReason: connevents.FailureReasonRefused,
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
