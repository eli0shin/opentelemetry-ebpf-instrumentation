// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64) && privileged_tests

package collector

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.opentelemetry.io/collector/receiver/receivertest"
)

const (
	agentVethIP = "10.98.0.1"
	peerVethIP  = "10.98.0.2"

	waitFor = 30 * time.Second
	pollFor = 100 * time.Millisecond
)

// peerServer serves on peerVethIP in a network namespace of its own, reached
// over a veth pair from the test's namespace, so its traffic crosses an
// interface the network flows capture, and its connections have two
// addresses that connection events report.
func peerServer(t *testing.T) *net.TCPAddr {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	orig, err := netns.Get()
	require.NoError(t, err)
	defer orig.Close()

	peer, err := netns.New()
	require.NoError(t, err)
	t.Cleanup(func() { peer.Close() })
	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
	require.NoError(t, netns.Set(orig))

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "obi-test0"}, PeerName: "obi-test1"}
	require.NoError(t, netlink.LinkAdd(veth))
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	agentHandle, err := netlink.NewHandle()
	require.NoError(t, err)
	defer agentHandle.Close()
	setUpLink(t, agentHandle, "obi-test0", agentVethIP)

	peerEnd, err := netlink.LinkByName("obi-test1")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peerEnd, int(peer)))
	peerHandle, err := netlink.NewHandleAt(peer)
	require.NoError(t, err)
	defer peerHandle.Close()
	setUpLink(t, peerHandle, "obi-test1", peerVethIP)

	require.NoError(t, netns.Set(peer))
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(peerVethIP)})
	require.NoError(t, netns.Set(orig))
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()

	return l.Addr().(*net.TCPAddr)
}

func setUpLink(t *testing.T, h *netlink.Handle, name, ip string) {
	t.Helper()
	link, err := h.LinkByName(name)
	require.NoError(t, err)
	addr, err := netlink.ParseAddr(ip + "/24")
	require.NoError(t, err)
	require.NoError(t, h.AddrAdd(link, addr))
	require.NoError(t, h.LinkSetUp(link))
}

// sendTraffic opens a connection to server and writes to it until stop closes.
func sendTraffic(t *testing.T, server *net.TCPAddr, stop <-chan struct{}) {
	t.Helper()
	conn, err := net.DialTCP("tcp4", nil, server)
	require.NoError(t, err)
	go func() {
		defer conn.Close()
		ticker := time.NewTicker(pollFor)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := conn.Write(make([]byte, 1000)); err != nil {
					return
				}
			}
		}
	}()
}

func receiverCfgFrom(t *testing.T, raw map[string]any) component.Config {
	t.Helper()
	cfg := newTestReceiverConfig(t)
	require.NoError(t, confmap.NewFromStringMap(raw).Unmarshal(cfg))
	require.NoError(t, cfg.Validate())
	return cfg
}

func settings(name string) receiver.Settings {
	s := receivertest.NewNopSettings(typeStr)
	s.ID = component.NewIDWithName(typeStr, name)
	return s
}

func hasLogTo(logs []plog.Logs, serverAddress string) bool {
	for _, l := range logs {
		for i := 0; i < l.ResourceLogs().Len(); i++ {
			scopes := l.ResourceLogs().At(i).ScopeLogs()
			for j := 0; j < scopes.Len(); j++ {
				records := scopes.At(j).LogRecords()
				for k := 0; k < records.Len(); k++ {
					if v, ok := records.At(k).Attributes().Get("server.address"); ok && v.Str() == serverAddress {
						return true
					}
				}
			}
		}
	}
	return false
}

// The network flows and the connection events run as two receivers in one
// collector, and stopping the connection events leaves the flows running.
func TestNetworkFlowsAndConnectionEventsRunAsTwoInstances(t *testing.T) {
	server := peerServer(t)
	factory := NewFactory()

	flows := &consumertest.MetricsSink{}
	flowsReceiver, err := factory.CreateMetrics(t.Context(), settings(""), receiverCfgFrom(t, map[string]any{
		"network":             map[string]any{"enable": true, "cache_active_timeout": "1s"},
		"metrics":             map[string]any{"features": []any{"network"}},
		"otel_metrics_export": map[string]any{"interval": "1s"},
	}), flows)
	require.NoError(t, err)

	events := &consumertest.LogsSink{}
	eventsReceiver, err := factory.CreateLogs(t.Context(), settings("connections"), receiverCfgFrom(t, map[string]any{
		"connection_events": map[string]any{"enable": true, "checkpoint_interval": "1s", "idle_heartbeat": "1s"},
	}), events)
	require.NoError(t, err)

	require.NoError(t, flowsReceiver.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() { require.NoError(t, flowsReceiver.Shutdown(context.Background())) })
	require.NoError(t, eventsReceiver.Start(t.Context(), componenttest.NewNopHost()))

	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	sendTraffic(t, server, stop)

	require.Eventually(t, func() bool { return flows.DataPointCount() > 0 }, waitFor, pollFor,
		"the network flows instance exports metrics")
	require.Eventually(t, func() bool { return hasLogTo(events.AllLogs(), peerVethIP) }, waitFor, pollFor,
		"the connection events instance reports the connection")

	require.NoError(t, eventsReceiver.Shutdown(context.Background()))
	flows.Reset()

	require.Eventually(t, func() bool { return flows.DataPointCount() > 0 }, waitFor, pollFor,
		"the network flows instance keeps exporting after the connection events stop")
}

// metricNames returns the names of the metrics in all, and the data points
// of each.
func metricNames(all []pmetric.Metrics) map[string]int {
	names := map[string]int{}
	for _, md := range all {
		for i := 0; i < md.ResourceMetrics().Len(); i++ {
			scopes := md.ResourceMetrics().At(i).ScopeMetrics()
			for j := 0; j < scopes.Len(); j++ {
				metrics := scopes.At(j).Metrics()
				for k := 0; k < metrics.Len(); k++ {
					m := metrics.At(k)
					switch m.Type() {
					case pmetric.MetricTypeHistogram:
						names[m.Name()] += m.Histogram().DataPoints().Len()
					case pmetric.MetricTypeSum:
						names[m.Name()] += m.Sum().DataPoints().Len()
					default:
						names[m.Name()]++
					}
				}
			}
		}
	}
	return names
}

// sendToClosedUDPPort sends a datagram to a UDP port on the peer that nothing
// listens on, which the peer drops as no_socket, until stop closes.
func sendToClosedUDPPort(t *testing.T, server *net.TCPAddr, stop <-chan struct{}) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", nil)
	require.NoError(t, err)
	closed := &net.UDPAddr{IP: server.IP, Port: server.Port}
	go func() {
		defer conn.Close()
		ticker := time.NewTicker(pollFor)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := conn.WriteToUDP([]byte("dropped"), closed); err != nil {
					return
				}
			}
		}
	}()
}

// hasDrop reports whether all holds an obi.network.drops point for reason and
// transport.
func hasDrop(all []pmetric.Metrics, reason, transport string) bool {
	for _, md := range all {
		for i := 0; i < md.ResourceMetrics().Len(); i++ {
			scopes := md.ResourceMetrics().At(i).ScopeMetrics()
			for j := 0; j < scopes.Len(); j++ {
				metrics := scopes.At(j).Metrics()
				for k := 0; k < metrics.Len(); k++ {
					if metrics.At(k).Name() != "obi.network.drops" {
						continue
					}
					points := metrics.At(k).Sum().DataPoints()
					for p := 0; p < points.Len(); p++ {
						labels := points.At(p).Attributes().AsRaw()
						if labels["drop.reason"] == reason && labels["network.transport"] == transport {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// A metrics receiver with the connection events' id shares their instance and
// gets the connections' RTTs and the dropped packets, and nothing starts the
// network flows there.
func TestConnectionEventsExportTheirMetricsThroughTheSameInstance(t *testing.T) {
	server := peerServer(t)
	factory := NewFactory()
	// The collector creates each of a receiver's signals from the same config.
	cfg := receiverCfgFrom(t, map[string]any{
		"connection_events":   map[string]any{"enable": true, "checkpoint_interval": "1s", "idle_heartbeat": "1s"},
		"otel_metrics_export": map[string]any{"interval": "1s"},
	})

	events := &consumertest.LogsSink{}
	eventsReceiver, err := factory.CreateLogs(t.Context(), settings("connections"), cfg, events)
	require.NoError(t, err)
	metrics := &consumertest.MetricsSink{}
	metricsReceiver, err := factory.CreateMetrics(t.Context(), settings("connections"), cfg, metrics)
	require.NoError(t, err)

	require.NoError(t, eventsReceiver.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() { require.NoError(t, eventsReceiver.Shutdown(context.Background())) })
	require.NoError(t, metricsReceiver.Start(t.Context(), componenttest.NewNopHost()))
	t.Cleanup(func() { require.NoError(t, metricsReceiver.Shutdown(context.Background())) })

	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	sendTraffic(t, server, stop)
	sendToClosedUDPPort(t, server, stop)

	require.Eventually(t, func() bool { return hasLogTo(events.AllLogs(), peerVethIP) }, waitFor, pollFor,
		"the connection events instance reports the connection")
	require.Eventually(t, func() bool { return metricNames(metrics.AllMetrics())["obi.connection.rtt"] > 0 }, waitFor, pollFor,
		"the connection events instance exports the connections' RTTs")
	require.Eventually(t, func() bool { return hasDrop(metrics.AllMetrics(), "no_socket", "udp") }, waitFor, pollFor,
		"the connection events instance exports the dropped packets")
	require.NotContains(t, metricNames(metrics.AllMetrics()), "obi.network.flow.bytes",
		"the connection events instance runs no network flows")
}
