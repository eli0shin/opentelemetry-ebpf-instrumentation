// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
)

// ConnectionEventsConfig enables TCP connection events: an opened record, a
// checkpoint record every interval while bytes, retransmits or drops move or
// every heartbeat while idle, and a closed record for each connection alive at
// a checkpoint, plus a summary per interval of the connections that opened and
// closed in between, and a failure record per interval of the connect attempts
// that never established. It also sends a listener record for each listening
// TCP socket at startup, every idle heartbeat, and whenever a socket starts or
// stops listening. The records are sent as logs through the OBI Collector
// receiver's logs pipeline, and decorated from the same network.cidrs and
// Kubernetes metadata as the network flows. The connections' RTTs and
// retransmits are also sent as the obi.connection.rtt and
// obi.connection.retransmits metrics, labelled by their ends, through the
// receiver's metrics pipeline when one uses the same receiver. On kernels that
// name drop reasons, every IPv4 and IPv6 packet the kernel drops is counted in
// the obi.network.drops metric, by reason, transport and its source and
// destination ends, through the same metrics pipeline.
type ConnectionEventsConfig struct {
	Enable bool `yaml:"enable" env:"OTEL_EBPF_CONNECTION_EVENTS_ENABLE" validate:"boolean"`
	// CheckpointInterval sets how often each open connection's bytes are read,
	// and how often summaries and failures are sent.
	CheckpointInterval time.Duration `yaml:"checkpoint_interval" env:"OTEL_EBPF_CONNECTION_EVENTS_CHECKPOINT_INTERVAL" validate:"gt=0"`
	// IdleHeartbeat sets how often an idle connection is reported anyway, and
	// how often every listener is reported again, so they appear in every
	// window that long.
	IdleHeartbeat time.Duration `yaml:"idle_heartbeat" env:"OTEL_EBPF_CONNECTION_EVENTS_IDLE_HEARTBEAT" validate:"gtefield=CheckpointInterval"`
	// Print writes each record to the standard output.
	Print bool `yaml:"print_events" env:"OTEL_EBPF_CONNECTION_EVENTS_PRINT_EVENTS" validate:"boolean"`

	// LogsExport receives the records as logs. The OBI Collector receiver sets it.
	LogsExport otelcfg.LogsExportFunc `yaml:"-" env:"-"`
}

var DefaultConnectionEventsConfig = ConnectionEventsConfig{
	CheckpointInterval: time.Minute,
	IdleHeartbeat:      5 * time.Minute,
}
