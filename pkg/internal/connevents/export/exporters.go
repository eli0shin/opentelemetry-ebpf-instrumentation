// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package export // import "go.opentelemetry.io/obi/pkg/internal/connevents/export"

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func elog() *slog.Logger {
	return slog.With("component", "connevents.LogsExporter")
}

// LogsExporterProvider sends each batch of records to export as logs.
func LogsExporterProvider(export otelcfg.LogsExportFunc, input *msg.Queue[[]*connevents.Record]) swarm.RunFunc {
	if export == nil {
		return func(_ context.Context) {}
	}

	in := input.Subscribe(msg.SubscriberName("connevents.LogsExporter"))
	return func(ctx context.Context) {
		for records := range in {
			if len(records) == 0 {
				continue
			}
			if err := export(ctx, Logs(records)); err != nil {
				elog().Warn("can't export connection events", "records", len(records), "error", err)
			}
		}
	}
}

// PrinterProvider writes each record to the standard output as one JSON object
// of its log attributes.
func PrinterProvider(enabled bool, input *msg.Queue[[]*connevents.Record]) swarm.RunFunc {
	if !enabled {
		return func(_ context.Context) {}
	}

	in := input.Subscribe(msg.SubscriberName("connevents.Printer"))
	return func(_ context.Context) {
		for records := range in {
			printRecords(records)
		}
	}
}

func printRecords(records []*connevents.Record) {
	lrs := Logs(records).ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i := 0; i < lrs.Len(); i++ {
		line, err := json.Marshal(lrs.At(i).Attributes().AsRaw())
		if err != nil {
			elog().Warn("can't print connection event", "error", err)
			continue
		}
		fmt.Println("connection event:", string(line))
	}
}
