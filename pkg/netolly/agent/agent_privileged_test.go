// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package agent

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

// Stopping the agent while it evicts flows must not race. Run under -race.
func TestFlowsStartThenStop(t *testing.T) {
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")

	const (
		evictionTimeout = 10 * time.Millisecond
		runTime         = time.Second
	)

	cfg := obi.DefaultConfig
	cfg.NetworkFlows.Enable = true
	cfg.NetworkFlows.Source = obi.EbpfSourceSock
	cfg.NetworkFlows.CacheActiveTimeout = evictionTimeout

	flows, err := FlowsAgent(&global.ContextInfo{Metrics: imetrics.NoopReporter{}}, &cfg)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), runTime)
	defer cancel()
	require.NoError(t, flows.Run(ctx))
}
