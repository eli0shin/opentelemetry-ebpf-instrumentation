// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
