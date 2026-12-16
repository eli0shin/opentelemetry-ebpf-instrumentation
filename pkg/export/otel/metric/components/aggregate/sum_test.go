// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package aggregate

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetricdata "go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type sumPoint struct {
	start, time time.Time
	value       int64
}

// fakeNow sets the aggregators' clock for the test and returns a function that
// moves it forward.
func fakeNow(t *testing.T) (time.Time, func(time.Duration) time.Time) {
	t.Helper()
	clock := time.Unix(1_000, 0)
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	return clock, func(d time.Duration) time.Time {
		clock = clock.Add(d)
		return clock
	}
}

func collectSum(t *testing.T, compute ComputeAggregation) []sumPoint {
	t.Helper()
	var agg sdkmetricdata.Aggregation
	compute(&agg)
	sum, ok := agg.(sdkmetricdata.Sum[int64])
	require.True(t, ok)
	assert.Equal(t, sdkmetricdata.CumulativeTemporality, sum.Temporality)

	points := make([]sumPoint, 0, len(sum.DataPoints))
	for _, p := range sum.DataPoints {
		points = append(points, sumPoint{start: p.StartTime, time: p.Time, value: p.Value})
	}
	return points
}

func TestStartAtZeroSumExportsAZeroPointBeforeEachNewSet(t *testing.T) {
	_, advance := fakeNow(t)
	measure, remove, compute := Builder[int64]{StartAtZero: true}.Sum(true)
	set := attribute.NewSet(attribute.String("reason", "no_socket"))

	born := advance(10 * time.Second)
	measure(t.Context(), 5, set)
	export := advance(50 * time.Second)
	assert.Equal(t, []sumPoint{
		{start: born, time: born, value: 0},
		{start: born, time: export, value: 5},
	}, collectSum(t, compute), "the first export starts at zero")

	advance(10 * time.Second)
	measure(t.Context(), 2, set)
	export = advance(50 * time.Second)
	assert.Equal(t, []sumPoint{
		{start: born, time: export, value: 7},
	}, collectSum(t, compute), "later exports don't")

	remove(t.Context(), set)
	reborn := advance(10 * time.Second)
	measure(t.Context(), 3, set)
	export = advance(50 * time.Second)
	assert.Equal(t, []sumPoint{
		{start: reborn, time: reborn, value: 0},
		{start: reborn, time: export, value: 3},
	}, collectSum(t, compute), "a removed set measured again starts at zero again")
}

func TestStartAtZeroSumKeepsTheZeroPointBeforeTheExport(t *testing.T) {
	_, advance := fakeNow(t)
	measure, _, compute := Builder[int64]{StartAtZero: true}.Sum(true)

	export := advance(time.Minute)
	measure(t.Context(), 4, *attribute.EmptySet())
	start := export.Add(-zeroPointLead)
	assert.Equal(t, []sumPoint{
		{start: start, time: start, value: 0},
		{start: start, time: export, value: 4},
	}, collectSum(t, compute))
}

func TestSumWithoutStartAtZeroExportsOnlyTheTotal(t *testing.T) {
	created, advance := fakeNow(t)
	measure, _, compute := Builder[int64]{}.Sum(true)

	advance(10 * time.Second)
	measure(t.Context(), 5, *attribute.EmptySet())
	export := advance(50 * time.Second)
	assert.Equal(t, []sumPoint{
		{start: created, time: export, value: 5},
	}, collectSum(t, compute))
}
