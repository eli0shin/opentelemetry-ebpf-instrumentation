// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

// ReadConntrackNAT is nil where there is no conntrack to read.
var ReadConntrackNAT ReadNATFunc
