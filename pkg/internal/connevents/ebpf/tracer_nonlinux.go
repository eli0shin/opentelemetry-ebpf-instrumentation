// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"

import (
	"errors"

	"github.com/cilium/ebpf"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
)

type Tracer struct{}

func NewTracer(_ *config.EBPFTracer) (*Tracer, error) {
	return nil, errors.New("connection events are only supported on Linux")
}

func (t *Tracer) ClosesMap() *ebpf.Map { return nil }

func (t *Tracer) Checkpoint() ([]connevents.Socket, error) { return nil, nil }

func (t *Tracer) Close() error { return nil }

func ParseRecord(_ []byte) (connevents.Socket, error) { return connevents.Socket{}, nil }
