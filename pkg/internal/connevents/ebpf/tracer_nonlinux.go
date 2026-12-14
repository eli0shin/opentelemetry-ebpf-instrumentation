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

func (t *Tracer) EventsMap() *ebpf.Map { return nil }

func (t *Tracer) Listeners() []connevents.Listener { return nil }

func (t *Tracer) Checkpoint() ([]connevents.Socket, error) { return nil, nil }

func (t *Tracer) Drops() ([]*connevents.Drop, error) { return nil, nil }

func (t *Tracer) Close() error { return nil }

func ParseEvent(_ []byte) (connevents.Event, error) { return connevents.Event{}, nil }
