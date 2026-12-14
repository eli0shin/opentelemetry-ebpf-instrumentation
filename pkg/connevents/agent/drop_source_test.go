// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

func TestDropSourceSendsEachDrainOnTheInterval(t *testing.T) {
	var drains atomic.Int32
	out := msg.NewQueue[[]*connevents.Drop](msg.ChannelBufferLen(10))
	drops := out.Subscribe()
	src := &dropSource{
		interval: testInterval,
		out:      out,
		drain: func() ([]*connevents.Drop, error) {
			switch drains.Add(1) {
			case 1:
				return nil, nil
			case 2:
				return []*connevents.Drop{{Reason: "no_socket", Packets: 1}}, errors.New("drain failed midway")
			default:
				return []*connevents.Drop{{Reason: "tcp_old_sequence", Packets: 2}}, nil
			}
		},
	}
	go src.run(t.Context())

	first := testutil.ReadChannel(t, drops, testTimeout)
	assert.Equal(t, []*connevents.Drop{{Reason: "no_socket", Packets: 1}}, first,
		"an empty drain sends nothing, and a failed drain sends what it took")
	second := testutil.ReadChannel(t, drops, testTimeout)
	assert.Equal(t, []*connevents.Drop{{Reason: "tcp_old_sequence", Packets: 2}}, second)
}
