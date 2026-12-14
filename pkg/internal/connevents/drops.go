// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import "go.opentelemetry.io/obi/pkg/internal/pipe"

// Drop counts the packets the kernel dropped for one reason between two ends,
// over one checkpoint interval.
type Drop struct {
	// Attrs names the packet's source and destination as it traveled, not
	// the client and the server, so the shared decorators fill k8s.src.*,
	// k8s.dst.*, src.cidr and dst.cidr for them.
	Attrs pipe.CommonAttrs

	// Reason is the kernel's name for the drop reason, such as
	// tcp_old_sequence.
	Reason string
	// Transport is tcp, udp, icmp or other.
	Transport string
	Packets   uint64
}

// DropAttrs gives the pipeline's decorators access to a drop's ends.
func DropAttrs(d *Drop) *pipe.CommonAttrs { return &d.Attrs }
