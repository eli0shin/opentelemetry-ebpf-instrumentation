// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Package ebpf loads the connection events BPF object, attaches it, and reads
// the sockets it tracks.
package ebpf // import "go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -type conn_record_t -type conn_closed_event_t -type conn_client_hello_event_t -type conn_listener_t -type conn_listener_event_t -type conn_drop_key_t -type conn_event_type -type listener_state -type conn_role -type conn_role_source -type conn_close_reason -type conn_failure_reason -target $BPF_TARGETS Bpf ../../../../bpf/connevents/connevents.c -- -I../../../../bpf

const (
	recordSize      = int(unsafe.Sizeof(BpfConnRecordT{}))
	closedSize      = int(unsafe.Sizeof(BpfConnClosedEventT{}))
	clientHelloSize = int(unsafe.Sizeof(BpfConnClientHelloEventT{}))
	listenerSize    = int(unsafe.Sizeof(BpfConnListenerT{}))
	listenerEvSize  = int(unsafe.Sizeof(BpfConnListenerEventT{}))
)

const (
	dropsProgram = "obi_connevents_tp_kfree_skb"

	// BatchLookupAndDelete drains the drops hash in a handful of syscalls.
	dropsBatchLen = 1024
)

// attachKprobe is a variable so tests can refuse the kprobes, and
// readDropReasons so tests can run on a kernel that names no drop reasons.
var (
	attachKprobe    = kprobe.Attach
	readDropReasons = kernelDropReasons
)

func tlog() *slog.Logger {
	return slog.With("component", "connevents.Tracer")
}

// Tracer owns the loaded BPF object and its links.
type Tracer struct {
	log        *slog.Logger
	objects    BpfObjects
	tracepoint link.Link
	sendmsg    []io.Closer
	accept     io.Closer
	checkpoint *link.Iter
	// listeners are the listening sockets the startup walk found.
	listeners []connevents.Listener

	// drops is nil when the kernel can't count dropped packets.
	drops       link.Link
	dropReasons dropReasonNames
}

// NewTracer loads the BPF object, attaches the tracepoint and the kprobes,
// then walks the sockets already open, listening ones included. The probes attach first, so no
// connection can open, or be accepted, between the walk and the probes unseen.
// A refused kprobe only loses what it adds (TLS server names, accept-side
// owners), and the drops program only the drop counts, so each is logged and
// the tracer runs without it.
func NewTracer(cfg *config.EBPFTracer) (*Tracer, error) {
	log := tlog()
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Warn("can't remove mem lock. The agent could not be able to start eBPF programs", "error", err)
	}

	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("loading BPF data: %w", err)
	}
	ebpfconvenience.SetupMapSizes(spec, cfg.MapsConfig.GlobalScaleFactor)

	t := &Tracer{log: log}
	t.dropReasons, err = readDropReasons()
	if err != nil {
		log.Warn("can't count dropped packets: the kernel names no drop reasons", "error", err)
		stubDropsProgram(spec)
	}

	if err := t.load(spec, cfg); err != nil {
		if t.dropReasons == nil {
			return nil, err
		}
		log.Warn("can't load the dropped packets program: no drops are counted", "error", err)
		t.dropReasons = nil
		stubDropsProgram(spec)
		if err := t.load(spec, cfg); err != nil {
			return nil, err
		}
	}

	if err := t.attach(); err != nil {
		t.Close()
		return nil, err
	}

	return t, nil
}

func (t *Tracer) load(spec *ebpf.CollectionSpec, cfg *config.EBPFTracer) error {
	if err := ebpfconvenience.LoadSpec(spec, &t.objects, map[string]any{
		"g_bpf_debug": cfg.BpfDebug,
	}, map[string]*ebpf.Map{}, &sync.Mutex{}, "", nil); err != nil {
		return fmt.Errorf("loading connection events eBPF spec: %w", err)
	}
	return nil
}

// stubDropsProgram swaps the drops program for one that does nothing, which
// any kernel loads, so the generated objects still bind it.
func stubDropsProgram(spec *ebpf.CollectionSpec) {
	spec.Programs[dropsProgram] = &ebpf.ProgramSpec{
		Name:         "obi_ce_no_drops",
		Type:         ebpf.Kprobe,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		License:      "Dual MIT/GPL",
	}
}

func (t *Tracer) attach() error {
	var err error
	t.tracepoint, err = link.AttachTracing(link.TracingOptions{Program: t.objects.ObiConneventsTpInetSockSetState})
	if err != nil {
		return fmt.Errorf("attaching the inet_sock_set_state tracepoint: %w", err)
	}

	t.attachSendmsg()
	t.attachAccept()
	t.attachDrops()

	// Listener passes before established passes: the established passes take
	// each socket's role from the listeners the first passes recorded.
	for _, p := range []*ebpf.Program{
		t.objects.ObiConneventsIterTaskListeners,
		t.objects.ObiConneventsIterTcpListeners,
	} {
		out, err := runIter(link.IterOptions{Program: p})
		if err != nil {
			return fmt.Errorf("walking the listening sockets with %s: %w", p, err)
		}
		listeners, err := parseListeners(out)
		if err != nil {
			return fmt.Errorf("walking the listening sockets with %s: %w", p, err)
		}
		t.listeners = append(t.listeners, listeners...)
	}

	for _, p := range []*ebpf.Program{
		t.objects.ObiConneventsIterTaskEstablished,
		t.objects.ObiConneventsIterTcpEstablished,
	} {
		if _, err := runIter(link.IterOptions{Program: p}); err != nil {
			return fmt.Errorf("walking the open sockets with %s: %w", p, err)
		}
	}

	t.checkpoint, err = link.AttachIter(link.IterOptions{
		Program: t.objects.ObiConneventsIterCheckpoint,
		Map:     t.objects.ConnStates,
	})
	if err != nil {
		return fmt.Errorf("attaching the checkpoint iterator: %w", err)
	}

	return nil
}

// attachSendmsg probes both TCP send functions, as a kernel can inline either
// into its caller. Talos's LTO kernel inlines tcp_sendmsg into inet_sendmsg,
// and on OrbStack's kernel tcp_sendmsg_locked never fires (upstream #275). The
// first probe to see a socket's first send reports it, so it reports once.
func (t *Tracer) attachSendmsg() {
	sendmsg, sendmsgErr := attachKprobe("tcp_sendmsg", t.objects.ObiConneventsKprobeTcpSendmsg, false)
	locked, lockedErr := attachKprobe("tcp_sendmsg_locked", t.objects.ObiConneventsKprobeTcpSendmsg, false)

	if sendmsgErr == nil {
		t.sendmsg = append(t.sendmsg, sendmsg)
	}
	if lockedErr == nil {
		t.sendmsg = append(t.sendmsg, locked)
	}

	switch {
	case sendmsgErr != nil && lockedErr != nil:
		t.log.Warn("can't attach the TCP send kprobes: connections have no TLS server names",
			"error", errors.Join(sendmsgErr, lockedErr))
	case sendmsgErr != nil:
		t.log.Warn("can't attach the tcp_sendmsg kprobe: TLS server names are missing where the kernel inlines tcp_sendmsg_locked", "error", sendmsgErr)
	case lockedErr != nil:
		t.log.Warn("can't attach the tcp_sendmsg_locked kprobe: TLS server names are missing where the kernel inlines tcp_sendmsg", "error", lockedErr)
	}
}

// attachAccept keeps the kernel's default maxactive, max(10, 2 * possible
// CPUs), on purpose: a larger one needs tracefs, which some hosts don't mount.
// A thread blocked in accept() holds an instance, so a burst beyond it leaves
// those accepted sockets without an owner.
func (t *Tracer) attachAccept() {
	accept, err := attachKprobe("inet_csk_accept", t.objects.ObiConneventsKretprobeInetCskAccept, true)
	if err != nil {
		t.log.Warn("can't attach the inet_csk_accept return probe: accepted connections have no owner", "error", err)
		return
	}
	t.accept = accept
}

func (t *Tracer) attachDrops() {
	if t.dropReasons == nil {
		return
	}

	drops, err := link.AttachTracing(link.TracingOptions{Program: t.objects.ObiConneventsTpKfreeSkb})
	if err != nil {
		t.log.Warn("can't attach the kfree_skb tracepoint: no dropped packets are counted", "error", err)
		return
	}
	t.drops = drops
}

func runIter(opts link.IterOptions) ([]byte, error) {
	it, err := link.AttachIter(opts)
	if err != nil {
		return nil, fmt.Errorf("attaching: %w", err)
	}
	defer it.Close()

	return readIter(it)
}

func readIter(it *link.Iter) ([]byte, error) {
	rd, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("opening: %w", err)
	}
	defer rd.Close()

	out, err := io.ReadAll(rd)
	if err != nil {
		return nil, fmt.Errorf("reading: %w", err)
	}
	return out, nil
}

// EventsMap is the ring buffer of closed connections and of client sockets'
// ClientHellos.
func (t *Tracer) EventsMap() *ebpf.Map {
	return t.objects.ConnEvents
}

// Listeners returns the listening sockets the startup walk found, once for
// each process holding one, and once more when the agent's own network
// namespace holds it.
func (t *Tracer) Listeners() []connevents.Listener {
	return t.listeners
}

// Checkpoint returns every connection the agent tracks, with its current byte
// counters.
func (t *Tracer) Checkpoint() ([]connevents.Socket, error) {
	out, err := readIter(t.checkpoint)
	if err != nil {
		return nil, fmt.Errorf("checkpoint iterator: %w", err)
	}
	if len(out)%recordSize != 0 {
		return nil, fmt.Errorf("checkpoint iterator wrote %d bytes, not a multiple of %d", len(out), recordSize)
	}

	sockets := make([]connevents.Socket, 0, len(out)/recordSize)
	for off := 0; off < len(out); off += recordSize {
		sockets = append(sockets, parseRecord((*BpfConnRecordT)(unsafe.Pointer(&out[off]))))
	}
	return sockets, nil
}

// Drops drains the packets dropped since the previous call, summed by reason,
// IP protocol and ends. It returns none when the kernel can't count them. A
// drop counted on an entry as the drain deletes it can be lost, and a drain
// that fails returns the drops it took before failing.
func (t *Tracer) Drops() ([]*connevents.Drop, error) {
	if t.drops == nil {
		return nil, nil
	}

	counts, drainErr := drainDrops(t.objects.ConnDrops)
	if drainErr != nil {
		drainErr = fmt.Errorf("draining the dropped packets: %w", drainErr)
	}

	drops := make([]*connevents.Drop, 0, len(counts))
	for key, packets := range counts {
		drops = append(drops, &connevents.Drop{
			Attrs: pipe.CommonAttrs{
				SrcAddr: pipe.IPAddr(key.Src),
				DstAddr: pipe.IPAddr(key.Dst),
			},
			Reason:    t.dropReasons.name(key.Reason),
			Transport: transport(key.Protocol),
			Packets:   packets,
		})
	}
	return drops, drainErr
}

// drainDrops sums each key's per-CPU counts. A key the drain meets twice, as
// a CPU adds it again mid-drain, is summed once.
func drainDrops(m *ebpf.Map) (map[BpfConnDropKeyT]uint64, error) {
	cpus := ebpf.MustPossibleCPU()
	keys := make([]BpfConnDropKeyT, dropsBatchLen)
	values := make([]uint64, dropsBatchLen*cpus)

	counts := map[BpfConnDropKeyT]uint64{}
	cursor := ebpf.MapBatchCursor{}
	for {
		n, err := m.BatchLookupAndDelete(&cursor, keys, values, nil)
		for i := range n {
			for _, v := range values[i*cpus : (i+1)*cpus] {
				counts[keys[i]] += v
			}
		}

		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return counts, nil
		}
		if err != nil {
			return counts, err
		}
	}
}

// Close detaches the programs and releases the BPF object.
func (t *Tracer) Close() error {
	var errs []error
	if t.drops != nil {
		errs = append(errs, t.drops.Close())
	}
	if t.checkpoint != nil {
		errs = append(errs, t.checkpoint.Close())
	}
	if t.accept != nil {
		errs = append(errs, t.accept.Close())
	}
	for _, sendmsg := range t.sendmsg {
		errs = append(errs, sendmsg.Close())
	}
	if t.tracepoint != nil {
		errs = append(errs, t.tracepoint.Close())
	}
	errs = append(errs, t.objects.Close())
	return errors.Join(errs...)
}

// ParseEvent reads one sample of the events ring buffer.
func ParseEvent(raw []byte) (connevents.Event, error) {
	if len(raw) == 0 {
		return connevents.Event{}, errors.New("empty connection event")
	}

	switch BpfConnEventType(raw[0]) {
	case BpfConnEventTypeConnEventClosed:
		if len(raw) < closedSize {
			return connevents.Event{}, fmt.Errorf("closed connection event is %d bytes, want %d", len(raw), closedSize)
		}
		ev := (*BpfConnClosedEventT)(unsafe.Pointer(unsafe.SliceData(raw)))
		s := parseRecord(&ev.Rec)
		return connevents.Event{Closed: &s}, nil
	case BpfConnEventTypeConnEventClientHello:
		if len(raw) < clientHelloSize {
			return connevents.Event{}, fmt.Errorf("client hello event is %d bytes, want %d", len(raw), clientHelloSize)
		}
		ev := (*BpfConnClientHelloEventT)(unsafe.Pointer(unsafe.SliceData(raw)))
		n := min(int(ev.Len), len(ev.Data))
		return connevents.Event{ClientHello: &connevents.ClientHello{
			ID:   ev.Id,
			Data: bytes.Clone(ev.Data[:n]),
		}}, nil
	case BpfConnEventTypeConnEventListener:
		if len(raw) < listenerEvSize {
			return connevents.Event{}, fmt.Errorf("listener event is %d bytes, want %d", len(raw), listenerEvSize)
		}
		ev := (*BpfConnListenerEventT)(unsafe.Pointer(unsafe.SliceData(raw)))
		l := parseListener(&ev.Listener)
		return connevents.Event{Listener: &l}, nil
	default:
		return connevents.Event{}, fmt.Errorf("unknown connection event type %d", raw[0])
	}
}

// parseRecord reads one conn_record_t, as the checkpoint iterator writes it
// and the close handler sends it.
func parseRecord(rec *BpfConnRecordT) connevents.Socket {
	s := connevents.Socket{
		ID:         rec.Id,
		Role:       role(rec.Role),
		RoleSource: roleSource(rec.RoleSource),
		LocalAddr:  pipe.IPAddr(rec.Conn.S_addr),
		RemoteAddr: pipe.IPAddr(rec.Conn.D_addr),
		LocalPort:  rec.Conn.S_port,
		RemotePort: rec.Conn.D_port,
		NetNS:      rec.Netns,
		Owner: connevents.Owner{
			PID:      rec.Owner.Pid,
			Comm:     unix.ByteSliceToString(rec.Owner.Comm[:]),
			CgroupID: rec.Owner.CgroupId,
		},
		BytesAcked:    rec.BytesAcked,
		BytesReceived: rec.BytesReceived,
		CloseReason:   closeReason(rec.CloseReason),
		FailureReason: failureReason(rec.FailureReason),
		TCP: connevents.TCPStats{
			RTT:                time.Duration(rec.RttUs) * time.Microsecond,
			RTTVariation:       time.Duration(rec.RttVarUs) * time.Microsecond,
			RTTMin:             time.Duration(rec.RttMinUs) * time.Microsecond,
			Retransmits:        uint64(rec.Retransmits),
			RetransmittedBytes: rec.RetransmittedBytes,
			RTOs:               uint64(rec.Rtos),
			Drops:              uint64(rec.Drops),
		},
	}
	if rec.OpenedNs != 0 {
		s.OpenedAt = timing.KernelTime(rec.OpenedNs)
	}
	if rec.ClosedNs != 0 {
		s.ClosedAt = timing.KernelTime(rec.ClosedNs)
	}
	return s
}

func parseListeners(out []byte) ([]connevents.Listener, error) {
	if len(out)%listenerSize != 0 {
		return nil, fmt.Errorf("listener iterator wrote %d bytes, not a multiple of %d", len(out), listenerSize)
	}

	listeners := make([]connevents.Listener, 0, len(out)/listenerSize)
	for off := 0; off < len(out); off += listenerSize {
		listeners = append(listeners, parseListener((*BpfConnListenerT)(unsafe.Pointer(&out[off]))))
	}
	return listeners, nil
}

// parseListener reads one conn_listener_t, as the startup walk writes it and
// the tracepoint sends it.
func parseListener(l *BpfConnListenerT) connevents.Listener {
	out := connevents.Listener{
		ID:    l.Id,
		State: listenerState(l.State),
		Addr:  pipe.IPAddr(l.Addr),
		Port:  l.Port,
		NetNS: l.Netns,
		Owner: connevents.Owner{
			PID:      l.Owner.Pid,
			Comm:     unix.ByteSliceToString(l.Owner.Comm[:]),
			CgroupID: l.Owner.CgroupId,
		},
	}
	if l.TimeNs != 0 {
		out.Time = timing.KernelTime(l.TimeNs)
	}
	return out
}

func listenerState(s uint8) connevents.ListenerState {
	switch BpfListenerState(s) {
	case BpfListenerStateListenerStateStopped:
		return connevents.ListenerStopped
	default:
		return connevents.ListenerListening
	}
}

func role(r uint8) connevents.Role {
	switch BpfConnRole(r) {
	case BpfConnRoleConnRoleServer:
		return connevents.RoleServer
	default:
		return connevents.RoleClient
	}
}

func roleSource(r uint8) connevents.RoleSource {
	switch BpfConnRoleSource(r) {
	case BpfConnRoleSourceConnRoleSourceListener:
		return connevents.RoleSourceListener
	default:
		return connevents.RoleSourceHandshake
	}
}

func closeReason(r uint8) connevents.CloseReason {
	switch BpfConnCloseReason(r) {
	case BpfConnCloseReasonConnCloseReasonNormal:
		return connevents.CloseReasonNormal
	case BpfConnCloseReasonConnCloseReasonReset:
		return connevents.CloseReasonReset
	case BpfConnCloseReasonConnCloseReasonTimedOut:
		return connevents.CloseReasonTimedOut
	default:
		return connevents.CloseReasonOther
	}
}

// failureReason is 0 for a socket that established.
func failureReason(r uint8) connevents.FailureReason {
	switch BpfConnFailureReason(r) {
	case 0:
		return 0
	case BpfConnFailureReasonConnFailureReasonRefused:
		return connevents.FailureReasonRefused
	case BpfConnFailureReasonConnFailureReasonTimedOut:
		return connevents.FailureReasonTimedOut
	case BpfConnFailureReasonConnFailureReasonReset:
		return connevents.FailureReasonReset
	case BpfConnFailureReasonConnFailureReasonHostUnreachable:
		return connevents.FailureReasonHostUnreachable
	case BpfConnFailureReasonConnFailureReasonNetUnreachable:
		return connevents.FailureReasonNetUnreachable
	default:
		return connevents.FailureReasonOther
	}
}
