# OBI pipeline map

The whole OBI pipeline is divided in two main connected pipelines. The reason for not having a
single pipeline is that there are plans to split OBI into two: a finder/instrumenter executable
with high privileges and a reader/decorator executable with lesser privileges.

The dashed boxes are optional stages that will run only under certain conditions/configurations.

Check the in-code documentation for more information about each symbol.

## Table Of Contents

- [Application instrumentation pipeline](#application-instrumentation-pipeline)
- [Network metrics pipeline](#network-metrics-pipeline)
- [Stat metrics pipeline](#stat-metrics-pipeline)
- [Connection events pipeline](#connection-events-pipeline)

## Application instrumentation pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    subgraph discovery.Finder pipeline
        PW(ProcessWatcher) --> |new/removed processes| KWE
        KWE(WatcherKubeEnricher):::optional --> |process enriched with k8s metadata| DE
        DE(DockerEnricher):::optional --> |process enriched with docker metadata| CM
        CM(CriteriaMatcher) --> |processes matching the selection criteria| ET(ExecTyper)
        ET --> |ELFs and its metadata| CU
        CU(ContainerStoreUpdater):::optional --> |ELFs and its metadata| TA
        TA(TraceAttacher) -.-> EBPF1(ebpf.Tracer)
        TA -.-> |creates one per executable| EBPF2(ebpf.Tracer)
        TA -.-> EBPF3(ebpf.Tracer)
    end
    subgraph Decoration and forwarding pipeline
        EBPF1 -.-> TR
        EBPF2 -.-> |"[]request.Span"| TR
        EBPF3 -.-> TR
        TR(traces.ReadDecorator) --> ROUT(Routes<br/>decorator)
        ROUT:::optional --> DOCKDEC(Docker<br/>decorator)
        ROUT:::optional --> KD(Kubernetes<br/>decorator)
        KD:::optional --> DOCKDEC
        DOCKDEC:::optional --> NR
        NR(Name resolver):::optional --> AF
        
        AF(Attributes filter):::optional --> OTELT(OTEL/ALLOY<br/> traces<br/> exporter):::optional

        
        AF --> IPD(Unknown IP<br/>dropper):::optional
        IPD --> SNCL(Span Name<br/>cardinality<br/>limiter)
        SNCL --> OTELRM(OTEL<br/>RED metrics<br/> exporter):::optional
        SNCL --> OTELSM(OTEL<br/>span/svc graph<br/>metrics<br/> exporter):::optional
        SNCL --> PROM(Prometheus<br/>HTTP<br/>endpoint):::optional
    end
    CU -.-> |New PIDs| KSTORE
    DE -.-> |Pod info| DOCKAPI(Docker API):::optional
    DOCKDEC -.-> |Pod info| DOCKAPI(Docker API):::optional
    KSTORE(KubeStore):::optional <-.- | Aggregated & indexed Pod info | KD
    IF("Informer<br/>(Kube API)"):::optional -.-> |Pods & ReplicaSets status| KSTORE
    IF -.-> |new Kube objects| KWE
    AF ---> PC
    subgraph process metrics pipeline
        PC("process.Collector"):::optional --> POTEL
        PC --> PPROM
        POTEL("OTEL exporter"):::optional
        PPROM("Prometheus exporter"):::optional
    end
    TA -.-> |Python PID lifecycle| PYTHON
    subgraph Python runtime metrics pipeline
        PYTHON("Generic tracer Python controller"):::optional -.-> |Attaches PID probe| PYBPF("Python GC eBPF probe"):::optional
        PYBPF --> |Ring-buffer snapshots| PYQUEUE("Runtime metrics queue"):::optional
        PYBPF --> PYMAP("Latest snapshot map"):::optional
        PYMAP -.-> |Read on process exit| PYTHON
        PYTHON -.-> |Final snapshot| PYQUEUE
        PYQUEUE --> RMGATE
        RMGATE("Dynamic PID gate"):::optional --> PYOTEL
        RMGATE --> PYPROM
        PYOTEL("OTEL runtime metrics exporter"):::optional
        PYPROM("Prometheus endpoint"):::optional
    end
```

## Network metrics pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    MT(eBPF<br/>Map Tracer) --> PF
    RT(eBPF<br/>Ringbuf Tracer) --> PF
    PF(Internet<br/>protocol filter):::optional --> DD
    DD(Flow Deduper):::optional --> K8S
    KIN(Kube informer):::optional --> KSTORE
    KSTORE(Kube Store):::optional --> K8S
    K8S(Kubernetes<br/>decorator):::optional --> RDNS
    RDNS(Reverse DNS):::optional --> GeoIP
    GeoIP(Geo IP Provider):::optional --> CIDRS
    CIDRS(CIDRs<br/>redecorator):::optional --> FLTR
    FLTR(Attributes<br/>filter):::optional --> OTEL(OpenTelemetry<br/>metrics<br/>export):::optional
    FLTR --> PROM(Prometheus<br/>metrics<br/>export):::optional
    FLTR --> FlowPrinter(Flow Printer):::optional
```

## Stat metrics pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    RT(eBPF<br/>Ringbuf Tracer) --> K8S
    KIN(Kube informer):::optional --> KSTORE
    KSTORE(Kube Store):::optional --> K8S
    K8S(Kubernetes<br/>decorator):::optional --> RDNS
    RDNS(Reverse DNS):::optional --> GeoIP
    GeoIP(Geo IP Provider):::optional --> CIDRS
    CIDRS(CIDRs<br/>redecorator):::optional --> FLTR
    FLTR(Attributes<br/>filter):::optional --> OTEL(OpenTelemetry<br/>metrics<br/>export):::optional
    FLTR --> PROM(Prometheus<br/>metrics<br/>export):::optional
    FLTR --> StatPrinter(Stat Printer):::optional
```

## Connection events pipeline

Enabled by `connection_events`. The source keeps one `connevents.Tracker`: every checkpoint
interval it reads the open connections with the eBPF storage iterator, and it takes each closed
connection and failed connect attempt from the ring buffer. The same ring buffer carries each
client socket's first send when it is a TLS ClientHello, whose server name the tracker adds to that
connection's records. It sends opened, checkpoint, closed, summary and failed records, which leave
as logs through the OBI Collector receiver. Each record carries its connection's TCP health (RTT,
retransmits, retransmission timeouts and receive drops), and a checkpoint also goes out when
retransmits or drops moved. The `obi.connection.rtt` histogram and `obi.connection.retransmits`
counter are built from the decorated records, labelled by the connection's ends, and leave through
the receiver's metrics pipeline when one uses the same receiver. On kernels whose `kfree_skb`
tracepoint passes a drop reason, a BTF tracepoint counts every dropped IPv4 and IPv6 packet in a
hash by reason, IP protocol and the packet's source and destination. A drops source drains it at
each checkpoint, names each reason from the kernel's `enum skb_drop_reason`, and sends the drops
through their own Kubernetes and CIDR decorators to the `obi.network.drops` counter, on the same
metrics pipeline. The source also keeps a
`connevents.ListenerInventory` of listening TCP sockets: it sends a `listener` record for each one
the startup walk finds, another each time the ring buffer reports a socket starting or stopping
listening, and a heartbeat record for each listener every idle heartbeat, so any window that long
holds the whole inventory. Before the
tracker or the inventory sees a socket, the source names the pod, systemd unit or LXC container
that owns it, from the cgroup of the process that opened, accepted or listened on it, so summaries
fold by owner. It finds the cgroup by its ID, the inode number of its
directory in the host's cgroup v2 hierarchy at `/sys/fs/cgroup`, which a container must mount
read-only.

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    WALK(eBPF<br/>Startup walk<br/>of listeners) --> SRC
    IT(eBPF<br/>Storage Iterator) --> SRC
    RT(eBPF<br/>Ringbuf of closes,<br/>failed connects,<br/>ClientHellos<br/>and listener changes) --> SRC
    SRC(Connection events<br/>source) --> K8S
    KIN(Kube informer):::optional --> KSTORE
    KSTORE(Kube Store):::optional --> SRC
    KSTORE --> K8S
    K8S(Kubernetes<br/>decorator):::optional --> CIDRS
    CIDRS(CIDRs<br/>redecorator):::optional --> LOGS(OpenTelemetry<br/>logs<br/>export):::optional
    CIDRS --> EventPrinter(Event Printer):::optional
    CIDRS --> METRICS(OpenTelemetry<br/>RTT and retransmit<br/>metrics export):::optional
    DROPS(eBPF<br/>Drops hash) --> DSRC(Drops source)
    DSRC --> DK8S(Kubernetes<br/>decorator):::optional
    KSTORE --> DK8S
    DK8S --> DCIDRS(CIDRs<br/>redecorator):::optional
    DCIDRS --> DMETRICS(OpenTelemetry<br/>drops<br/>metrics export):::optional
```
