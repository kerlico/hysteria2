# Hysteria 2 Design

- Repository: `kerlico/hysteria2` (module `hysteria2`, config aliases `hy2`, `hysteria2`)
- Role: server inbound and landing dialer
- Interoperability: the official Hysteria 2 spec (apernet/hysteria `PROTOCOL.md`) and the official client
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: Hysteria 2 over QUIC v1 + TLS 1.3 (ALPN `h3`) with RFC 9221 unreliable datagrams: HTTP/3 auth (`https://hysteria/auth`), TCP over raw QUIC bidirectional streams, UDP over QUIC datagrams with fragmentation and reassembly, optional Salamander UDP obfuscation, IPv4 and IPv6, multi-instance safe.
**Supported landing**: `make_hy2_landing` with the same feature set, custom CA / SNI verification and congestion options.
**Not supported**: Hysteria 1, QUIC v0, and port hopping (that is a client-side concern).

## 2. Interoperability

The reference is apernet/hysteria `PROTOCOL.md`. `tests/hy2.cpp` checks the official wire details end to end: the auth HTTP/3 response (status 233, `Hysteria-UDP`, `Hysteria-CC-RX`, `Hysteria-Padding`, 404 masquerade on a wrong password) and full TCP / UDP relay against the landing dialer.

## 3. Architecture

```mermaid
flowchart TB
    CLI["official Hysteria 2 client"]
    subgraph IN["src/hy2.cpp + src/hy2_io.hpp · Hy2Inbound"]
        POL["Hy2Poller (kqueue / epoll)<br/>QUIC UDP + wake pipe + adopted FDs"]
        AUTH["HTTP/3 POST /auth<br/>Hysteria-Auth / CC-RX / Padding"]
        TCP["TCP over QUIC streams<br/>TCPRequest 0x401 / TCPResponse"]
        UDP["UDPMessage datagrams<br/>2-way MRU + PreencodedUdpRoute"]
        SAL["Salamander BLAKE2b-256<br/>pre-keyed UDP obfuscation"]
    end
    LSQ["lsquic + Hy2PackoutPool (ea_pmi)<br/>third_party/lsquic"]
    RAW["lsquic_raw.c<br/>raw-stream / write-avail hooks"]
    OUT["kerlico-outbound (SDK)"]
    LAND["make_hy2_landing"]
    RMT["remote Hysteria 2 server"]
    CLI --> SAL --> POL --> LSQ
    LSQ --> AUTH
    AUTH --> TCP & UDP
    LSQ <--> RAW
    TCP -- "Handoff + try_adopt_native_tcp_fd" --> OUT
    UDP -- "Handoff + try_adopt_native_udp_fd" --> OUT
    OUT -. "native target_fd" .-> POL
    OUT --> LAND --> RMT
```

Every `Hy2Inbound` and `Hy2ClientSession` owns one `Hy2Poller` thread, its `lsquic` engine and an engine-private `Hy2PackoutPool`. Outbound dials run on a bounded `CompactWorkerPool` through `kerlico-outbound`; native target descriptors return to the engine poller so steady-state forwarding uses zero per-stream or per-session threads.

| File | Role |
|---|---|
| `src/hy2.cpp/.hpp` | `Hy2Inbound` (auth, engine-adopted TCP/UDP reactor, landing fallback bridges, users) and `make_hy2_landing` |
| `src/hy2_io.hpp` | `Hy2Poller` (`kqueue` / `epoll` / `epoll_pwait2`), `Hy2PackoutPool` (`ea_pmi`), pre-keyed `SalamanderCodec`, zero-alloc UDP frame/address views, `DatagramSlabPool`, `Hy2ByteRing`, ChaCha20 CSPRNG pool |
| `src/lsquic_raw.c/.h` | lsquic integration: split-frame QUIC varint & HTTP/3 GREASE stream detector, `hy2_lsquic_stream_reset_and_close`, and `hy2_lsquic_stream_write_avail` |
| `src/module.cpp` | `kerlico::modules::hysteria2()`: JSON → inbound / landing |
| `third_party/lsquic` | lsquic (MIT), built once per build tree against the SDK's BoringSSL |
| `cmake/BuildLsquic.cmake` | the `kerlico-quic` imported target |

## 4. Wire format

Auth: an HTTP/3 `POST https://hysteria/auth` with headers `Hysteria-Auth` (password), `Hysteria-CC-RX` (congestion control / receive rate) and `Hysteria-Padding`. Success replies with status `233` and a `Hysteria-UDP` header (`false` when UDP is disabled); a wrong password gets a `404` masquerade.

TCP: each connection is a raw QUIC bidirectional stream. Client sends `TCPRequest (0x401)` with the target; the server answers `TCPResponse (0x00` ok / `0x01` error, sent from `report_connect(ok)`), then raw bytes both ways.

UDP: QUIC unreliable datagrams (RFC 9221) carrying `UDPMessage`: `[session_id][packet_id][fragment_id][frag_total][QUIC varint address length][host:port or bracketed IPv6 with port][payload]`, fragmented and reassembled in both directions.

Salamander (optional): all UDP packets (outer QUIC packets) obfuscated with a BLAKE2b-256-based stream keyed by `obfs_password`.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as Hysteria 2 client
    participant I as Hy2Inbound
    participant O as Outbound
    participant T as target
    C->>I: QUIC + TLS 1.3 (ALPN h3) [+ Salamander]
    C->>I: POST https://hysteria/auth (password)
    alt password ok
        I-->>C: 233 + Hysteria-UDP + Hysteria-CC-RX + Hysteria-Padding
        loop TCP streams
            C->>I: TCPRequest 0x401 (target)
            I->>O: Handoff(tag, user, target)
            O->>T: dial
            I-->>C: TCPResponse 0x00, then raw bytes
        end
        loop UDP datagrams
            C->>I: UDPMessage fragments (session, packet, frag)
            I->>I: reassemble
            I->>O: Handoff per session target
        end
    else wrong password
        I-->>C: 404 masquerade
    end
```

```mermaid
stateDiagram-v2
    [*] --> QUICHandshake
    QUICHandshake --> Auth
    Auth --> Serving : 233
    Auth --> Masquerade : 404
    Serving --> Serving : TCP streams + UDP sessions
    Serving --> [*] : QUIC connection closes
```

## 6. Data plane

QUIC terminates in `lsquic` on a single `Hy2Poller` event thread (`kqueue` on macOS/BSD, `epoll` with `epoll_pwait2` microsecond timeouts on Linux). Outgoing encrypted QUIC packet buffers come from an engine-private `Hy2PackoutPool` wired into `ea_pmi`, eliminating per-packet `malloc` and `free` in `stock_pmi`. Congestion control is selected per node or endpoint: BBRv3 (default), BBR or Cubic, with a loss-mode envelope (`regular` / `medium` / `high`). Stream and connection receive flow-control auto-tuning start at `512 KiB` and `2 MiB` and scale up to `es_max_sfcw = 8 MiB` and `es_max_cfcw = 20 MiB` on high-BDP WAN paths; both inbound and landing engines negotiate a `300 s` QUIC idle timeout (`es_idle_timeout = 300`) aligned with the `300 s` UDP association idle window, and closed or aborted streams shut down both QUIC directions (`RESET_STREAM` + `STOP_SENDING`) so unread frames immediately release connection flow-control credit. `Hy2ClientPool` tracks HTTP/3 `GOAWAY` (`on_goaway_received`) and connection closure, evicting retiring or dead sessions on subsequent dials while letting in-flight streams drain. User authentication reads an immutable `Hy2UserSnapshot`, and active connections live in a generation-tagged `FlatHashMap`.

```mermaid
flowchart LR
    QIN["QUIC UDP socket<br/>recvmmsg / recvfrom"] --> ENG["lsquic engine<br/>+ Hy2PackoutPool (ea_pmi)"]
    ENG -->|"TCP uplink: 128 KiB slab"| TFD["Adopted TCP target_fd<br/>on Hy2Poller"]
    TFD -->|"TCP downlink: <= 32 KiB<br/>within write_avail"| ENG
    ENG -->|"UDP uplink: 2-way MRU<br/>inline nonblocking send()"| UFD["Adopted UDP target_fd<br/>on Hy2Poller"]
    UFD -->|"UDP downlink: 2-iovec recvmsg<br/>into DatagramSlabPool"| ENG
    ENG --> QOUT["QUIC UDP socket<br/>sendmmsg / sendto"]
```

When `Outbound::dial_native` dials a native TCP or UDP exit, `Hy2InboundTcpStream::try_adopt_native_tcp_fd` and `Hy2InboundUdpTargetStream::try_adopt_native_udp_fd` transfer ownership of `target_fd` (and any sniffed `initial_uplink` prefix) to the engine poller, so the dial worker returns immediately to `CompactWorkerPool`. On TCP uplink, `on_read` drains up to `128 KiB` into an engine-private `AlignedRawBuf` and writes directly with non-blocking `::send(target_fd)`; only an unwritten `EAGAIN` tail enters `ContiguousByteRing` (`uplink_ring`) and pauses `lsquic_stream_wantread(0)` above `256 KiB` until `kEvWrite` drains below `128 KiB`. On TCP downlink, `pump_adopted_tcp_downlink` queries `hy2_lsquic_stream_write_avail`, caps each per-stream poller turn at `32 KiB` so concurrent streams do not overflow a client's default `212 KiB` UDP receive buffer, and reads straight into `lsquic_stream_write`. Whenever `hy2_lsquic_stream_write_avail` reaches zero before `downlink_eof`, `update_tcp_poller_mask` removes `kEvRead` and arms `lsquic_stream_wantwrite(1)` so incoming `MAX_STREAM_DATA` frames resume downlink reads without an intermediate ring. Non-adopted exits (such as chained landings) use `QuicTcpBridge` with a coalesced `EngineMailbox` and parked-reader direct writes into the blocked caller's buffer.

On UDP uplink, `on_datagram` parses the wire header in place (`parse_hy2_udp_frame_span` and `split_hy2_address_sv`), probes a 2-way per-connection MRU cache before falling back to `FlatHashMap`, and issues an inline non-blocking `::send` on the adopted UDP socket (`EMSGSIZE` drops only the oversize datagram without retiring the association). On UDP downlink, each target pre-encodes its `[session_id, packet_id=0, frag=0/1, varint_len, addr]` prefix once in `PreencodedUdpRoute`. `pump_udp_target_downlink` reads with a 2-`iovec` `::recvmsg` placing normal replies (`<= 2048 B` with header) directly behind the reserved header offset in a pooled `DatagramSlab` and spilling larger payloads up to `65527 B` into an engine-shared `64 KiB` buffer without truncation. `sync_conn_datagram_want` sets `lsquic_conn_set_min_datagram_size` to the front slab's frame size (`<= 1100 B`) before `write_datagram` runs, so `lsquic` skips partially filled ACK packets that would otherwise split unfragmented `1000 B` datagrams into two fragments. Multi-fragment packets up to `255` fragments (`65527 B`) retain a cursor in `ActiveSlabFragmenter` across callbacks, and connection handles prevent delayed fallback replies from reaching a recycled address.

## 7. Configuration

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `certificate` | string | required | `certificateFile` | inline PEM or file path |
| `privateKey` | string | required | `keyFile` | inline PEM or file path |
| `allowUdp` | bool | `true` | | `false` replies `Hysteria-UDP: false` |
| `obfsPassword` | string | — | `obfs` | Salamander; empty = none |
| `congestion` | string | `"bbr3"` | `cc` | `bbr3` / `bbr` / `cubic` |
| `lossMode` | string | `"medium"` | `bbr3LossMode` | `regular` / `medium` / `high` |

Per-user fields: `email`, `password` (alias `auth`).

Landing `settings`: `password` (required, alias `auth`), `serverName` (`sni`), `insecure`, `ca` (`caCertificate`), `obfsPassword` (`obfs`), `congestion` (`cc`), `lossMode` (`bbr3LossMode`) — same types and defaults as the inbound keys.

## 8. Security notes

- A wrong password gets the 404 masquerade page, not an auth error.
- `allowUdp: false` cleanly disables the UDP feature via the protocol's own header.
- Passwords, `obfsPassword` and CA material never appear in logs, the API or error messages.

## 9. Testing

| Test | Covers |
|---|---|
| `hy2` | 1. official HTTP/3 auth wire check (233, headers, 404 masquerade, `Hysteria-UDP: false`, multi-header `> 16 KiB` QPACK blocks and mid-header `hsi_prepare` growth); 2. inbound ↔ landing TCP relay (custom CA + SNI, hostname mismatch rejection, 2 MiB plus 137 bytes, paused reads with a short final frame and FIN, `0x01` `TCPResponse` on connect failure); 3. concurrent streams multiplexed on one landing; 4. UDP relay incl. 5000-byte multi-fragment datagrams, recycled connection addresses, zero and changing callback budgets, packet ID wrap, 63/64-byte address boundaries, an exact fit and 255 fragments; 5. Salamander obfuscation (match works, mismatch fails cleanly); 6. outbound landing failover, `GOAWAY` / dead-session pool eviction, multi-instance isolation and IPv6 (`::1`); 7. engine-adopted native TCP/UDP paths, `20 MiB` `cfcw` read-half reclamation, TCP/UDP `stream->abort()` wakeup, split-frame `[0x44]` varint and RFC 9114 GREASE handling, live `remove_user` revocation and zero descriptor leaks |

## 10. Performance

Isolated server-process benchmarks compare baseline commit `65ce4af` (`v1.0.0`) with the engine-integrated native I/O data plane on macOS arm64 (Apple Clang 21, `-O3`, SDK `a465326`, BBRv3 `medium` loss mode). A dedicated forked child runs only `Hy2Inbound`, `Outbound` and `Stats`; the parent process drives `make_hy2_landing` and the loopback TCP/UDP origins so `getrusage`, `proc_pid_rusage` (`ri_phys_footprint`) and Mach `TASK_EVENTS_INFO` (`syscalls_unix`, `csw`) measure strictly the server under test. Each scenario ran in back-to-back `Base -> Cand -> Cand -> Base` order under `nice -n 15` for `3.0 s` after warmup (`4` concurrent streams/flows on local workloads; `1` stream through a `100 ms` RTT `UdpDelayRelay` after `1.5 s` warmup on `wan_tcp_up`).

| Workload | Rate (Mbit/s), before → after | Server CPU % (`User` + `Sys`), before → after | Cost (ns/B), before → after | Unix syscalls / 3 s, before → after | Context switches / 3 s, before → after | Physical footprint (KiB), before → after |
|---|---|---|---|---:|---:|---:|
| TCP uplink, 1000 Mbit/s, 32 KiB writes | 1000.08 → 1000.00 | 73.81% (`13.06` + `60.75`) → 52.47% (`8.35` + `44.12`) | 5.91 → 4.20 | 695,229 → 502,449 | 95,349 → 14,081 | 3,224 → 2,416 |
| TCP downlink, 1000 Mbit/s, 32 KiB writes (median of 4) | 1000.00 → 999.99 | 38.09% (`6.37` + `31.80`) → 33.67% (`4.66` + `28.94`) | 3.05 → 2.69 | 383,975 → 318,520 | 37,877 → 19,528 | 2,960 → 2,648 |
| TCP uplink, 1000 Mbit/s, 1 KiB writes | 1000.01 → 1000.00 | 62.73% (`12.78` + `49.96`) → 41.48% (`9.88` + `31.61`) | 5.02 → 3.32 | 903,149 → 699,127 | 192,660 → 55,663 | 2,320 → 2,256 |
| UDP uplink, 500 Mbit/s, 1000 B datagrams | 500.01 → 499.99 | 52.79% (`12.40` + `40.39`) → 30.16% (`5.14` + `25.02`) | 8.45 → 4.83 | 740,591 → 493,895 | 149,921 → 39,462 | 2,472 → 1,904 |
| UDP downlink, 500 Mbit/s, 1000 B datagrams | 500.00 → 500.00 | 55.25% (`11.44` + `43.81`) → 38.80% (`8.35` + `30.46`) | 8.84 → 6.21 | 818,845 → 710,054 | 197,047 → 87,085 | 2,176 → 2,072 |
| Salamander TCP downlink, 1000 Mbit/s, 32 KiB | 999.97 → 1000.01 | 40.81% (`7.35` + `33.46`) → 34.39% (`5.95` + `28.44`) | 3.27 → 2.75 | 377,927 → 319,912 | 34,086 → 18,695 | 2,848 → 2,432 |
| Salamander UDP uplink, 500 Mbit/s, 1000 B | 499.99 → 500.00 | 56.49% (`13.84` + `42.65`) → 31.61% (`6.40` + `25.21`) | 9.04 → 5.06 | 762,020 → 496,724 | 157,741 → 39,742 | 2,456 → 1,936 |
| WAN high-BDP TCP uplink, 500 Mbit/s offered, 100 ms RTT | 21.00 → 336.93 | 4.13% (`1.09` + `3.03`) → 13.33% (`1.89` + `11.45`) | 15.70 → 3.17 | 14,170 → 122,251 | 2,761 → 4,985 | 2,144 → 2,728 |

Raising `es_max_sfcw` from `512 KiB` to `8 MiB` and `es_max_cfcw` from `2 MiB` to `20 MiB` lets `lsquic` auto-tune receive windows on `100 ms` RTT links (`21.00 -> 336.93 Mbit/s` on a single stream) while idle and low-rate streams stay at `512 KiB` (`1,904–2,728 KiB` physical footprint across all eight workloads). Linux replaces the single-packet macOS `recvfrom`/`sendto` loop with 64-packet `recvmmsg`/`sendmmsg` batches and `epoll_pwait2`.

See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared techniques and anti-patterns.
