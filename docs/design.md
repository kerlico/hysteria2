# Hysteria 2 Design

[English](design.md) · [简体中文](zh/design.md)

## 1. Scope

`kerlico/hysteria2` provides the Hysteria 2 inbound and `make_hy2_landing` dialer for [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md). Both roles accept `hy2` / `hysteria2`.

Both roles support IPv4, IPv6 and multiple instances. QUIC v1 uses TLS 1.3 with ALPN `h3`, HTTP/3 authentication at `https://hysteria/auth`, raw bidirectional streams for TCP and RFC 9221 unreliable datagrams with fragmentation and reassembly for UDP. Salamander obfuscation is optional. Landings support a custom CA, SNI verification and congestion settings. Hysteria 1, QUIC v0 and client-side port hopping are outside the module’s scope.

## 2. Interoperability

The reference is the official Hysteria 2 client protocol in apernet/hysteria `PROTOCOL.md`. `tests/hy2.cpp` checks the HTTP/3 response status and headers, the `404` page for a wrong password and end-to-end TCP and UDP relay against the Kerlico landing dialer.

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
    LAND["src/landing.cpp<br/>make_hy2_landing"]
    ENGINE["src/hy2_engine.cpp"]
    WIRE["src/hy2_wire.cpp"]
    BRIDGE["src/hy2_bridge.cpp"]
    RMT["remote Hysteria 2 server"]
    CLI -->|"Salamander"| SAL --> POL --> LSQ
    CLI -->|"Plain QUIC"| POL
    LSQ --> AUTH
    AUTH --> TCP & UDP
    LSQ <--> RAW
    TCP -- "Handoff + try_adopt_native_tcp_fd" --> OUT
    UDP -- "Handoff + try_adopt_native_udp_fd" --> OUT
    OUT -. "native target_fd" .-> POL
    OUT --> LAND --> RMT
    AUTH & LAND --> ENGINE
    TCP & UDP & LAND --> WIRE
    TCP & LAND --> BRIDGE
```

Each `Hy2Inbound` and `Hy2ClientSession` owns a `Hy2Poller` thread, an `lsquic` engine and a private `Hy2PackoutPool`. The SDK’s `kerlico-outbound` dials on a bounded `CompactWorkerPool`. Native target descriptors return to the engine poller, so forwarding needs no dedicated thread per TCP stream or UDP association.

| File | Role |
| --- | --- |
| `src/hy2.cpp`, `src/hy2.hpp` | `Hy2Inbound`, authentication, users, native TCP/UDP relay and inbound stream adapters |
| `src/landing.cpp` | `make_hy2_landing`, client engine, authentication, session pool and landing streams |
| `src/hy2_engine.cpp`, `src/hy2_engine.hpp` | Shared QUIC settings, socket setup and HTTP/3 header handling for both roles |
| `src/hy2_wire.cpp`, `src/hy2_wire.hpp` | TCP request and response framing, UDP fragmentation, slab ownership and reassembly |
| `src/hy2_bridge.cpp`, `src/hy2_bridge.hpp` | `EngineMailbox` and `QuicTcpBridge` coordinate engine callbacks with blocking stream readers and writers |
| `src/hy2_io.hpp` | `Hy2Poller` (`kqueue` / `epoll` / `epoll_pwait2`), `Hy2PackoutPool` (`ea_pmi`), pre-keyed `SalamanderCodec`, allocation-free UDP frame and address views, `DatagramSlabPool`, `Hy2ByteRing` and ChaCha20 CSPRNG pool |
| `src/lsquic_raw.c`, `src/lsquic_raw.h` | Split-frame QUIC varint and HTTP/3 GREASE stream detection, `hy2_lsquic_stream_reset_and_close` and `hy2_lsquic_stream_write_avail` |
| `src/module.cpp` | `kerlico::modules::hysteria2()` parses inbound and landing JSON |
| `third_party/lsquic` | lsquic (MIT), built once per build tree against the SDK’s BoringSSL |
| `cmake/BuildLsquic.cmake` | Imported `kerlico-quic` target |

## 4. Wire format

Authentication uses HTTP/3 `POST https://hysteria/auth` with `Hysteria-Auth` (password), `Hysteria-CC-RX` (receive rate) and `Hysteria-Padding`. Success returns `233`, `Hysteria-UDP` (`false` if disabled), `Hysteria-CC-RX: auto` and `Hysteria-Padding`. A wrong password gets a `404` page.

| Message | Fields in wire order |
| --- | --- |
| `TCPRequest` | Type `0x401`, address length, address, padding length, padding |
| `TCPResponse` | Status byte (`0x00` success or `0x01` error), message length, message, padding length, padding |
| `UDPMessage` | `session_id` (BE32), `packet_id` (BE16), `fragment_id` (u8), `frag_total` (u8), address length, address, payload |

The request type and all length fields use QUIC varints. Addresses use `host:port` or `[IPv6]:port`. Each TCP connection gets one bidirectional QUIC stream. `report_connect(ok)` supplies the response before raw data flows. Both directions support UDP fragmentation and reassembly. When enabled, Salamander uses a BLAKE2b-256 stream keyed with `obfs_password` to obfuscate every outer UDP packet.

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
            I-->>C: TCPResponse 0x00 on success or 0x01 on failure
        end
        loop UDP datagrams when enabled
            C->>I: UDPMessage fragments (session, packet, frag)
            I->>I: reassemble
            I->>O: Handoff per session target
        end
    else wrong password
        I-->>C: 404 masquerade
    end
```

One successful authentication permits concurrent TCP streams and, if enabled, UDP associations on the same connection.

```mermaid
stateDiagram-v2
    [*] --> QUICHandshake
    QUICHandshake --> Auth
    Auth --> Serving : 233
    Auth --> Masquerade : 404
    Masquerade --> Auth : new request
    Masquerade --> [*] : connection closes
    Serving --> Serving : TCP streams + UDP sessions
    Serving --> [*] : QUIC connection closes
```

A `404` ends the HTTP/3 request without authorizing the connection. Only an authenticated connection can hand off a target.

`Hy2Inbound::listen()` prepares the TLS context, binds the UDP socket and creates the QUIC engine before starting the event thread. Failure closes the mailbox, poller and transport resources while preserving configured users for a retry. Calling it again on a running listener returns `false` without changing the port or UDP policy. Shutdown joins the event thread and dial workers before releasing the engine, socket and packet buffer pool.

## 6. Data plane

A single `Hy2Poller` event thread drives each `lsquic` engine. macOS and BSD use `kqueue`. Linux uses `epoll` with microsecond timeouts via `epoll_pwait2`. The engine wires `Hy2PackoutPool` into `ea_pmi` for encrypted outgoing QUIC buffers, avoiding per-packet `malloc` and `free` in `stock_pmi`.

Each node or endpoint selects BBRv3 (default), BBR or Cubic and a loss mode (`regular` / `medium` / `high`). Stream and connection receive windows start at `512 KiB` and `2 MiB`. On high-bandwidth-delay paths they can grow to `es_max_sfcw = 8 MiB` and `es_max_cfcw = 20 MiB`. Both roles negotiate a `300 s` QUIC idle timeout (`es_idle_timeout = 300`) matching the `300 s` UDP association idle window. Closing or aborting a stream shuts down both directions (`RESET_STREAM` and `STOP_SENDING`) to release connection credit held by unread frames.

`Hy2ClientPool` tracks HTTP/3 `GOAWAY` (`on_goaway_received`) and connection closure. Subsequent dials evict retiring or dead sessions while existing streams drain. Authentication reads an immutable `Hy2UserSnapshot`. A `FlatHashMap` with generation tags tracks active connections.

The landing retries once when opening a flow fails on a reused carrier without a TCP response or when the carrier stops accepting UDP associations. A TCP rejection or a peer that disables UDP leaves the session available to sibling streams. If the carrier fails, a UDP reader drains queued replies before reporting failure. An explicit `abort()` discards those replies immediately.

```mermaid
flowchart LR
    QIN["QUIC UDP socket<br/>recvmmsg / recvfrom"] --> ENG["lsquic engine<br/>+ Hy2PackoutPool (ea_pmi)"]
    ENG -->|"TCP uplink: 128 KiB slab"| TFD["Adopted TCP target_fd<br/>on Hy2Poller"]
    TFD -->|"TCP downlink: ≤ 32 KiB<br/>within write_avail"| ENG
    ENG -->|"UDP uplink: 2-way MRU<br/>inline nonblocking send()"| UFD["Adopted UDP target_fd<br/>on Hy2Poller"]
    UFD -->|"UDP downlink: 2-iovec recvmsg<br/>into DatagramSlabPool"| ENG
    ENG --> QOUT["QUIC UDP socket<br/>sendmmsg / sendto"]
```

When `Outbound::dial_native` dials a native TCP or UDP exit, `Hy2InboundTcpStream::try_adopt_native_tcp_fd` and `Hy2InboundUdpTargetStream::try_adopt_native_udp_fd` transfer ownership of `target_fd` (and any sniffed `initial_uplink` prefix) to the engine poller, so the dial worker returns immediately to `CompactWorkerPool`.

On TCP uplink, `on_read` drains up to `128 KiB` into an engine-private `AlignedRawBuf` and writes directly with non-blocking `::send(target_fd)`. Only an unwritten `EAGAIN` tail enters `ContiguousByteRing` (`uplink_ring`) and pauses `lsquic_stream_wantread(0)` above `256 KiB` until `kEvWrite` drains below `128 KiB`.

On TCP downlink, `pump_adopted_tcp_downlink` queries `hy2_lsquic_stream_write_avail`, caps each per-stream poller turn at `32 KiB` so concurrent streams do not overflow a client's default `212 KiB` UDP receive buffer, and reads straight into `lsquic_stream_write`. Whenever `hy2_lsquic_stream_write_avail` reaches zero before `downlink_eof`, `update_tcp_poller_mask` removes `kEvRead` and arms `lsquic_stream_wantwrite(1)` so incoming `MAX_STREAM_DATA` frames resume downlink reads without an intermediate ring.

Non-adopted exits (such as chained landings) use `QuicTcpBridge` with a coalesced `EngineMailbox` and parked-reader direct writes into the blocked caller's buffer.

On UDP uplink, `on_datagram` parses the wire header in place (`parse_hy2_udp_frame_span` and `split_hy2_address_sv`), probes a 2-way per-connection MRU cache before falling back to `FlatHashMap`, and issues an inline non-blocking `::send` on the adopted UDP socket (`EMSGSIZE` drops only the oversize datagram without retiring the association).

On UDP downlink, each target pre-encodes its `[session_id, packet_id=0, frag=0/1, varint_len, addr]` prefix once in `PreencodedUdpRoute`. `pump_udp_target_downlink` reads with a 2-`iovec` `::recvmsg` placing normal replies (`<= 2048 B` with header) directly behind the reserved header offset in a pooled `DatagramSlab` and spilling larger payloads up to `65527 B` into an engine-shared `64 KiB` buffer without truncation.

`sync_conn_datagram_want` sets `lsquic_conn_set_min_datagram_size` to the front slab's frame size (`<= 1100 B`) before `write_datagram` runs, so `lsquic` skips partially filled ACK packets that would otherwise split unfragmented `1000 B` datagrams into two fragments. Multi-fragment packets up to `255` fragments (`65527 B`) retain a cursor in `ActiveSlabFragmenter` across callbacks, and connection handles prevent delayed fallback replies from reaching a recycled address.

## 7. Configuration

`src/module.cpp` reads the following `settings` for both roles.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `obfsPassword` | string | `""` | `obfs` | An empty password disables Salamander |
| `congestion` | string | `"bbr3"` | `cc` | `bbr` / `bbr1` or `cubic`. Other values select `bbr3`. |
| `lossMode` | string | `"medium"` | `bbr3LossMode` | `regular` / `low` or `high`. Other values select `medium`. |

Inbound users supply `email` and `password` (`pass` or `auth`). The following settings apply only to the inbound.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `certificate` | string | required | `certificateFile` | Inline PEM or file path |
| `privateKey` | string | required | `keyFile` | Inline PEM or file path |
| `allowUdp` | bool | `true` | — | `false` returns `Hysteria-UDP: false` |

The landing also reads the following settings.

| Key | Type | Default | Alias | Notes |
| --- | --- | --- | --- | --- |
| `password` | string | required | `auth` | HTTP/3 authentication |
| `serverName` | string | `""` | `sni` | Defaults to the landing address |
| `insecure` | bool | `false` | — | `true` skips certificate verification |
| `ca` | string | `""` | `caCertificate` | Inline PEM or file path |

## 8. Security notes

- Failed authentication and unrelated HTTP/3 requests receive a `404` page. The inbound checks the authenticated user for revocation.
- `allowUdp: false` advertises `Hysteria-UDP: false` and disables UDP forwarding.
- Keep passwords, `obfsPassword` and CA material out of logs, API responses and errors.

## 9. Testing

The `hy2` test executable covers the following cases.

| Area | Coverage |
| --- | --- |
| HTTP/3 | official HTTP/3 auth wire check (233, headers, 404 masquerade, `Hysteria-UDP: false`, multi-header `> 16 KiB` QPACK blocks and mid-header `hsi_prepare` growth) |
| TCP | inbound ↔ landing TCP relay (custom CA + SNI, hostname mismatch rejection, 2 MiB plus 137 bytes, paused reads with a short final frame and FIN, `0x01` `TCPResponse` on connect failure) |
| Multiplexing | concurrent streams multiplexed on one landing, an existing TCP stream survives a rejected UDP association when the peer disables UDP |
| UDP | UDP relay including 5000-byte multi-fragment datagrams, recycled connection addresses, zero and changing callback budgets, packet ID wrap, 63/64-byte address boundaries, an exact fit and 255 fragments |
| Salamander | Salamander obfuscation (match works, mismatch fails cleanly) |
| Pool and routing | outbound landing failover, `GOAWAY` / dead-session pool eviction, multi-instance isolation and IPv6 (`::1`) |
| Engine and lifecycle | descriptor cleanup and same-port retry after bind failure, duplicate listener rejection, engine-adopted native TCP/UDP paths, `20 MiB` `cfcw` read-half reclamation, TCP/UDP `stream->abort()` wakeup, split-frame `[0x44]` varint and RFC 9114 GREASE handling, live `remove_user` revocation and zero descriptor leaks |

## 10. Performance

Isolated server-process benchmarks compare baseline commit `65ce4af` (`v1.0.0`) with the engine-integrated native I/O data plane on macOS arm64 (Apple Clang 21, `-O3`, SDK `a465326`, BBRv3 `medium` loss mode). A dedicated forked child runs only `Hy2Inbound`, `Outbound` and `Stats`. The parent process drives `make_hy2_landing` and the loopback TCP/UDP origins so `getrusage`, `proc_pid_rusage` (`ri_phys_footprint`) and Mach `TASK_EVENTS_INFO` (`syscalls_unix`, `csw`) measure strictly the server under test. Each scenario ran in back-to-back `Base -> Cand -> Cand -> Base` order under `nice -n 15` for `3.0 s` after warmup (`4` concurrent streams/flows on local workloads, `1` stream through a `100 ms` RTT `UdpDelayRelay` after `1.5 s` warmup on `wan_tcp_up`).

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
