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
    subgraph IN["src/hy2.cpp · Hy2Inbound"]
        AUTH["HTTP/3 POST /auth<br/>Hysteria-Auth / CC-RX / Padding"]
        TCP["TCP over QUIC streams<br/>TCPRequest 0x401 / TCPResponse"]
        UDP["UDPMessage datagrams<br/>session / packet / fragment"]
        SAL["Salamander BLAKE2b-256<br/>UDP obfuscation"]
    end
    LSQ["lsquic (MIT, third_party/lsquic)<br/>via cmake/BuildLsquic.cmake"]
    RAW["lsquic_raw.c<br/>raw-datagram / stream hooks"]
    OUT["kerlico-outbound (SDK)"]
    LAND["make_hy2_landing"]
    RMT["remote Hysteria 2 server"]
    CLI --> SAL --> LSQ
    LSQ --> AUTH
    AUTH --> TCP & UDP
    LSQ <--> RAW
    TCP -- "Handoff per stream" --> OUT
    UDP -- "Handoff per session" --> OUT
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/hy2.cpp/.hpp` | `Hy2Inbound` (auth, TCP streams, UDP datagrams, obfuscation, users) and `make_hy2_landing` |
| `src/lsquic_raw.c/.h` | lsquic integration: RFC 9221 unreliable-datagram and raw-stream hooks |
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

QUIC terminates in lsquic; TCP streams become `Handoff`s on the SDK data plane, and UDP sessions keep per-session identity for sticky outbound choice. Congestion control is selected per node / endpoint: BBRv3 (default), BBR, or Cubic, plus a loss-mode envelope (`regular` / `medium` / `high`). Fragmented UDP datagrams are reassembled in bounded buffers.

```mermaid
flowchart LR
    W["Worker-owned UDP bytes"] -->|copy once| M["Engine mailbox"]
    M --> Q["Up to 512 queued packets"]
    Q -->|move front| A["One active packet and fragment cursor"]
    A -->|budget too small| A
    A -->|one complete fragment| B["lsquic DATAGRAM output buffer"]
```

Inbound replies and landing requests share the same engine-thread writer. The first viable callback fixes the packet ID, fragment count and chunk size for the entire packet. Each call writes the header, address and one payload slice directly to the borrowed output buffer. The engine retains only the original packet and cursor between calls. A smaller budget requests another callback without advancing the cursor. If the peer rejects the required size, the writer skips the unsendable frame. Each frame fits within 1100 bytes including its header. Up to 255 fragments carry one payload of at most 65527 bytes. The engine assigns a monotonically increasing internal handle to each connection. A worker posts that handle with each UDP reply. Only the engine resolves it, and closing a connection retires the handle before releasing the context. This prevents a delayed callback from delivering a packet to a new connection at the same address. The 512-packet limit applies after mailbox delivery and excludes the active packet. Closing the connection releases both, even when the landing pool retains the session.

After parsing the TCP request or response, both engines read into a 64 KiB scratch buffer and append to the receive ring. Once the ring reaches 256 KiB the engine pauses read interest until the consumer drains it below 128 KiB. The consumer drains accepted bytes before observing EOF or a reset. The send ring exposes at most two spans to `lsquic_stream_writev`. Both rings release blocks larger than 64 KiB when emptied.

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
| `hy2` | 1. official HTTP/3 auth wire check (233, headers, 404 masquerade, `Hysteria-UDP: false`); 2. inbound ↔ landing TCP relay (custom CA + SNI, hostname mismatch rejection, 2 MiB plus 137 bytes, paused reads with a short final frame and FIN, 0x01 TCPResponse on connect failure); 3. concurrent streams multiplexed on one landing; 4. UDP relay incl. 5000-byte multi-fragment datagrams, recycled connection addresses, zero and changing callback budgets, packet ID wrap, 63/64-byte address boundaries, an exact fit and 255 fragments; 5. Salamander obfuscation (match works, mismatch fails cleanly) |

## 10. Performance

The UDP writer microbenchmark compares the direct writer with commit 5f31c1e. In each batch, queue 128 packets for 127.0.0.1:53 and drain with 1100-byte callback budgets and a null connection. Count ordinary C++ allocations only during the drain. Time the entire loop, including queue construction, with process user and system CPU time. The table shows medians from five alternating Release runs on macOS arm64 with Apple Clang 21. These numbers exclude network I/O, the mailbox and QUIC processing.

| Payload | Batches | Allocations before / after | CPU ns per packet before / after |
|---|---:|---:|---:|
| 1000 B | 3145 | 402564 / 0 | 102.47 / 61.92 |
| 1200 B | 2621 | 670980 / 0 | 167.40 / 67.45 |
| 5000 B | 629 | 402564 / 0 | 456.17 / 207.75 |
| 65527 B | 48 | 374788 / 0 | 5363.44 / 2704.92 |

The end-to-end check used one IPv4 loopback process with both QUIC peers, SDK outbound and traffic drivers on macOS arm64 (Release, Apple Clang 21, BBRv3, no Salamander). CPU cost includes user and system time divided by received payload bytes. Each sample lasted 10 seconds. The TCP sender wrote 32 KiB at a time and the UDP sender paced bursts of eight 1000-byte packets.

At 1000 Mbit/s TCP uplink, replacing the receive scratch copy with `lsquic_stream_readf` and using non-zeroing rings increased mean CPU cost from 8.39 to 9.03 ns/B over five runs per version. At 500 Mbit/s the means were 8.83 and 12.66 ns/B over two runs each. Both versions used SDK `6b9a82a`. Both TCP changes were dropped. The slow-reader test still checks the last partial frame and EOF.

At 1000 Mbit/s UDP uplink, three runs per version comparing `5f31c1e` and the direct writer in `a24453d` with the same SDK measured 18.83 and 15.81 ns/B respectively. Mean received rates were 962.42 and 992.56 Mbit/s. A separate single pair of runs reversed the throughput order (991.54 and 978.43 Mbit/s), so these measurements do not establish a throughput increase. The connection handle fix came after this comparison.

See [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared techniques and socket baselines.
