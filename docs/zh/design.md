# Hysteria 2 设计

[English](../design.md) · [简体中文](design.md)

## 1. 适用范围

`kerlico/hysteria2` 为 [Kerlico](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md) 提供 Hysteria 2 入站和 `make_hy2_landing` 落地拨号器。两种角色均可使用 `hy2` / `hysteria2`。

两种角色均支持 IPv4、IPv6 和多实例。QUIC v1 使用 TLS 1.3 和 ALPN `h3`，客户端通过 HTTP/3 在 `https://hysteria/auth` 认证。TCP 使用原始双向流，UDP 使用支持分片和重组的 RFC 9221 不可靠数据报。可选用 Salamander 混淆。落地端可自定义 CA、校验 SNI 对应的名称并设置拥塞控制。模块不支持 Hysteria 1、QUIC v0 或客户端跳端口。

## 2. 互操作性

互操作依据是 apernet/hysteria 的 `PROTOCOL.md` 所定义的 Hysteria 2 官方客户端协议。`tests/hy2.cpp` 核对 HTTP/3 响应状态和响应头、密码错误时的 `404` 页面，并配合 Kerlico 落地拨号器验证端到端 TCP 和 UDP 转发。

## 3. 架构

```mermaid
flowchart TB
    CLI["Hysteria 2 官方客户端"]
    subgraph IN["src/hy2.cpp + src/hy2_io.hpp · Hy2Inbound"]
        POL["Hy2Poller (kqueue / epoll)<br/>QUIC UDP、唤醒管道和已接管的描述符"]
        AUTH["HTTP/3 POST /auth<br/>Hysteria-Auth / CC-RX / Padding"]
        TCP["QUIC 流承载 TCP<br/>TCPRequest 0x401 / TCPResponse"]
        UDP["UDPMessage 数据报<br/>两路 MRU + PreencodedUdpRoute"]
        SAL["Salamander BLAKE2b-256<br/>预计算密钥的 UDP 混淆"]
    end
    LSQ["lsquic + Hy2PackoutPool (ea_pmi)<br/>third_party/lsquic"]
    RAW["lsquic_raw.c<br/>原始流和可写空间钩子"]
    OUT["kerlico-outbound (SDK)"]
    LAND["src/landing.cpp<br/>make_hy2_landing"]
    ENGINE["src/hy2_engine.cpp"]
    WIRE["src/hy2_wire.cpp"]
    BRIDGE["src/hy2_bridge.cpp"]
    RMT["远端 Hysteria 2 服务端"]
    CLI -->|"Salamander"| SAL --> POL --> LSQ
    CLI -->|"无混淆的 QUIC"| POL
    LSQ --> AUTH
    AUTH --> TCP & UDP
    LSQ <--> RAW
    TCP -- "Handoff + try_adopt_native_tcp_fd" --> OUT
    UDP -- "Handoff + try_adopt_native_udp_fd" --> OUT
    OUT -. "原生 target_fd" .-> POL
    OUT --> LAND --> RMT
    AUTH & LAND --> ENGINE
    TCP & UDP & LAND --> WIRE
    TCP & LAND --> BRIDGE
```

每个 `Hy2Inbound` 和 `Hy2ClientSession` 各自拥有一个 `Hy2Poller` 线程、一个 `lsquic` 引擎和一个私有 `Hy2PackoutPool`。SDK 的 `kerlico-outbound` 使用有并发上限的 `CompactWorkerPool` 拨号。引擎的事件循环接管原生目标描述符后，无需为每条 TCP 流或每个 UDP 关联分配转发线程。

| 文件 | 职责 |
| --- | --- |
| `src/hy2.cpp`, `src/hy2.hpp` | `Hy2Inbound`、认证、用户管理、原生 TCP/UDP 转发和入站流适配 |
| `src/landing.cpp` | `make_hy2_landing`、客户端引擎、认证、会话池和落地流 |
| `src/hy2_engine.cpp`、`src/hy2_engine.hpp` | 双方共用的 QUIC 设置、套接字初始化和 HTTP/3 首部处理 |
| `src/hy2_wire.cpp`、`src/hy2_wire.hpp` | TCP 请求和响应的帧编解码、UDP 分片、内存块所有权和报文重组 |
| `src/hy2_bridge.cpp`、`src/hy2_bridge.hpp` | `EngineMailbox` 和 `QuicTcpBridge` 协调引擎回调与流的阻塞读写 |
| `src/hy2_io.hpp` | `Hy2Poller`（`kqueue` / `epoll` / `epoll_pwait2`）、`Hy2PackoutPool`（`ea_pmi`）、预计算密钥状态的 `SalamanderCodec`、无需分配内存的 UDP 帧与地址视图、`DatagramSlabPool`、`Hy2ByteRing` 和 ChaCha20 密码学安全伪随机数池 |
| `src/lsquic_raw.c`, `src/lsquic_raw.h` | 跨帧 QUIC 变长整数和 HTTP/3 GREASE 流检测、`hy2_lsquic_stream_reset_and_close` 和 `hy2_lsquic_stream_write_avail` |
| `src/module.cpp` | `kerlico::modules::hysteria2()` 解析入站和落地 JSON 配置 |
| `third_party/lsquic` | lsquic（MIT），每个构建目录只编译一次，使用 SDK 的 BoringSSL |
| `cmake/BuildLsquic.cmake` | 导入 `kerlico-quic` 目标 |

## 4. 报文格式

认证使用 HTTP/3 `POST https://hysteria/auth`，请求头包括 `Hysteria-Auth`（密码）、`Hysteria-CC-RX`（接收速率）和 `Hysteria-Padding`。成功时返回 `233`、`Hysteria-UDP`（禁用时为 `false`）、`Hysteria-CC-RX: auto` 和 `Hysteria-Padding`。密码错误时返回 `404` 页面。

| 消息 | 字段顺序 |
| --- | --- |
| `TCPRequest` | 类型 `0x401`、地址长度、地址、填充长度、填充 |
| `TCPResponse` | 状态字节（`0x00` 成功或 `0x01` 失败）、消息长度、消息、填充长度、填充 |
| `UDPMessage` | `session_id`（BE32）、`packet_id`（BE16）、`fragment_id`（u8）、`frag_total`（u8）、地址长度、地址、载荷 |

请求类型和所有长度字段均使用 QUIC 变长整数。地址格式为 `host:port` 或 `[IPv6]:port`。每条 TCP 连接对应一条双向 QUIC 流，`report_connect(ok)` 提供响应结果，随后才传输原始数据。UDP 双向均支持分片与重组。启用 Salamander 时，模块使用以 `obfs_password` 为密钥的 BLAKE2b-256 密钥流混淆每个外层 UDP 包。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as Hysteria 2 客户端
    participant I as Hy2Inbound
    participant O as Outbound
    participant T as 目标端
    C->>I: QUIC + TLS 1.3 (ALPN h3) [+ Salamander]
    C->>I: POST https://hysteria/auth （密码）
    alt 密码正确
        I-->>C: 233 + Hysteria-UDP + Hysteria-CC-RX + Hysteria-Padding
        loop TCP 流
            C->>I: TCPRequest 0x401 （目标）
            I->>O: Handoff(tag, user, target)
            O->>T: 拨号
            I-->>C: TCPResponse 成功返回 0x00，失败返回 0x01
        end
        loop 启用 UDP 后传输数据报
            C->>I: UDPMessage 分片（会话、数据包、分片）
            I->>I: 重组
            I->>O: 按会话和目标移交 Handoff
        end
    else 密码错误
        I-->>C: 404 伪装页面
    end
```

一次认证成功后，同一连接可同时承载多条 TCP 流，以及在启用 UDP 时承载多个 UDP 关联。

```mermaid
stateDiagram-v2
    [*] --> QUICHandshake
    QUICHandshake --> Auth
    Auth --> Serving : 233
    Auth --> Masquerade : 404
    Masquerade --> Auth : 新请求
    Masquerade --> [*] : 连接关闭
    Serving --> Serving : TCP 流和 UDP 会话
    Serving --> [*] : QUIC 连接关闭
```

`404` 结束本次 HTTP/3 请求，连接仍未获得授权。只有认证通过的连接才能移交目标。

`Hy2Inbound::listen()` 在启动事件线程前准备 TLS 上下文、绑定 UDP 套接字并创建 QUIC 引擎。失败时会关闭邮箱、轮询器和已分配的传输资源，保留已配置的用户，允许原节点重试。监听器运行期间再次调用会返回 `false`，原端口和 UDP 设置保持不变。关闭时先等待事件线程和拨号任务退出，再释放引擎及其使用的套接字和缓冲池。

## 6. 数据面

每个 `lsquic` 引擎由一个 `Hy2Poller` 事件线程驱动。macOS 和 BSD 使用 `kqueue`，Linux 使用 `epoll` 并通过 `epoll_pwait2` 设置微秒级超时。引擎通过 `ea_pmi` 接入 `Hy2PackoutPool`，为加密后的出站 QUIC 包提供缓冲区，避免 `stock_pmi` 逐包调用 `malloc` 和 `free`。

各节点或端点可选择 BBRv3（默认）、BBR 或 Cubic，并设置丢包模式（`regular` / `medium` / `high`）。流和连接的接收窗口初始值分别为 `512 KiB` 和 `2 MiB`，在高带宽时延积路径上可自动增长到 `es_max_sfcw = 8 MiB` 和 `es_max_cfcw = 20 MiB`。两种角色协商的 QUIC 空闲超时为 `300 s`（`es_idle_timeout = 300`），与 UDP 关联的 `300 s` 空闲窗口一致。流关闭或中止时双向终止传输（`RESET_STREAM` 和 `STOP_SENDING`），立即释放未读帧占用的连接流控额度。

`Hy2ClientPool` 通过 `on_goaway_received` 跟踪 HTTP/3 `GOAWAY`，同时跟踪连接关闭事件。后续拨号会移除即将退出或已失效的会话，允许已有流完成传输。认证读取不可变的 `Hy2UserSnapshot`，带代次标记的 `FlatHashMap` 记录活跃连接。

落地端在复用连接上打开 TCP 流未获回复，或连接不再接受新 UDP 关联时，最多重试一次。目标拒绝 TCP 连接或对端禁用 UDP 时，其他流仍可使用原会话。外层连接失效时，UDP 读取端先取完排队的回复，再报告失败。显式调用 `abort()` 会立即丢弃这些回复。

```mermaid
flowchart LR
    QIN["QUIC UDP 套接字<br/>recvmmsg / recvfrom"] --> ENG["lsquic 引擎<br/>+ Hy2PackoutPool (ea_pmi)"]
    ENG -->|"TCP 上行，128 KiB 内存块"| TFD["已接管的 TCP target_fd<br/>由 Hy2Poller 管理"]
    TFD -->|"TCP 下行， ≤ 32 KiB<br/>受 write_avail 限制"| ENG
    ENG -->|"UDP 上行，两路 MRU<br/>直接非阻塞 send()"| UFD["已接管的 UDP target_fd<br/>由 Hy2Poller 管理"]
    UFD -->|"UDP 下行，双 iovec recvmsg<br/>写入 DatagramSlabPool"| ENG
    ENG --> QOUT["QUIC UDP 套接字<br/>sendmmsg / sendto"]
```

`Outbound::dial_native` 建立原生 TCP 或 UDP 出口连接后，`Hy2InboundTcpStream::try_adopt_native_tcp_fd` 和 `Hy2InboundUdpTargetStream::try_adopt_native_udp_fd` 将 `target_fd` 的所有权及嗅探时读出的 `initial_uplink` 前缀移交给引擎事件循环。拨号线程随即返回 `CompactWorkerPool`。

TCP 上行时，`on_read` 一次最多读取 `128 KiB` 到引擎专用的 `AlignedRawBuf`，并通过非阻塞 `::send(target_fd)` 直接写入。只有遇到 `EAGAIN` 时未写完的尾部数据进入 `ContiguousByteRing`（`uplink_ring`）。积压超过 `256 KiB` 时调用 `lsquic_stream_wantread(0)` 暂停读取，直到 `kEvWrite` 将积压降至 `128 KiB` 以下。

TCP 下行时，`pump_adopted_tcp_downlink` 查询 `hy2_lsquic_stream_write_avail`，每轮每条流最多读取 `32 KiB`，直接交给 `lsquic_stream_write`，避免并发流挤满客户端默认的 `212 KiB` UDP 接收缓冲区。如果在 `downlink_eof` 前 `hy2_lsquic_stream_write_avail` 已归零，`update_tcp_poller_mask` 会移除 `kEvRead` 并设置 `lsquic_stream_wantwrite(1)`，收到 `MAX_STREAM_DATA` 帧即可恢复下行读取，无需中间环形缓冲区。

未接管的出口（如链式落地）使用 `QuicTcpBridge`，由 `EngineMailbox` 合并通知，并将数据直接写入阻塞等待的调用方缓冲区。

UDP 上行时，`on_datagram` 通过 `parse_hy2_udp_frame_span` 和 `split_hy2_address_sv` 原地解析报文头，先查询每条连接的两路 MRU 缓存，未命中再查 `FlatHashMap`，随后对已接管的 UDP 套接字直接调用非阻塞 `::send`。遇到 `EMSGSIZE` 时仅丢弃过大的数据报，保留关联。

UDP 下行时，每个目标在 `PreencodedUdpRoute` 中预先编码一次 `[session_id, packet_id=0, frag=0/1, varint_len, addr]` 前缀。`pump_udp_target_downlink` 使用含两个 `iovec` 的 `::recvmsg`，将普通回复（含头部 `<= 2048 B`）直接写入池中 `DatagramSlab` 的预留头部之后。较大的载荷（最多 `65527 B`）可溢出到引擎共享的 `64 KiB` 缓冲区，避免截断。

`write_datagram` 运行前，`sync_conn_datagram_want` 将 `lsquic_conn_set_min_datagram_size` 设为队首内存块的帧长（`<= 1100 B`），使 `lsquic` 跳过已有部分内容的 ACK 包，避免把本可整包发送的 `1000 B` 数据报拆成两片。对于最多 `255` 片（`65527 B`）的数据包，`ActiveSlabFragmenter` 在多次回调之间保存游标。连接句柄可防止延迟到达的回退路径回复被送往复用同一地址的新连接。

## 7. 配置

`src/module.cpp` 从入站和落地的 `settings` 中读取以下通用配置。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `obfsPassword` | string | `""` | `obfs` | 空密码禁用 Salamander |
| `congestion` | string | `"bbr3"` | `cc` | 可选 `bbr` / `bbr1` 或 `cubic`。其余值选择 `bbr3`。 |
| `lossMode` | string | `"medium"` | `bbr3LossMode` | 可选 `regular` / `low` 或 `high`。其余值选择 `medium`。 |

入站用户提供 `email` 和 `password`（别名 `pass` 或 `auth`）。以下配置仅适用于入站。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `certificate` | string | 必填 | `certificateFile` | 内联 PEM 或文件路径 |
| `privateKey` | string | 必填 | `keyFile` | 内联 PEM 或文件路径 |
| `allowUdp` | bool | `true` | — | 设为 `false` 时返回 `Hysteria-UDP: false` |

落地端另读取以下配置。

| 配置项 | 类型 | 默认值 | 别名 | 说明 |
| --- | --- | --- | --- | --- |
| `password` | string | 必填 | `auth` | HTTP/3 认证 |
| `serverName` | string | `""` | `sni` | 默认使用落地地址 |
| `insecure` | bool | `false` | — | `true` 跳过证书校验 |
| `ca` | string | `""` | `caCertificate` | 内联 PEM 或文件路径 |

## 8. 安全说明

- 认证失败和无关的 HTTP/3 请求均收到 `404` 页面。入站会检查已认证用户是否已被撤销。
- `allowUdp: false` 通过 `Hysteria-UDP: false` 告知客户端并禁用 UDP 转发。
- 日志、API 响应和错误信息中不得出现密码、`obfsPassword` 和 CA 材料。

## 9. 测试

测试程序 `hy2` 覆盖以下场景。

| 场景 | 覆盖范围 |
| --- | --- |
| HTTP/3 | 官方认证报文（233、响应头、404 伪装、`Hysteria-UDP: false`、含多个首部且 `> 16 KiB` 的 QPACK 块，以及首部处理中途的 `hsi_prepare` 扩容） |
| TCP | 入站和落地间转发（自定义 CA 和 SNI、拒绝主机名不匹配、2 MiB 加 137 字节传输、暂停读取后收到短尾帧和 FIN，以及连接失败时返回 `0x01` 的 `TCPResponse`） |
| 多路复用 | 同一落地连接并发复用多条流，对端禁用 UDP 并拒绝新关联后，已有 TCP 流仍能传输 |
| UDP | 5000 字节多分片数据报、连接地址复用、回调预算为零或动态变化、包 ID 回绕、63/64 字节地址边界、刚好填满和 255 个分片 |
| Salamander | 混淆密码匹配时成功，不匹配时正常报错 |
| 连接池和路由 | 出站落地故障切换、从连接池移除收到 `GOAWAY` 或已失效的会话、多实例隔离和 IPv6（`::1`） |
| 引擎和生命周期 | 绑定失败后回收描述符并在同一端口重试、拒绝重复监听、引擎接管原生 TCP/UDP 路径、回收 `20 MiB` 的 `cfcw` 读侧额度、TCP/UDP 的 `stream->abort()` 唤醒、跨帧 `[0x44]` 变长整数和 RFC 9114 GREASE、运行时 `remove_user` 撤销用户及无描述符泄漏 |

## 10. 性能

独立服务端进程基准测试在 macOS arm64（Apple Clang 21、`-O3`、SDK `a465326`、BBRv3 `medium` 丢包模式）上比较基线提交 `65ce4af`（`v1.0.0`）和集成原生 I/O 的引擎数据面。派生的子进程只运行 `Hy2Inbound`、`Outbound` 和 `Stats`，父进程驱动 `make_hy2_landing` 及回环 TCP/UDP 目标端。这样，`getrusage`、`proc_pid_rusage`（`ri_phys_footprint`）和 Mach `TASK_EVENTS_INFO`（`syscalls_unix`、`csw`）仅测量被测服务端。各场景以 `nice -n 15` 按 `Base -> Cand -> Cand -> Base` 连续运行，预热后测量 `3.0 s`。本地负载使用 `4` 条并发流，`wan_tcp_up` 使用 `1` 条流，经过 RTT 为 `100 ms` 的 `UdpDelayRelay`，预热 `1.5 s`。

| 负载 | 速率（Mbit/s），前 → 后 | 服务端 CPU %（`User` + `Sys`），前 → 后 | 开销（ns/B），前 → 后 | Unix 系统调用 / 3 s，前 → 后 | 上下文切换 / 3 s，前 → 后 | 物理内存占用（KiB），前 → 后 |
|---|---|---|---|---:|---:|---:|
| TCP 上行，1000 Mbit/s，32 KiB 写入 | 1000.08 → 1000.00 | 73.81%（`13.06` + `60.75`） → 52.47%（`8.35` + `44.12`） | 5.91 → 4.20 | 695,229 → 502,449 | 95,349 → 14,081 | 3,224 → 2,416 |
| TCP 下行，1000 Mbit/s，32 KiB 写入（4 次测量的中位数） | 1000.00 → 999.99 | 38.09%（`6.37` + `31.80`） → 33.67%（`4.66` + `28.94`） | 3.05 → 2.69 | 383,975 → 318,520 | 37,877 → 19,528 | 2,960 → 2,648 |
| TCP 上行，1000 Mbit/s，1 KiB 写入 | 1000.01 → 1000.00 | 62.73%（`12.78` + `49.96`） → 41.48%（`9.88` + `31.61`） | 5.02 → 3.32 | 903,149 → 699,127 | 192,660 → 55,663 | 2,320 → 2,256 |
| UDP 上行，500 Mbit/s，1000 B 数据报 | 500.01 → 499.99 | 52.79%（`12.40` + `40.39`） → 30.16%（`5.14` + `25.02`） | 8.45 → 4.83 | 740,591 → 493,895 | 149,921 → 39,462 | 2,472 → 1,904 |
| UDP 下行，500 Mbit/s，1000 B 数据报 | 500.00 → 500.00 | 55.25%（`11.44` + `43.81`） → 38.80%（`8.35` + `30.46`） | 8.84 → 6.21 | 818,845 → 710,054 | 197,047 → 87,085 | 2,176 → 2,072 |
| Salamander TCP 下行，1000 Mbit/s，32 KiB | 999.97 → 1000.01 | 40.81%（`7.35` + `33.46`） → 34.39%（`5.95` + `28.44`） | 3.27 → 2.75 | 377,927 → 319,912 | 34,086 → 18,695 | 2,848 → 2,432 |
| Salamander UDP 上行，500 Mbit/s，1000 B | 499.99 → 500.00 | 56.49%（`13.84` + `42.65`） → 31.61%（`6.40` + `25.21`） | 9.04 → 5.06 | 762,020 → 496,724 | 157,741 → 39,742 | 2,456 → 1,936 |
| 广域网高带宽时延积 TCP 上行，500 Mbit/s 发送负载，100 ms RTT | 21.00 → 336.93 | 4.13%（`1.09` + `3.03`） → 13.33%（`1.89` + `11.45`） | 15.70 → 3.17 | 14,170 → 122,251 | 2,761 → 4,985 | 2,144 → 2,728 |

将 `es_max_sfcw` 从 `512 KiB` 提高到 `8 MiB`、`es_max_cfcw` 从 `2 MiB` 提高到 `20 MiB` 后，`lsquic` 能在 RTT 为 `100 ms` 的链路上自动调节接收窗口（单流 `21.00 -> 336.93 Mbit/s`）。空闲和低速流仍保持 `512 KiB` 窗口，八种负载下物理内存占用为 `1,904–2,728 KiB`。macOS 通过 `recvfrom` / `sendto` 逐包处理，Linux 使用 `epoll_pwait2` 和每批 64 个包的 `recvmmsg` / `sendmmsg`。

通用技术和常见误区见[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)。
