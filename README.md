# kerlico/hysteria2

Hysteria 2 server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico), interoperable with the official Hysteria 2 client:

- **QUIC v1 + TLS 1.3 (ALPN `h3`) + RFC 9221 unreliable datagrams** over [lsquic](third_party/lsquic) (MIT).
- **HTTP/3 auth** (`https://hysteria/auth`): status `233`, `Hysteria-CC-RX` / `Hysteria-Padding` / `Hysteria-UDP`, 404 masquerade on a wrong password.
- **TCP over raw QUIC streams, UDP over fragmented datagrams** with reassembly.
- **Salamander** BLAKE2b-256 UDP obfuscation (optional).
- Congestion control per node: BBRv3 (default), BBR or Cubic, with a loss-mode envelope.

Server inbound aliases: `hy2`, `hysteria2`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-hysteria2-server -t -c examples/config.json   # check a config
./build/kerlico-hysteria2-server -c examples/config.json
```

The example config expects `cert.pem` / `key.pem` next to it; replace them with your own certificate and key.

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). lsquic in `third_party/lsquic` is MIT (LiteSpeed).
