# kerlico/hysteria2

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) accepts `hy2` and `hysteria2` for the Hysteria 2 inbound and landing dialer. The module targets the official Hysteria 2 client.

- [lsquic](third_party/lsquic) provides QUIC v1, TLS 1.3 (ALPN `h3`) and RFC 9221 unreliable datagrams.
- HTTP/3 authentication at `https://hysteria/auth` returns `233` with `Hysteria-CC-RX`, `Hysteria-Padding` and `Hysteria-UDP` on success. A wrong password gets a `404` page.
- TCP uses raw QUIC streams. UDP supports fragmentation and reassembly, with optional Salamander (BLAKE2b-256) obfuscation on the outer packets.
- Each node can select BBRv3 (default), BBR or Cubic and a loss mode.

## Build, test and run

Use CMake 3.22 or newer and a C++20 compiler. Run these commands from the repository root with a Kerlico checkout at `../kerlico`. To fetch the SDK instead, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-hysteria2-server --version
./build/kerlico-hysteria2-server -t -c examples/config.json
```

The standalone server accepts the same configuration format as `kerlico-server`. Replace every `REPLACE_ME` in [the example configuration](examples/config.json) before starting the server. The server resolves `cert.pem` and `key.pem` relative to its working directory. Supply your certificate and key there or change the paths in the configuration.

```bash
./build/kerlico-hysteria2-server -c examples/config.json
```

## Documentation

- [Protocol design](docs/design.md) covers the wire format, lifecycle, data plane and configuration.
- [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`) LiteSpeed licenses `third_party/lsquic` under MIT.
