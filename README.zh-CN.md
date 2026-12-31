# kerlico/hysteria2

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) 的 Hysteria 2 入站和落地拨号器均可使用 `hy2` 或 `hysteria2`。模块面向 Hysteria 2 官方客户端。

- [lsquic](third_party/lsquic) 提供 QUIC v1、TLS 1.3（ALPN `h3`）和 RFC 9221 不可靠数据报。
- 客户端通过 HTTP/3 访问 `https://hysteria/auth`。认证成功时，服务端返回 `233` 和 `Hysteria-CC-RX`、`Hysteria-Padding`、`Hysteria-UDP` 三个响应头。密码错误时返回 `404` 页面。
- TCP 通过原始 QUIC 流传输。UDP 支持分片和重组，外层数据包可选用 Salamander（BLAKE2b-256）混淆。
- 各节点可独立选择 BBRv3（默认）、BBR 或 Cubic，并设置丢包模式。

## 构建、测试和运行

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录运行以下命令，假设 Kerlico 仓库位于 `../kerlico`。如需自动下载 SDK，请使用新的构建目录并省略 `-DKERLICO_SDK_DIR`。可用 `-DKERLICO_SDK_REF` 指定分支或标签，默认为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-hysteria2-server --version
./build/kerlico-hysteria2-server -t -c examples/config.json
```

独立服务端与 `kerlico-server` 使用相同的配置格式。启动前请替换[示例配置](examples/config.json)中的所有 `REPLACE_ME`。服务端相对工作目录查找 `cert.pem` 和 `key.pem`。请将证书和私钥放在该目录，或修改配置中的路径。

```bash
./build/kerlico-hysteria2-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)

## 许可

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`) LiteSpeed 的 `third_party/lsquic` 采用 MIT 许可。
