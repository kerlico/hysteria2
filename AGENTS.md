# kerlico/hysteria2

This repository implements the Hysteria 2 inbound and landing dialer for Kerlico. Both `hy2` and `hysteria2` select the same module. It uses QUIC and HTTP/3 over `lsquic` and supports optional Salamander obfuscation.

## Read first

Read [Kerlico's repository standard](https://github.com/kerlico/kerlico/blob/main/docs/standards.md) before any change. It takes precedence over local instructions.

- Read [the protocol design](docs/design.md) before changing protocol behavior, configuration or interoperability.
- Read [the system architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) before changing module boundaries, exits or landings.
- Read [the optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) before changing data-plane hot paths.

## Mandatory skills

Apply both skills to all prose, including Markdown, code and test comments, docstrings, prompts, diagnostics and CLI text.

- Use `dsh-prose-standard` to preserve requirements, ownership, preconditions and failure cases.
- Use `dsh-trim-cot-leakage` to remove drafting notes, review exchanges and references readers cannot verify.

Before writing, editing, reviewing or auditing prose, check for both skills in `.agents/skills/` or the active skill registry. If both are available, skip installation. Otherwise, install them automatically from the repository root.

1. If `skills-lock.json` exists, run `npx -y skills install`.
2. If there is no lockfile or either skill is still missing, run `npx -y skills add deepseek-ai/deepseek-harness -p --skill dsh-prose-standard dsh-trim-cot-leakage -y`.

Verify availability, then load and apply both skills for every prose task.

## Module boundaries

- This repository owns one C++20 protocol in `src/` and its tests in `tests/`. Only private dependencies belong in `third_party/`. Shared dependencies belong in the SDK.
- [src/module.cpp](src/module.cpp) defines `kerlico::modules::hysteria2()`, the server's only entry point into this module. Keep all protocol-specific JSON parsing there.
- Keep `lsquic` private to this repository under `third_party/`. TCP uses bidirectional QUIC streams. UDP uses QUIC datagrams with fragmentation and reassembly.
- The inbound only authenticates and hands off flows. Only the SDK's `kerlico-outbound` dials. Keep landing credentials out of logs, API responses and errors.
- Register the module with `kerlico_add_protocol()`. Keep `cmake/KerlicoSdk.cmake` byte-identical to the main repository's `sdk/cmake/KerlicoSdk.cmake`. Never edit the copy here.

## Working conventions

- Treat English as canonical. Mirror `README.md` in `README.zh-CN.md` and long-lived `docs/` pages under `docs/zh/` at the same relative path. Update both editions and their Mermaid diagrams in the same change.
- Read and search English sources by default. Access Chinese mirrors only when synchronizing or explicitly working on them. Keep `docs/plans/`, agent instructions, comments, diagnostics, logs, PR descriptions and commits in English.
- Separate parsing, state and I/O where their lifetimes differ. Document ownership, concurrency and failure behavior where the code alone cannot express them.
- Update [docs/design.md](docs/design.md) in the same commit as a design change. Document new data-plane techniques, pitfalls or benchmarks in the main repository's optimization guide as part of the same change.
- For work spanning multiple changes or repositories, use the [plan template](https://github.com/kerlico/kerlico/blob/main/docs/standards.md#25-plans-docsplans) in `docs/plans/`. Keep status current and retain completed plans as history.
- Cover each bug fix with a regression test that fails without it. Register assertion-based tests with `kerlico_add_test()`.
- Use a branch and a PR into `main`. Follow Conventional Commits with a subject of at most 72 characters. Never commit secrets, machine inventories, `.env` files or build outputs.
- Make protocol changes in this standalone repository. Merge any required SDK changes before the protocol PR. After it merges, update the `protocols/hysteria2` submodule pointer in a separate commit in [kerlico/kerlico](https://github.com/kerlico/kerlico) and run its integration tests.

## Verification

Run from this repository's root with CMake 3.22 or newer. The commands assume a sibling `kerlico/kerlico` checkout at `../kerlico`. Adjust the path to test another local SDK.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-hysteria2-server --version
./build/kerlico-hysteria2-server -t -c examples/config.json
```

To fetch the SDK, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`). The standalone server reads the same configuration format as `kerlico-server`.
