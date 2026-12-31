# Velum

Velum is a modular, memory-safe proxy client written in Rust for macOS first, with a reserved Milestone 4 path to iOS and tvOS.

## Highlights

- **Privilege-separated macOS architecture**: `velumd` runs unprivileged as `_velum:_velum`, while `root` `velum-helper` manages `utun`, routes, temporary `SCDynamicStore` DNS keys, system proxy toggles, and the fail-closed `pf` anchor `com.velum` (`vif-lockdown`).
- **Airtight DNS and IPv4/IPv6 parity**: blocks non-`_velum` port `53` and `853` egress on physical interfaces, separates domestic DoQ from proxied rule-evaluation DNS, suppresses DDR/DoH/Private-Relay canaries, and normalizes IPv4-mapped IPv6 (`::ffff:`) and RFC 6052 NAT64 (`64:ff9b::/96`) addresses.
- **Lossless Surge-grammar profiles**: comment- and order-preserving CST parsing in `config-surge` with native `bauta`, `mtproto-listen`, and `velumctl import-surge`.
- **Single crypto and QUIC stack**: in-process `bauta` and pinned `masque` via `volto`, standard public-CA `masque` and DoQ via `rustls` + `rustls-platform-verifier` on `aws-lc-rs`, and Shadowsocks AEAD / SS-2022 plus local Telegram MTProto inbound on `aws-lc-rs` with a single `aws-lc-sys` and single `quinn` enforced in CI.

## Requirements

- Rust toolchain MSRV `1.101` (Rust 2024 edition).
- CMake and `libclang` for building `aws-lc-sys`.

## Documentation

- [Architecture overview](docs/architecture.md#workspace-layout)
- [Privilege separation and VIF lockdown](docs/architecture.md#privilege-separation-and-vif-lockdown)

## License

MIT. See [LICENSE](LICENSE).
