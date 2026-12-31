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

## Quick start

Validate an existing profile offline, convert a Surge profile with companion `bauta.toml` files, or inspect a running `velumd` daemon with `velumctl`:

```sh
# Offline profile validation (syntax, DAG chaining, and group acyclicity)
velumctl check /path/to/velum.conf

# Convert Surge.conf + companion bauta.toml into a native Velum profile
velumctl import-surge /path/to/Surge.conf \
  --bauta-toml /etc/bauta/edge.toml=/path/to/edge.toml \
  --out /path/to/velum.conf

# Inspect running daemon status, dry-run a rule, and probe two-tier DNS
velumctl status
velumctl test-rule api.example.com 443 --process curl
velumctl probe-dns api.example.com --qtype A
velumctl lockdown status
```

## Documentation

- [Architecture and data-plane flow](docs/architecture.md#data-plane-packet-flow)
- [Workspace layout and `unsafe` boundaries](docs/architecture.md#workspace-layout)
- [Privilege separation and VIF lockdown](docs/architecture.md#privilege-separation-and-vif-lockdown)
- [Configuration reference (`[General]`, `[Proxy]`, `[Rule]`)](docs/configuration.md#general-section)
- [Telegram MTProto inbound and Surge import](docs/configuration.md#local-telegram-mtproto-inbound)
- [Operations, `pf` anchor, and `HelperLockdownMachine`](docs/operations.md#enhanced-mode-and-pf-comvelum-anchor)
- [`velumctl` CLI reference](docs/operations.md#velumctl-cli-reference)

## License

MIT. See [LICENSE](LICENSE).
