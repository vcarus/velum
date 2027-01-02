<div align="center">

<img src="docs/assets/logo.png" width="120" alt="Velum">

# Velum

**A privilege-separated macOS proxy client in Rust: userspace utun TCP/UDP stack, two-tier DoQ and Fake-IP DNS, fail-closed pf VIF lockdown, and in-process bauta, MASQUE, and Shadowsocks outbounds.**

[![CI](https://github.com/vcarus/velum/actions/workflows/ci.yml/badge.svg)](https://github.com/vcarus/velum/actions/workflows/ci.yml) [![Kani](https://github.com/vcarus/velum/actions/workflows/kani.yml/badge.svg)](https://github.com/vcarus/velum/actions/workflows/kani.yml) [![Swift](https://github.com/vcarus/velum/actions/workflows/swift.yml/badge.svg)](https://github.com/vcarus/velum/actions/workflows/swift.yml) [![MSRV](https://img.shields.io/badge/rust-1.101%2B-blue)](#build-from-source) [![Docs](https://img.shields.io/badge/docs-manual-8da0cb)](https://vcarus.github.io/velum/) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[How it works](#how-it-works) · [Install](#install) · [Configure](#configure) · [CLI](#cli) · [Documentation](#documentation)

</div>

---

Velum is a modular, memory-safe Apple proxy client built for macOS first, with a reserved Milestone 4 path to iOS and tvOS. It parses Surge-grammar profiles into a lossless Concrete Syntax Tree (CST), runs packet handling, DNS, TLS, and proxy transports inside an unprivileged `_velum:_velum` daemon, and isolates privileged `utun`, routing, temporary `SCDynamicStore` DNS, and `pf` firewall operations inside a narrow `root` helper daemon.

## How it works

Enhanced Mode captures raw IPv4 and IPv6 packets on a kernel `utun` interface, terminates TCP in userspace, and relays UDP with zero-copy NAT alongside local HTTP, SOCKS5, and Telegram MTProto inbounds. Every inbound connection resolves Fake-IP mappings, sniffs bounded 16 KiB TLS/HTTP/QUIC SNI when needed, evaluates rules in two phases so foreign domains never leak to domestic DNS, and dials out through direct, `bauta`, `masque`, or Shadowsocks outbounds or arbitrary DAG chains.

| Layer | Implementation |
|---|---|
| Privilege boundary | Unprivileged `_velum:_velum` `velumd` engine plus `root` `velum-helper` validating every engine IPC peer via `LOCAL_PEERTOKEN`, hardened Mach-O signing flags (`CS_HARD \| CS_KILL \| CS_RUNTIME`), canonical path, and pinned 20-byte `CDHash`. |
| Enhanced Mode | `utun` packet engine with demand-driven timers, RFC 7323 userspace `VirtualTcp` window scaling, zero-copy UDP NAT, 7-rule fail-closed `pf` `com.velum` `vif-lockdown`, and zero-polling `PF_ROUTE` network roaming. |
| Two-tier DNS | Fake-IP allocator (`198.18.0.0/15` and `fd00:198:18::/48`), domestic Tier-1 DoQ (`encrypted-dns-server`) separated from proxied Tier-2 `rule-dns-server`, DDR/DoH/Private-Relay canary suppression, and dual-clock sleep/wake session reset. |
| Outbounds and chaining | In-process `bauta` and RFC 9298/9114 `masque` via `volto`, Shadowsocks AEAD and SS-2022 on `aws-lc-rs`, arbitrary DAG `underlying-proxy` chaining with cumulative MTU accounting, and CI-enforced single `aws-lc-sys` and single `quinn`. |
| Rules and policy groups | `RuleSetAccelerator` (`DomainTrie` plus disjoint CIDR interval search) under lock-free `ArcSwap` snapshots, runtime `.sgmodule` overlays, and `select` / `smart` EWMA groups with `PreConnect` early-byte failover. |
| Native macOS UI and CLI | `Velum.app` fixed-width archway status bar (`NSStatusItem` with corner mode micro-badge, Surge-symmetric `NSMenu` checkmarks, and separated `Profile` submenu), categorized hybrid AppKit + SwiftUI console (`MONITOR`: `Activity`, `Requests`, `Traffic`; `PROXY`: `Policies`, `Rules`; `SYSTEM`: `Profiles`, `Modules & Hosts`, `Diagnostics`), dedicated native macOS `Settings` (`Cmd+,`) window, `Cmd+K` quick switcher, and `velumctl` CLI. |
| Verification | Exhaustive BFS state-machine model checkers, Kani `0.69.0` bounded model proofs (`24` harnesses), and live cross-stack interop against `shadowsocks-service`, `sing-box`, and Go `gotd/td`. |

Velum explicitly keeps MITM TLS decryption, scripting, URL or header rewriting, Snell, ShadowTLS, and external MTProto outbounds out of scope.

## Install

### Release DMG

Download the architecture-specific macOS disk image from [GitHub Releases](https://github.com/vcarus/velum/releases): `Velum-<version>-macos-arm64.dmg` for Apple Silicon or `Velum-<version>-macos-x86_64.dmg` for Intel Macs. Verify the checksum against `SHA256SUMS` and check build provenance before mounting:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify Velum-0.1.0-macos-arm64.dmg --repo vcarus/velum
```

Open the DMG, drag `Velum.app` into `/Applications`, and run the bundled installer script to provision `_velum:_velum`, pin `velumd`'s 20-byte `CDHash`, and bootstrap the privilege-separated Enhanced Mode LaunchDaemons:

```sh
sudo /Applications/Velum.app/Contents/Resources/install-macos.sh install
velumctl doctor
```

See [Release DMG installation and verification](docs/operations.md#release-dmg-installation-and-verification) for uninstall, rollback, and verification details.

### Build from source

Building from source requires Rust toolchain MSRV `1.101` (Rust 2024 edition), CMake and `libclang` for `aws-lc-sys`, and Xcode / Swift 6.0 on macOS 15 or newer for `Velum.app`:

```sh
# Build a single-architecture macOS DMG (`arm64` or `x86_64`)
./script/package-dmg.sh --arch arm64
```

## Configure

On cold start when the profile directory has no `.conf` files, `velumd` materializes [`docs/Default.conf`](docs/Default.conf) (`0600`) without injecting any unsolicited `rule-dns-server`. Existing Surge profiles (including detached `#!include *.dconf` fragments and companion `bauta.toml` files) convert into clean, warning-free Velum configuration via `velumctl import-surge`:

```sh
velumctl import-surge /path/to/Surge.conf \
  --bauta-toml /etc/bauta/edge.toml=/path/to/edge.toml \
  --keep-detached \
  --out /path/to/velum.conf
```

Native `[General]` and `[Proxy]` entries support `bauta`, `masque`, Shadowsocks (`ss`), arbitrary `underlying-proxy` chains, and local Telegram MTProto (`mtproto-listen`):

```ini
[General]
http-listen = 127.0.0.1:6152
socks5-listen = 127.0.0.1:6153
mtproto-listen = 127.0.0.1:6154
mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d

[Proxy]
relay-ss = ss, 198.51.100.10, 443, encrypt-method=2022-blake3-aes-256-gcm, password=REPLACE_WITH_BASE64_PSK, udp-relay=true
edge-bauta = bauta, 203.0.113.20, 443, sni=edge.example.com, username=alice, password=REPLACE_WITH_PASSWORD, ml-dsa-cert-fingerprint-sha256=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff, ml-dsa-algorithm=ml-dsa-65, obfuscation-key=REPLACE_WITH_32B_BASE64_KEY, fec=true, underlying-proxy=relay-ss
backup-masque = masque, edge.example.com, 443, username=alice, password=REPLACE_WITH_PASSWORD
```

## CLI

`velumctl` talks to `velumd` over `/var/run/velum/daemon/velumd.sock` and falls back directly to `/var/run/velum/helper-admin.sock` for emergency lockdown inspection, disarm, and captive-portal bypass:

```sh
# One-command daemon, helper, DNS, policy, and resource health check
velumctl doctor

# Inspect runtime status, switch outbound mode, and dry-run rule / DNS paths
velumctl status
velumctl mode rule
velumctl test-rule api.example.com 443 --process curl
velumctl probe-dns api.example.com --qtype A

# Incrementally tail redacted daemon logs or recover from captive portals / lockdown
velumctl logs --since-seq 0 --limit 50
velumctl captive-bypass --seconds 120
velumctl lockdown off
```

## Documentation

| Page | Contents |
|---|---|
| [The manual](https://vcarus.github.io/velum/) | Searchable book built from `docs/` on every push to `main`. |
| [docs/configuration.md](docs/configuration.md) | Lossless CST editing, `[General]`, `[Proxy]`, `[Proxy Group]`, `[Host]`, `[Rule]`, `.sgmodule` overlays, `daemon-settings.json`, MTProto, and Surge import. |
| [docs/operations.md](docs/operations.md) | Release DMG verification, privilege-separated LaunchDaemons, 7-rule `pf` `com.velum` anchor, `HelperLockdownMachine`, `velumctl`, and `Velum.app`. |
| [docs/architecture.md](docs/architecture.md) | Workspace `unsafe` boundaries, data-plane flow, `RuleSetAccelerator`, `PF_ROUTE` roaming, SwiftUI targets, and formal verification. |
| [docs/Default.conf](docs/Default.conf) | Minimal cold-start profile template materialized automatically on first launch. |
| [API docs](https://vcarus.github.io/velum/api/) | Workspace rustdoc rebuilt from `main`. |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting instructions. |

## License

MIT. See [LICENSE](LICENSE).
