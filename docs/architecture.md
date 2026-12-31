# Velum Architecture

Velum separates portable proxy logic from OS-specific bindings and isolates privileged macOS networking operations into a narrow root helper daemon.

## Workspace layout

The Rust workspace contains thirteen library crates under `crates/` and three binaries under `bins/`, alongside a SwiftUI application shell under `swift/`.

| Component | Role | `unsafe` policy |
|---|---|---|
| `crates/core-types` | `PacketBuf` (128 B headroom / 32 B tailroom), canonical `TargetAddr`, `DialError`, async transport traits | `forbid(unsafe_code)` |
| `crates/config-surge` | Comment-preserving lossless CST parser and writer for Surge-grammar profiles | `forbid(unsafe_code)` |
| `crates/fetch` | Policy-routed HTTPS resource fetcher and ETag disk cache | `forbid(unsafe_code)` |
| `crates/dns-fakeip` | Fake-IP allocator (`198.18.0.0/15`, `fd00:198:18::/48`), two-tier DoQ, canary suppression | `forbid(unsafe_code)` |
| `crates/sniff` | Bounded 16 KiB TCP TLS/HTTP and multi-datagram QUIC v1/v2 Initial SNI sniffer | `forbid(unsafe_code)` |
| `crates/rule-engine` | Arena byte-trie, IPv4/IPv6 CIDR tables, `GEOIP`/`IP-ASN`, `ArcSwap` snapshots | `forbid(unsafe_code)` |
| `crates/netstack-utun` | Userspace L3 fast path, ICMP PTB synthesis, and `VirtualTcp` stack | `forbid(unsafe_code)` |
| `crates/utun-ffi` | Apple `utun` fd batch I/O probes and syscalls | `deny(unsafe_op_in_unsafe_fn)` |
| `crates/outbound` | Direct, in-process `bauta`/`masque` (`volto`), Shadowsocks AEAD/SS-2022, DAG chains | `forbid(unsafe_code)` |
| `crates/policy-group` | `select` and `smart` (`PreConnect` failover) policy groups and probers | `forbid(unsafe_code)` |
| `crates/inbound` | Local HTTP, SOCKS5, Telegram MTProto (`obfuscated2`), and TUN dispatch | `forbid(unsafe_code)` |
| `crates/control` | Transport-agnostic RPC schema for `velumd`, `velumctl`, and `Velum.app` | `forbid(unsafe_code)` |
| `crates/platform-apple` | `NWPathMonitor`, cross-UID process lookup, and helper IPC client | `deny(unsafe_op_in_unsafe_fn)` |
| `bins/velumd` | Unprivileged `_velum:_velum` engine LaunchDaemon | `forbid(unsafe_code)` |
| `bins/velum-helper` | Privileged `root` LaunchDaemon for `utun`, routes, DNS, and `pf` | `forbid(unsafe_code)` |
| `bins/velumctl` | CLI control and diagnostics tool | `forbid(unsafe_code)` |

## Privilege separation and VIF lockdown

```mermaid
flowchart LR
    APP["Velum.app / velumctl"] -->|"control RPC (/var/run/velum/daemon/velumd.sock)"| ENG["velumd (_velum:_velum)"]
    APP -->|"emergency disarm / captive bypass (/var/run/velum/helper-admin.sock)"| HLP["velum-helper (root)"]
    ENG -->|"validated verbs (/var/run/velum/helper-engine.sock)"| HLP
    HLP -->|"utun fd via SCM_RIGHTS"| ENG
    HLP -->|"pf anchor com.velum + lo0 RTF_REJECT"| PF["XNU pf and routing table"]
    HLP -->|"temporary SCDynamicStore keys"| CFG["configd"]
    ENG <-->|"IPv4/IPv6 packet batches"| UTUN["utun"]
    ENG -->|"user _velum sockets"| NET["Physical interface"]
```

`velumd` runs as `_velum:_velum` from boot while `velum-helper` authenticates engine IPC peers via `LOCAL_PEERTOKEN`, hardened code-signing flags, and installed CDHash. Under `vif-lockdown = true`, an unexpected `velumd` exit transitions `velum-helper` to `LockdownHold`, removing the active `utun` pass rule and flushing non-`_velum` states so zero packets leak until `velumd` respawns or an administrator disarms lockdown explicitly.

## DNS and IPv4/IPv6 parity

Enhanced Mode blocks non-`_velum` port `53` and `853` egress on physical interfaces to close interface-scoped `mDNSResponder` and LAN-router leaks. Domestic DoQ (`encrypted-dns-server`) serves only `DIRECT` dials, `always-real-ip` / `[Host]`, and unchained proxy bootstrap, while non-`no-resolve` IP/GeoIP rule checks use proxied `rule-dns-server`. Every inbound address canonicalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and extracts embedded RFC 6052 NAT64 (`64:ff9b::/96`) addresses prior to rule evaluation.

## Apple SwiftUI shell

`swift/SharedUI` holds multiplatform state stores and views consumed by `swift/VelumMac` (menu bar popover and 6-page `NavigationSplitView` dashboard) and reserved Milestone 4 iOS/tvOS targets under `swift/VelumPacketTunnel`.
