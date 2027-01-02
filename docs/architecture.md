# Velum Architecture

Velum separates portable proxy logic from OS-specific bindings and isolates privileged macOS networking operations into a narrow root helper daemon.

## Workspace layout

The Rust workspace contains thirteen library crates under `crates/` and three binaries under `bins/`, alongside a SwiftUI application shell under `swift/`.

| Component | Role | `unsafe` policy |
|---|---|---|
| `crates/core-types` | `PacketBuf` (128 B headroom / 32 B tailroom), canonical `TargetAddr`, `DialError`, async transport traits | `forbid(unsafe_code)` |
| `crates/config-surge` | Comment-preserving lossless CST parser and writer for Surge-grammar profiles | `forbid(unsafe_code)` |
| `crates/fetch` | Policy-routed HTTPS resource fetcher and ETag disk cache | `forbid(unsafe_code)` |
| `crates/dns-fakeip` | Fake-IP allocator (`198.18.0.0/15`, `fd00:198:18::/48`), two-tier DoQ, canary suppression, dual-clock sleep recovery | `forbid(unsafe_code)` |
| `crates/sniff` | Bounded 16 KiB TCP TLS/HTTP and multi-datagram QUIC v1/v2 Initial SNI sniffer | `forbid(unsafe_code)` |
| `crates/rule-engine` | `RuleSetAccelerator` (`DomainTrie` + disjoint CIDR intervals), `GEOIP`/`IP-ASN`, `ArcSwap` snapshots | `forbid(unsafe_code)` |
| `crates/netstack-utun` | Userspace L3 fast path, demand-driven timers, ICMP PTB synthesis, RFC 7323 `VirtualTcp` window scaling, UDP NAT | `forbid(unsafe_code)` |
| `crates/utun-ffi` | Apple `utun` fd batch I/O probes and syscalls | `deny(unsafe_op_in_unsafe_fn)` |
| `crates/outbound` | Direct, in-process `bauta`/`masque` (`volto`), Shadowsocks AEAD/SS-2022, DAG chains with `ChainDatagramTransport` carrier rebind | `forbid(unsafe_code)` |
| `crates/policy-group` | `select` and `smart` (`PreConnect` failover) policy groups and probers | `forbid(unsafe_code)` |
| `crates/inbound` | Local HTTP, SOCKS5, Telegram MTProto (`obfuscated2`), and TUN dispatch | `forbid(unsafe_code)` |
| `crates/control` | Transport-agnostic RPC schema for `velumd`, `velumctl`, and `Velum.app` | `forbid(unsafe_code)` |
| `crates/platform-apple` | `PF_ROUTE` zero-polling roaming watcher, `LOCAL_PEERTOKEN` peer auth, `pcblist_n` burst-coalesced process lookup, `SCM_RIGHTS` helper IPC | `deny(unsafe_code)`, `deny(unsafe_op_in_unsafe_fn)` |
| `bins/velumd` | Unprivileged `_velum:_velum` engine LaunchDaemon | `forbid(unsafe_code)` |
| `bins/velum-helper` | Privileged `root` LaunchDaemon for `utun`, routes, DNS, and `pf` | `forbid(unsafe_code)` |
| `bins/velumctl` | CLI control and diagnostics tool | `forbid(unsafe_code)` |

## Data-plane packet flow

Enhanced Mode captures raw IPv4 and IPv6 packets on `utun`, terminates TCP in userspace (`VirtualTcp`) and relays UDP with zero-copy NAT in `netstack-utun`, then converges with local HTTP, SOCKS5, and Telegram MTProto inbounds inside `crates/inbound` before rule evaluation and outbound dialing.

```mermaid
flowchart LR
    UTUN["utun (crates/utun-ffi)"] <-->|"raw IPv4/IPv6 packet batches"| NET["netstack-utun (L3/L4 fast path + VirtualTcp + UDP NAT)"]
    LOC["Local clients (HTTP / SOCKS5 / MTProto)"] <-->|"TCP streams + SOCKS5 UDP"| INB["inbound (TUN dispatch + 16 KiB SNI sniff)"]
    NET <-->|"VirtualTcpStream + TunUdpSession"| INB
    INB -->|"Fake-IP reverse map"| DNS["dns-fakeip (Fake-IP + two-tier DoQ)"]
    INB <-->|"canonicalized SessionMeta / RuleDecision"| RULE["rule-engine (two-phase trie / CIDR / GEOIP / IP-ASN)"]
    RULE <-->|"Tier-2 proxied DNS queries"| DNS
    INB <-->|"dial_tcp / dial_udp + early bytes"| GRP["policy-group (select / smart PreConnect failover)"]
    GRP <-->|"selected member dial"| OUT["outbound (Direct / bauta / masque / ss / DAG chains)"]
    OUT <-->|"Tier-1 domestic DoQ bootstrap"| DNS
    OUT <-->|"TCP/UDP sockets bound to physical NIC"| PHYS["Physical interface (user _velum)"]
```

Every `PacketBuf` reserves 128 bytes of headroom and 32 bytes of tailroom so encapsulation headers (Shadowsocks, IPv4/IPv6, UDP, and `utun` 4-byte protocol family headers) can be prepended without reallocating payloads. `netstack-utun` drives `utun` timers on demand (zero periodic wakeups when idle), negotiates RFC 7323 TCP window scaling in `VirtualTcp`, and synthesizes ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big packets when a flow exceeds the cumulative path MTU of its selected outbound chain.

Inside `crates/rule-engine`, `RuleSetAccelerator` compiles large `DOMAIN-SET` and `RULE-SET` inputs into a compact `DomainTrie` plus merged, disjoint IPv4/IPv6 CIDR interval tables searched in `O(log N)` under lock-free `ArcSwap` snapshots. On macOS, `crates/platform-apple` coalesces concurrent `pcblist_n` sysctl lookups inside a short micro-burst snapshot window so connection bursts attribute originating PIDs and executable names without redundant kernel table copies.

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

For roaming and sleep/wake resilience, `crates/platform-apple` watches kernel routing events over `PF_ROUTE` with zero polling. When the primary interface or routed subnet table changes, `velumd` resets Tier-1 and Tier-2 DoQ pools, rebinds chained QUIC carriers inside `ChainDatagramTransport`, re-applies system proxy settings on newly active services, and schedules a coalesced `smart` group probe. Independently, `crates/dns-fakeip` pairs awake-only `Instant` (`CLOCK_UPTIME_RAW`) with sleep-inclusive `CLOCK_MONOTONIC` / `CLOCK_BOOTTIME` so same-network sleep/wake cycles immediately replace stale DoQ connections on wake.

## Apple SwiftUI shell

The `swift/` package separates multiplatform SwiftUI state and views from macOS app wiring, brand assets (`swift/Resources/AppIcon.png`, synthesized into `AppIcon.icns` during DMG packaging, and retina light/dark `TrayIcon*.png`), and the reserved Milestone 4 `NetworkExtension` target.

| Swift target | Platform | Role |
|---|---|---|
| `SharedUI` | macOS 15+, iOS 18+, tvOS 18+ | Shared control RPC and emergency helper-admin IPC clients, adaptive `VelumStore` rate and polling engine, two-domain `VelumLatencyClassifier`, Fritsch-Carlson monotone Hermite waveform canvas, elevated Light/Dark `.velumCard` design system, progressive-disclosure CST editors and Surge Import Wizard, categorized dashboard views (`Activity`, `Requests`, `Traffic`, `Policies`, `Rules`, `Profiles`, `Modules & Hosts`, `Diagnostics`), auto-applying `Settings` tabs, share-link parser, and iOS/tvOS adaptive views. |
| `VelumMac` | macOS 15+ | Fixed-width archway status bar (`NSStatusItem` + 1 Hz live-refreshing Surge-symmetric `NSMenu` with corner mode badge, SF Symbol checkmarks, separated `Profile` submenu, solid latency pills, and `NSWorkspace` process icons), `NSTableView` data tables, `NSTextView` `.conf`/`.dconf` code editor, `Cmd+K` command palette, and categorized 3-group `NavigationSplitView` desktop shell. |
| `VelumApp` | macOS 15+ | macOS application executable wiring `VelumAppDelegate`, dynamic Dock activation policy, the main `VelumMac` window scene, and the dedicated native `Settings` (`Cmd+,`) window scene. |
| `VelumPacketTunnel` | macOS 15+, iOS 18+, tvOS 18+ | Reserved Milestone 4 `NEPacketTunnelProvider` network settings builder and extension scaffold. |

## Formal verification and interoperability

Velum verifies critical safety and state-machine invariants across two formal tiers plus live cross-stack wire interoperability in CI:

- **Exhaustive BFS state-machine checkers**: workspace unit tests exhaustively explore reachable state graphs for `HelperLockdownMachine` (proving no unexpected engine crash or reboot can drop fail-closed lockdown into fail-open egress), `VirtualTcp` transitions, and two-phase DNS/rule-evaluation leak boundaries.
- **Kani `0.69.0` bounded model checking**: `.github/workflows/kani.yml` runs `24` `#[kani::proof]` harnesses across workspace crates verifying buffer headroom/tailroom bounds, parser and packet-framing slice safety, RFC 5780 STUN attribute parsing, `PF_ROUTE` header bounds, dual-clock DoQ sleep thresholds, and TCP/UDP protocol invariants without relying on probabilistic sampling.
- **Cross-stack wire interop**: `.github/workflows/ci.yml` executes live loopback interop suites exercising `velumd` against the official Rust `shadowsocks-service` server (`velum-interop-ssserver`), pinned Go `sing-box`, and the Go `gotd/td` Telegram MTProto client.

## Further reading

- [Configuration reference](configuration.md#general-section) for `[General]`, `[Proxy]`, `[Proxy Group]`, `[Host]`, `[Rule]`, and MTProto settings.
- [Operations and lockdown guide](operations.md#enhanced-mode-and-pf-comvelum-anchor) for LaunchDaemons, the 7-rule `pf` anchor, `velumctl`, and `Velum.app`.
