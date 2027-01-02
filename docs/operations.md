# Velum Operations

This guide covers Release DMG installation and verification, privilege-separated macOS deployment, Enhanced Mode networking, the 7-rule `pf` `com.velum` anchor, fail-closed `vif-lockdown` recovery, the `velumctl` CLI, `Velum.app`, and known platform boundaries.

## Release DMG installation and verification

Each macOS release publishes two separate single-architecture disk images on [GitHub Releases](https://github.com/vcarus/velum/releases): `Velum-<version>-macos-arm64.dmg` for Apple Silicon Macs and `Velum-<version>-macos-x86_64.dmg` for Intel Macs, alongside `SHA256SUMS` and GitHub build provenance attestations. Verify both the SHA-256 digest and the provenance attestation before mounting:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify Velum-0.1.0-macos-arm64.dmg --repo vcarus/velum
```

Open the verified DMG and drag `Velum.app` into `/Applications`. The app bundle ships `Contents/Resources/bin/{velumd,velum-helper,velumctl}`, `Contents/Resources/Default.conf`, and `Contents/Resources/install-macos.sh`. Run the bundled installer with `sudo` to provision `_velum:_velum`, perform atomic `.new`/`.prev` hardened `codesign` installation, pin `velumd`'s 40-hex `CDHash` in `/Library/LaunchDaemons/com.velum.helper.plist`, and bootstrap both LaunchDaemons:

```sh
sudo /Applications/Velum.app/Contents/Resources/install-macos.sh install
sudo /Applications/Velum.app/Contents/Resources/install-macos.sh status
velumctl doctor
```

Existing profiles in `/Library/Application Support/Velum/` are preserved across upgrades; `Default.conf` is materialized only when the directory has no `.conf` files. To remove the LaunchDaemons and binaries cleanly without deleting profiles, run `sudo /Applications/Velum.app/Contents/Resources/install-macos.sh uninstall` (pass `--purge-data` to also remove `/Library/Application Support/Velum` and `/var/db/velum`).

## Privilege-separated macOS deployment

Velum splits runtime privileges across two macOS LaunchDaemons so packet parsing, TLS handshakes, DNS parsing, and proxy logic never execute as `root`.

| Component | User / Group | Socket / State Path | Responsibility |
|---|---|---|---|
| `velumd` | `_velum:_velum` | `/var/run/velum/daemon/velumd.sock` | Runs inbounds, `netstack-utun`, `dns-fakeip`, `rule-engine`, `policy-group`, `outbound`, and control RPC. |
| `velum-helper` (engine IPC) | `root:wheel` | `/var/run/velum/helper-engine.sock` | Opens `utun` (passed via `SCM_RIGHTS`), configures addresses, routes, temporary `SCDynamicStore` DNS, system proxy, and `pf` `com.velum`. |
| `velum-helper` (admin IPC) | `root:wheel` | `/var/run/velum/helper-admin.sock` | Serves emergency `lockdown off`, `lockdown status`, and temporary `captive-bypass` even when `velumd` is stopped or crash-looping. |
| Lockdown state file | `root:wheel` (`0600`) | `/var/db/velum/lockdown-state.json` | Persists fail-closed lockdown intent, `include-local-networks`, `ipv6-vif`, `pfctl -E` token, and installed routes across restarts and reboots. |

`velum-helper` authenticates every connection on `/var/run/velum/helper-engine.sock` using macOS `LOCAL_PEERTOKEN` and `csops_audittoken`. The peer must match `euid == _velum`, carry hardened Mach-O code-signing flags (`CS_VALID | CS_HARD | CS_KILL | CS_RUNTIME` with `CS_DEBUGGED` clear), execute from the canonical installed binary path (`/usr/local/libexec/velum/velumd`), and match the pinned 20-byte Mach-O CDHash when configured (`--velumd-cdhash-hex`). Connections on `/var/run/velum/helper-admin.sock` are restricted to `root` (`uid 0`) and members of the macOS `admin` group (`gid 80`).

`/var/db/velum/lockdown-state.json` is written atomically via temp-file creation, `fsync`, `chmod 0600` (`AT_SYMLINK_NOFOLLOW`), and rename inside a `0700` non-symlink directory so crashes or power loss never leave a truncated state file.

## Enhanced Mode and pf com.velum anchor

When Enhanced Mode starts, `velum-helper` allocates a kernel `utun` interface (`1280..=16384` MTU, default baseline `4064`), assigns `198.18.0.1/15` (and `fd00:198:18::1/64` when `ipv6-vif = true`), and transfers the file descriptor to `velumd` over `SCM_RIGHTS`. Before directing traffic into `utun`, `velum-helper` ensures the physical uplink carries an interface-scoped (`RTF_IFSCOPE`) IPv4 default route so `_velum`'s `IP_BOUND_IF` outbound sockets never encounter `ENETUNREACH`. Under `vif-lockdown = true`, `velum-helper` installs 17 `+1-bit` `utun` IPv4 shadow prefixes ahead of 8 `lo0` `RTF_REJECT` IPv4 backstop prefixes (`1.0.0.0/8` through `128.0.0.0/1`, plus 34 `+1-bit` `utun` IPv6 shadow prefixes ahead of 17 routable-only `lo0` `RTF_REJECT` IPv6 prefixes excluding `::/10`, `fe80::/10` link-local, and `ff00::/8` multicast when `ipv6-vif = true`, or those 17 routable-only `lo0` `RTF_REJECT` IPv6 prefixes directly when `ipv6-vif = false`) so the XNU radix tree drops unbound routable packets in 0 microseconds on `velumd` death without disturbing Apple T2 `iBridge` (`en5`) or IPv6 NDP neighbor cloning; under `vif-lockdown = false`, it installs lightweight `0.0.0.0/1` and `128.0.0.0/1` split-default routes (and the 17 routable-only IPv6 prefixes when `ipv6-vif = true`) onto `utun` for immediate fail-open fallback while preserving pre-existing host routes and verifying `-ifp <interface>` ownership before deleting any route on teardown. System proxy activation verifies pre-flight loopback TCP reachability on the local HTTP/SOCKS5 listeners and persists endpoint ownership in `/var/db/velum/lockdown-state.json` so teardown never clobbers third-party proxy settings.

Network transitions and macOS sleep/wake cycles recover without polling loops. `velumd` listens on a kernel `PF_ROUTE` socket (`crates/platform-apple`) so Wi-Fi/Ethernet switches or default-gateway changes immediately trigger Tier-1 and Tier-2 DoQ upstream resets, live `ChainDatagramTransport` QUIC carrier rebinding, system proxy re-application on the new network service, and coalesced `smart` group reprobing. Inside `crates/dns-fakeip`, dual-clock (`Instant` versus `SystemTime`) drift detection catches system sleep jumps and resets stale DoQ sessions on the first post-wake query.

For DNS takeover, `velum-helper` writes temporary `SCDynamicStore` keys under `State:/Network/Service/com.velum.dns/{IPv4,IPv6,DNS}` publishing `198.18.0.2` with `SearchOrder = 1` and `OverridePrimary = 1` on both `IPv4` and `IPv6`. Publishing `OverridePrimary = 1` on `IPv6` even when `ipv6-vif = false` prevents `configd` from keeping a physical interface RA RDNSS server as the primary IPv6 resolver.

To activate `pf` without disturbing macOS NAT, RDR, scrub, or dummynet anchors, `velum-helper` verifies any persisted `/sbin/pfctl -E` reference token against `/sbin/pfctl -s References` (re-acquiring a fresh live token after a host reboot), reads filter rules via `/sbin/pfctl -sr`, splices `anchor "com.velum"` ahead of the first `anchor "com.apple/*"` line, and reloads filter rules only via `/sbin/pfctl -R -f -`. The anchor ruleset itself is loaded via `/sbin/pfctl -a com.velum -f -`, and disarming flushes `-a com.velum -F all` and best-effort releases the token with `/sbin/pfctl -X <token>` so expired pre-reboot tokens never block recovery.

The `com.velum` anchor emits up to seven deterministic rule groups in strict evaluation order:

| Order | Rule(s) | Active modes | Purpose |
|---|---|---|---|
| 1 | `pass quick on { lo0, anpi0..anpi7, <dynamic anpi*> } all no state` and `pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state` | All active modes | Keeps loopback, dynamically discovered Apple Silicon `anpi*` coprocessor links, and Apple T2 `iBridge` USB-NCM (`en5` `remoted`, Touch ID, and T2 services) open across early-boot `LockdownHold` and `pfctl -k` state flushes. |
| 2 | `pass quick on <utunN> all no state` | `ArmedLockdown`, `ArmedFailOpen` (with active `utun`) | Permits packets entering Velum's validated `utun`; omitted unconditionally in `LockdownHold` so a dead engine's `utun` name cannot be reused. |
| 3 | `pass out quick [inet] proto { tcp, udp } user _velum flags any keep state` | All active modes | Allows only `_velum` sockets to egress physical interfaces; restricted to `inet` when `ipv6-vif = false`. |
| 4 | DHCPv4 (`udp 68 -> 67`), DHCPv6 (`fe80::/10:546 -> ff02::1:2:547`), IPv6 NDP (`routersol`, `routeradv`, `neighbrsol`, `neighbradv`) | All active modes | Preserves Wi-Fi DHCP renewals and IPv6 neighbor discovery across network changes. |
| 5 | `block return out quick proto { tcp, udp } to any port { 53, 853 }`, non-routable RFC 4291 link-local `fe80::/10 -> { fe80::/10, ff01::/16, ff02::/16 }` pass (or `root`-only `fe80::/10` pass when `include-local-networks = true`), and `block return out quick inet6 all` when `ipv6-vif = false` | All active modes | Closes interface-scoped `mDNSResponder`, direct LAN-router `:53`, and global/SLAAC `IPV6_BOUND_IF` leaks while preserving all non-routable Continuity, `identityservicesd`/`rapportd` `utun*`, `usbmuxd`, and iOS/tvOS USB CoreDevice links. |
| 6 | `pass out quick on { bridge100..103, vmenet0..3, vmnet1, vmnet8, vnic0, vnic1, <dynamic VM bridges> }` and `pass out quick [inet] to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24 [, fe80::/10, fc00::/7, ff02::/16] } flags any keep state` | `ArmedLockdown`, `LockdownHold` when `include-local-networks = false` | Permits baseline and dynamically enumerated local VM/container bridges (OrbStack, UTM, VMware `vmnet*`, Parallels `vnic*`, excluding physical Thunderbolt `bridge0`) and private LAN/mDNS traffic after rule 5 has already blocked `:53` and `:853`. |
| 7 | `block return out quick all` | `ArmedLockdown`, `LockdownHold` | Fail-closed catch-all returning immediate TCP RST or ICMP unreachable for any non-`_velum` physical egress. |

## HelperLockdownMachine state transitions

`HelperLockdownMachine` governs all five lockdown states deterministically so no `velumd` crash, EOF, or host reboot can transition from a fail-closed state into fail-open egress.

```mermaid
stateDiagram-v2
    [*] --> Disarmed: "Cold boot (no lockdown persisted)"
    [*] --> LockdownHold: "Boot recovery (desired_lockdown = true)"
    Disarmed --> ArmedLockdown: "ArmPf (vif_lockdown = true, utun open)"
    Disarmed --> LockdownHold: "ArmPf (vif_lockdown = true, no utun)"
    Disarmed --> ArmedFailOpen: "ArmPf (vif_lockdown = false)"
    ArmedLockdown --> LockdownHold: "EngineDisconnected (crash or EOF)"
    ArmedLockdown --> CaptivePortalBypass: "AdminCaptivePortalBypass (1..=300 s)"
    ArmedLockdown --> Disarmed: "DisarmPf or AdminDisarmLockdown"
    LockdownHold --> ArmedLockdown: "EngineConnected + UtunOpened + ArmPf"
    LockdownHold --> CaptivePortalBypass: "AdminCaptivePortalBypass (1..=300 s)"
    LockdownHold --> Disarmed: "DisarmPf or AdminDisarmLockdown"
    ArmedFailOpen --> Disarmed: "DisarmPf, EngineDisconnected, or AdminDisarmLockdown"
    CaptivePortalBypass --> ArmedLockdown: "Tick expiry (engine + utun active)"
    CaptivePortalBypass --> LockdownHold: "Tick expiry (engine disconnected)"
    CaptivePortalBypass --> Disarmed: "DisarmPf or AdminDisarmLockdown"
```

When `velumd` exits unexpectedly under `ArmedLockdown`, `velum-helper` transitions immediately to `LockdownHold`, removes rule 2 (`<utunN>`), closes its retained `utun` fd copy, flushes established IPv4 and IPv6 `pf` states (`pfctl -k 0.0.0.0/0` and `pfctl -k ::/0`), and keeps `lo0` `RTF_REJECT` routes in place until `velumd` respawns and re-arms or an administrator explicitly disarms lockdown. On host reboot, `velum-helper` reads `/var/db/velum/lockdown-state.json` and enters `LockdownHold` before `velumd` connects whenever `desired_lockdown` is `true`.

Administrators can always recover networking even when `velumd` is stopped by running `velumctl lockdown off`, which falls back directly to `/var/run/velum/helper-admin.sock` (`EmergencyDisarmLockdown`), removes Velum routes, unpublishes temporary DNS keys, flushes `com.velum`, and releases the `pfctl -E` token. For hotel or airport captive portals, `velumctl captive-bypass --seconds 120` temporarily suspends rule 7 for `1..=300` seconds while keeping rule 5 port `53`/`853` guards active, then automatically rearms `ArmedLockdown` (or `LockdownHold` if `velumd` is disconnected) when the timer expires.

## velumctl CLI reference

`velumctl` talks to `velumd` over Unix domain socket RPC and falls back to `velum-helper`'s admin socket for emergency lockdown status, disarm, and captive-portal bypass.

### Global flags

| Flag | Default | Description |
|---|---|---|
| `--socket <PATH>` | `/var/run/velum/daemon/velumd.sock` | Unix domain socket path for `velumd` control RPC. |
| `--helper-admin-socket <PATH>` | `/var/run/velum/helper-admin.sock` | Unix domain socket path for emergency `velum-helper` admin verbs. |
| `--json` | `false` | Emits structured JSON output (and structured `{"error":{"message":...}}` objects on failure) instead of human-readable text. |

### Subcommands

| Subcommand | Arguments and flags | Description |
|---|---|---|
| `status` | none | Displays daemon version, uptime, active profile, throughput, active flows, DNS RTT, and lockdown status. |
| `doctor` | none | Runs a one-command health check across daemon connectivity, `velum-helper` lockdown state, two-tier DNS, policy groups, and cached resources (with offline `velum-helper` fallback). |
| `check` | `<profile>` | Parses, compiles, and validates a `.conf` profile offline (including `underlying-proxy` and group DAG checks) without connecting to `velumd`. |
| `import-surge` | `<surge-conf>` `[--bauta-toml <CONFIG_PATH=FILE>]...` `[--keep-detached]` `[--out <PATH>]` `[--via-daemon <PROFILE_NAME>]` | Converts and sanitizes a Surge `.conf` (optionally preserving detached `#!include` `.dconf` fragments with `--keep-detached`) and companion `bauta.toml` files into a native Velum profile. |
| `reload` | none | Hot-reloads the active profile from disk via `ArcSwap` snapshots without dropping established connections. |
| `policies` | none | Lists all `[Proxy Group]` and `[Proxy]` cards with protocol chips and measured TCP/UDP latencies. |
| `select` | `<group>` `<member>` | Switches the active member of a `select` proxy group. |
| `test-policy` | `<policy>` `[--udp]` | Probes TCP HTTP latency (or UDP DNS latency with `--udp`) for a single policy. |
| `test-group` | `<group>` `[--udp]` | Probes TCP or UDP latency across all members of a proxy group. |
| `tg-link` | `[--config <PATH>]` `[--regenerate]` `[--cover-domain <DOMAIN>]` | Prints or regenerates local Telegram MTProto `tg://proxy` deep links (online via `velumd` or offline with `--config`). |
| `connections` | `[--active]` `[--query <TEXT>]` `[--policy <NAME>]` `[--top-hosts]` `[--limit <N>]` | Lists active and recently closed flows with rule attribution, or aggregates top hosts by total bytes with `--top-hosts`. |
| `kill-flow` | `<id>` | Terminates one active flow immediately by numeric flow ID. |
| `drain` | `<policy>` | Terminates all active flows currently routed through the specified policy or group. |
| `test-rule` | `<host>` `<port>` `[--udp]` `[--process <NAME>]` `[--in-port <PORT>]` | Dry-runs two-phase rule matching and outbound chain selection without sending user traffic. |
| `probe-dns` | `<domain>` `[--qtype <TYPE>]` | Runs a side-by-side Fake-IP, Tier-1 DoQ, and Tier-2 proxied DNS diagnostic probe (default `--qtype A`). |
| `logs` | `[--level <LEVEL>]` `[--subsystem <PREFIX>]` `[--since-seq <SEQ>]` `[--limit <N>]` | Queries the secret-redacted daemon ring buffer with optional incremental cursor tailing (`--since-seq` / `--after-seq`; `--limit` defaults to `100`; `0` returns all entries). |
| `log-level` | `[error \| warn \| info \| debug \| trace \| follow-profile]` | Queries or switches the live machine-local runtime log verbosity stored in `daemon-settings.json` without modifying `.conf`. |
| `profile` | `<list \| dir \| set-dir <PATH> \| create <NAME> \| install-url <URL> [--name <NAME>] [--activate] \| switch <NAME> \| delete <NAME> \| clean [NAME]>` | Manages `.conf` profiles, custom profile storage directories (materializing `docs/Default.conf` when an empty folder is selected), and incompatible Surge directive cleanup (`clean`). |
| `export-env` | none | Prints POSIX shell `export` lines (`https_proxy`, `http_proxy`, `all_proxy`) from the running daemon's local HTTP and SOCKS5 listeners. |
| `diagnostics` | `[--out <PATH>]` | Exports a secret-redacted diagnostics bundle as JSON to stdout or `--out`. |
| `lockdown` | `<status \| on \| off>` | Queries, arms, or disarms fail-closed `pf` `com.velum` `vif-lockdown` (`status` and `off` fall back directly to `velum-helper`). |
| `captive-bypass` | `[--seconds <1..=300>]` | Suspends `pf` rule 7 for `1..=300` seconds (default `300`) so captive-portal login pages can complete before automatic rearming. |
| `enhanced-mode` | `<status \| on \| off>` | Queries, enables, or disables Enhanced Mode (`utun` + Fake-IP + `pf` `com.velum`), persisting desired state across `launchd` restarts. |
| `system-proxy` | `<status \| on \| off>` | Queries, enables, or disables macOS system HTTP/SOCKS5 proxy settings via `velumd`. |
| `mode` | `[rule \| global \| direct]` `[--policy <NAME>]` | Queries or switches the global outbound routing mode (`rule`, `global`, or `direct`) and optional global target policy. |
| `update-resources` | `[--name <NAME>]` | Refreshes external `RULE-SET`, `DOMAIN-SET`, `policy-path` subscriptions, remote `.sgmodule` files, or GeoIP `Country.mmdb` (`--name mmdb`). |
| `module` | `<list \| show <ID> \| add <PATH\|URL> \| enable <ID> \| disable <ID> \| remove <ID> \| args <ID> [KEY=VALUE...] [--clear]>` | Manages runtime `.sgmodule` overlays, raw `.sgmodule` inspection (`show`), and `{{{arg}}}` argument overrides stored outside `default.conf` without modifying base CST rule slots. |
| `rule` | `<temp {list\|add\|remove\|clear} \| explain <HOST> <PORT> \| match <HOST> <PORT> \| stats [--reset]>` | Manages ephemeral in-memory override rules, dry-runs rule matching (`match`), explains rule evaluation with skipped near-misses (`explain`), and inspects per-rule hit counters (`stats`). |
| `config` | `<show \| diff \| set-general \| unset-general \| upsert-proxy \| remove-proxy \| upsert-group \| remove-group \| add-rule \| remove-rule \| toggle-rule \| upsert-host \| remove-host \| rollback>` | Inspects redacted compiled configuration and runtime overlays, applies surgical CST mutations with `.conf.prev` backup, or rolls back the previous generation. |
| `dns` | `<fake-ip [QUERY] [--limit <N>] \| flush>` | Searches live Fake-IP LRU pool mappings or flushes ephemeral DNS state. |
| `http-probe` | `<URL> [--policy <POLICY>] [--method HEAD\|GET]` | Runs a phase-timed TCP, TLS/ALPN, and HTTP/1.1 `HEAD` or `GET` probe through an explicit or rule-matched policy. |
| `geoip` | `<IP>` | Looks up GeoIP Country, ASN, and AS organization for an IPv4 or IPv6 literal against the active MMDB. |
| `policy` | `<avoid {list\|add <POLICY>\|remove <POLICY>\|clear} \| decisions [--group <NAME>] [--limit <N>] \| diagnose <POLICY> [--trace-url <URL>] [--stun-server <HOST:PORT>]>` | Manages runtime ephemeral `policy-avoid` overrides, inspects `smart` group site-selection audit decisions, or runs a low-volume egress IP and RFC 5780 STUN NAT diagnostic. |
| `pcap` | `<start [--max-bytes <N>] [--max-packets <N>] [--seconds <N>] \| stop \| status>` | Controls bounded zero-MITM `utun` `DLT_RAW` (linktype `101`) `.pcap` packet capture under `<state_dir>/captures/`. |
| `performance` | none | Reports daemon physical memory footprint (`phys_footprint`, RSS) and live internal table counts (flows, Fake-IP pool, DNS cache, rules, avoided policies, smart decisions, and logs). |
| `traffic-stats` | `[today \| this-month \| last-month \| reset]` | Queries persistent Surge-style traffic statistics (hourly direct/proxy breakdown plus top policies, processes, and hosts) or resets accumulated totals. |

### Common CLI workflows

```sh
# Run the one-command health check across daemon, helper, DNS, policies, and resources
velumctl doctor

# Validate a profile offline before reloading
velumctl check /path/to/velum.conf

# Dry-run rule attribution and inspect two-tier DNS resolution
velumctl test-rule api.example.com 443 --process curl
velumctl probe-dns api.example.com --qtype A

# Inspect lockdown state, allow a 120-second captive-portal login, or emergency-disarm
velumctl lockdown status
velumctl captive-bypass --seconds 120
velumctl lockdown off
```

## Velum.app macOS interface

`Velum.app` connects to `velumd` over `/var/run/velum/daemon/velumd.sock` (and `/var/run/velum/helper-admin.sock` for emergency lockdown controls) and presents four native macOS surfaces built on `swift/SharedUI` and `swift/VelumMac`:

- **Fixed-Width Archway Status Bar (`NSStatusItem` + Unified-Row Interactive `NSMenu`)**: renders theme-aware light and dark archway retina icons (`TrayIconLight` / `TrayIconDark`) with an optional bottom-right `R` / `G` / `D` outbound-mode micro-badge and a fixed-width optically centered live throughput canvas, draws every dropdown row through a single `284 pt` `VelumMenuRowView` coordinate grid (`x = 10 pt` SF Symbol checkmarks, `x = 24 pt` uniform title and `NSWorkspace` client icon axis, `14 pt` right margin, and zero `NSTextTab` layout drift), refreshes live at `1 Hz` on `RunLoop.Mode.common` while expanded (with an automatic `250 ms` initial delta sample so `Top Clients` transfer rates appear immediately on open), keeps policy submenus open during inline `Benchmark` runs and `Select` node switches, displays solid two-domain latency pills (`< 200 / 500 ms` proxy benchmark versus `< 35 / 150 ms` DoQ `Connectivity Quality`), and provides a separated 4-section `Profile` submenu (`Reload Profile`, `Restart Engine`, master `.conf` switcher, `External Resources`, and `Edit in Text Editor` / `Reveal in Finder`).
- **Categorized 2-Pane Hybrid AppKit + SwiftUI Console (`NavigationSplitView` + `Cmd+1..7` / `Cmd+K`)**: organizes seven single-purpose desktop views (at most two panes per view, with `.principal` segmented switchers and top-right `.primaryAction` creation buttons) under three sidebar groups on elevated Light/Dark card surfaces: `MONITOR` (`Activity` with takeover cards, Fritsch-Carlson monotone cubic Hermite waveform, persistent Today/Month traffic summary, and top active clients; `Traffic` combining live per-process `pcblist_n` rates with persisted `Today` 24-hour buckets, `This Month`, and `Last Month` breakdowns by policy, process, and host), `PROXY` (`Policies` with searchable/sortable group cards, progressive-disclosure CST proxy and group editors preserving redacted `policy-path` tokens, runtime `policy-avoid`, `smart` decision audit log, and Egress IP / RFC 5780 STUN diagnostics; `Rules` with `NSTableView` compiled rules, lossless `cst_index` editing, Surge-grade two-column `Fields | Text` `RuleEditorSheet` supporting all 19 Velum rule types including visual `AND`/`OR`/`NOT` clauses and `.app` bundle process selection, hit counters, ephemeral temporary rules, `Subscription-Userinfo` external resource quota bars, and a toolbar-popover Rule Simulator), and `SYSTEM` (`Profiles` with master `.conf` and indented `#!include *.dconf` file tree, line-numbered `NSTextView` syntax editor, native `NSOpenPanel` Surge Import Wizard, and 1-click `Clean Surge Items`; `Modules & Hosts` managing `.sgmodule` overlays with inline line-numbered `.sgmodule` source editing, `{{{arg}}}` parameter overrides, and `[Host]` DNS mappings; `Diagnostics` uniting `System Doctor`, toolbar-popover 3-way DNS Probe and Fake-IP cache, bounded `DLT_RAW` `.pcap` capture, and the auto-tailing `NSTableView` Logbook).
- **Standalone Velum Dashboard Window (`Cmd+D`)**: opens a dedicated `1060 x 680 pt` flow-inspection window (accessible from the menu bar `Dashboard`, the main sidebar footer `Dashboard` launcher, the `Window` menu, `Traffic`, or `Cmd+K`) pairing a client filter sidebar and 9-column `NSTableView` live request stream (with independent `Up` and `Down` live throughput columns) in a clean two-column default layout, revealing the bottom horizontal 3-column `DecisionInspectorView` drawer (4-stage waterfall, GeoIP/ASN, separate live/cumulative upload and download telemetry, and one-click rule creation) on row selection or toolbar inspector toggle.
- **Dedicated Native macOS Settings Window (`Settings` Scene, `Cmd+,`)**: opens a separate `680 x 520 pt` standard macOS toolbar-tabbed preferences window (`General`, `Listeners & Bypass`, `Virtual Interface`, `DNS & Policy`, and `Appearance`) covering all 29 `[General]` profile keys plus Launch at Login, menu bar display options, latency thresholds, GeoIP refresh, and memory footprint telemetry with instant auto-apply on toggles and pickers.

## Known limitations

- **Per-target CONNECT-UDP versus full-cone Shadowsocks UDP**: RFC 9298 `masque` and `bauta` bind one HTTP/3 `CONNECT-UDP` tunnel per destination socket address, whereas Shadowsocks UDP relay carries arbitrary destination addresses inside one server association. Peer-to-peer protocols requiring symmetric-to-full-cone NAT behavior across unsolicited remote peers should route through a UDP-capable `ss` outbound or `DIRECT`.
- **External DoH plus TLS ECH sniffing boundary**: when a client sends DNS over HTTPS directly to a hardcoded IP address (bypassing Velum's Fake-IP DNS server) and initiates TLS 1.3 with Encrypted ClientHello, SNI sniffing observes only the outer ECH cover hostname and cannot inspect the encrypted inner SNI.
- **tvOS `NEVPNProtocol.includeAllNetworks` unavailability**: Apple's tvOS `NetworkExtension` SDK does not expose `NEVPNProtocol.includeAllNetworks`, so future Milestone 4 tvOS builds use standard `NEPacketTunnelProvider` routing without system-wide `includeAllNetworks` lockdown.
- **Explicitly out of scope**: Velum does not implement MITM TLS decryption, scripting, URL or header rewriting (`URL-REGEX`, `USER-AGENT`), Snell, ShadowTLS, or external MTProto outbounds.
