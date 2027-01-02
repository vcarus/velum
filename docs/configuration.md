# Velum Configuration

Velum uses Surge-grammar INI profiles parsed into a lossless Concrete Syntax Tree (CST) by `crates/config-surge`. Every profile is stored as UTF-8 text with five supported sections: `[General]`, `[Proxy]`, `[Proxy Group]`, `[Host]`, and `[Rule]`.

## Profile format and lossless CST editing

`ProfileDocument` preserves blank lines, full-line comments (`#`, `;`, `//`), inline comments, section ordering, and key ordering across edits made by `velumctl` or `Velum.app`. Programmatic updates rewrite only the targeted key or rule line so hand-maintained profiles remain diff-friendly.

On cold start when the configured profile directory contains no `.conf` files, `velumd` materializes the minimal tracked template from `docs/Default.conf` (`0600`) without injecting any unsolicited `rule-dns-server`. Profiles can split sections across detached `#!include <filename.dconf>` files inside the same profile directory; `velumd` expands `#!include` fragments dynamically in memory during validation and hot reload while keeping each `.conf` and `.dconf` file separate on disk and watching both extensions for automatic `250 ms` reload. Machine-local workstation preferences live separately in `<state_dir>/daemon-settings.json` (`0600`, atomic rename) so synced `.conf` profiles stay clean; this file stores `custom_profile_dir` (relocated via `velumctl profile set-dir <PATH>` or `Profiles` in `Velum.app`), `active_profile_name`, `auto_reload_profile` (`auto_reload` file-watcher toggle), machine-local `log_level_override` (`velumctl log-level`), and preset or custom GeoIP `Country.mmdb` refresh settings (`geoip_custom_url`, `auto_update_geoip_weekly`).

Rules can be disabled in place without deletion by prefixing the line with `#!velum-disabled `. The compiler records disabled lines with `enabled = false` while leaving their position and comments intact in the profile file.

Unsupported Surge sections such as `[MITM]`, `[Script]`, `[URL Rewrite]`, and `[Header Rewrite]` are preserved inertly in the CST if edited by hand and skipped during compilation with a non-fatal warning, while `velumctl import-surge`, GUI Surge import, and `velumctl profile clean` automatically strip all out-of-scope Surge sections, ignored `[General]` keys, unsupported proxies, dead group member references, and unsupported rules so imported profiles compile with zero warnings.

## General section

The `[General]` section configures local inbound listeners, Enhanced Mode routing, two-tier DNS, QUIC and UDP safety defaults, and latency probes.

| Key | Type | Default | Description |
|---|---|---|---|
| `http-listen` | `SocketAddr` (CSV; all unique addresses bound) | none | Local HTTP proxy listener(s) (for example `127.0.0.1:6152, 127.0.0.1:6162`). |
| `socks5-listen` | `SocketAddr` (CSV; all unique addresses bound) | none | Local SOCKS5 proxy listener(s) (for example `127.0.0.1:1080, 127.0.0.1:1089`). |
| `mtproto-listen` | `SocketAddr` | none | Local Telegram MTProto inbound listener (for example `127.0.0.1:6154`). |
| `mtproto-secret` | hex or base64url secret | none | Telegram MTProto secret (`Standard`, `dd`, or `ee` Fake-TLS); required together with `mtproto-listen`. |
| `mtproto-ipv6` | boolean | inherits `ipv6` | Optional IPv6 toggle dedicated to the local Telegram MTProto inbound. |
| `allow-wifi-access` | boolean | `false` | Permits LAN peers to connect to local inbound listeners when set to `true`. |
| `ipv6` | boolean | `false` | Enables underlay IPv6 outbound resolution and connectivity. |
| `ipv6-vif` | `always` / `auto` / `disable` (or boolean) | `false` | Assigns IPv6 Fake-IP (`fd00:198:18::/48`) and routable IPv6 prefixes (excluding `::/10`, `fe80::/10`, and `ff00::/8`) to the virtual `utun` interface (`auto` enables IPv6 VIF strictly when `ipv6 = true`). |
| `vif-lockdown` | boolean | `true` | Enables fail-closed `pf` `com.velum` lockdown under Enhanced Mode. |
| `include-all-networks` | boolean | `false` | Routes all system networks through the virtual interface. |
| `include-local-networks` | boolean | `false` | Routes RFC 1918 and link-local prefixes through `utun` and omits `pf` rule 6 LAN bypass when `true`. |
| `tun-excluded-routes` | CSV of CIDRs | empty | IPv4 and IPv6 CIDR prefixes excluded from `utun` routing. |
| `skip-proxy` | CSV of hosts/CIDRs | empty | Hostnames and CIDRs passed to macOS system proxy bypass settings. |
| `exclude-simple-hostnames` | boolean | `false` | Bypasses the system proxy for single-label hostnames without dots. |
| `hijack-dns` | CSV of addresses | empty | Additional DNS server targets hijacked by Enhanced Mode (`*:53` or specific IPs). |
| `dns-server` | CSV of IP/endpoints | empty | Plain-IP bootstrap DNS servers used before encrypted upstream resolution. |
| `encrypted-dns-server` | CSV of DoQ/DoH URLs | empty | Tier-1 domestic encrypted DNS resolvers (`quic://` or `https://`) for `DIRECT` dials, `[Host]`, `always-real-ip`, and unchained proxy bootstrap. |
| `rule-dns-server` | CSV of endpoints | empty | Tier-2 proxied resolvers used exclusively for non-`no-resolve` IP, `GEOIP`, and `IP-ASN` rule checks. |
| `always-real-ip` | CSV of domain patterns | empty | Domains exempt from Fake-IP synthesis that receive real resolved IP addresses. |
| `read-etc-hosts` | boolean | `false` | Loads local `/etc/hosts` entries into the DNS resolver when `true`. |
| `use-local-host-item-for-proxy` | boolean | `false` | Applies `[Host]` overrides to proxied targets as well as `DIRECT` targets. |
| `block-quic` | `per-policy` / `adaptive` / `all-proxy` / `always-allow` / `all` | `adaptive` | Controls UDP/443 QUIC blocking (`adaptive` blocks initial proxied QUIC and permits retries if no TCP fallback occurs within 1 second; `per-policy` defers to each proxy's `block-quic=auto\|adaptive\|on\|off`; `all-proxy`/`on` blocks proxied QUIC; `always-allow`/`off` allows QUIC; `all` blocks all QUIC including `DIRECT`). |
| `udp-policy-not-supported-behaviour` | `REJECT` / `DIRECT` | `REJECT` | Action when a UDP flow matches a policy without UDP relay support; defaults to `REJECT` and never silently falls back to `DIRECT`. |
| `loglevel` | `error` / `warn` / `info` / `notify` / `debug` / `verbose` / `trace` | `info` | Default daemon log capture verbosity when no machine-local `velumctl log-level` override is active. |
| `geoip-maxmind-url` | URL | none | Download URL for the MaxMind GeoLite2 Country MMDB database (resolved behind machine-local `geoip_custom_url` and ahead of the built-in `Country.mmdb` preset). |
| `internet-test-url` | URL | none | HTTP URL used to verify direct Internet reachability and to test the `DIRECT` policy. |
| `proxy-test-url` | URL | none | HTTP URL used by `velumctl test-policy`, `velumctl test-group`, and `smart` TCP latency probes (daemon runtime fallback `http://cp.cloudflare.com/generate_204`). |
| `proxy-test-udp` | `host:port`, `ip`, or `domain@server[:port]` | none | UDP DNS target used when probing UDP latency (`--udp`; daemon runtime fallback `1.1.1.1:53`). |
| `test-timeout` | integer seconds (`> 0`) | `5` | Timeout in seconds for policy and group latency probes. |

Security defaults are enforced by the compiler whenever keys are omitted. `vif-lockdown` defaults to `true` so Enhanced Mode starts fail-closed, and `udp-policy-not-supported-behaviour` defaults to `REJECT` so UDP traffic never leaks around a proxy that disables UDP relay.

Overlay IPv6 (`ipv6-vif`) and underlay IPv6 (`ipv6`) are decoupled. Setting `ipv6-vif = true` with `ipv6 = false` allows local applications to send IPv6 literals and Fake-IPv6 (`fd00:198:18::/48`) traffic into `utun` and carry it over an IPv4-only proxy or relay chain to an IPv6-capable exit server, whereas setting `ipv6-vif = false` installs routable-only `lo0` `RTF_REJECT` IPv6 routes (strictly excluding `::/10`, `fe80::/10` link-local, and `ff00::/8` multicast), restricts `_velum` physical sockets to `inet`, and adds `block return out quick inet6 all` in `pf` so local applications fail over immediately to IPv4 without leaking SLAAC addresses or disturbing Apple T2 `iBridge` (`en5`) NDP.

Velum recognizes nine Surge `[General]` keys that are unsupported in v1 and emits a non-fatal warning while preserving them in the CST: `http-api`, `http-api-tls`, `http-api-web-dashboard`, `wifi-assist`, `all-hybrid`, `udp-priority`, `allow-hotspot-access`, `force-http-engine-hosts`, and `show-error-page-for-reject`.

## Proxy section

Each line in `[Proxy]` maps a unique policy name to a built-in terminal policy or a typed outbound transport.

### Built-in policies

- `direct`: sends traffic directly out of the primary physical interface via `_velum`.
- `reject`: refuses the connection with a TCP reset or ICMP unreachable.
- `reject-tinygif`: responds to HTTP requests with a 1x1 transparent GIF and rejects non-HTTP flows.
- `reject-drop`: drops packets silently without sending a reset or ICMP error.

### Native bauta outbound

The `bauta` proxy type runs `volto::client::InProcessClient` inside `velumd` over HTTP/3 MASQUE (`CONNECT` and `CONNECT-UDP`) with optional obfuscation, ECH, post-quantum ML-DSA certificate pinning, and sliding-window forward error correction (FEC).

| Option | Required | Values / Bounds | Notes |
|---|---|---|---|
| `sni` | When host is an IP | hostname | TLS SNI sent during the QUIC handshake. |
| `username`, `password` | Optional pair | non-empty strings | HTTP Basic credentials; must set both or neither, and `username` cannot contain `:` (RFC 7617 Section 2). |
| `server-cert-fingerprint-sha256` | Exclusive pin | 64 hex chars or colon octets | Classical SHA-256 leaf certificate pin; mutually exclusive with `ml-dsa-cert-fingerprint-sha256`. |
| `ml-dsa-cert-fingerprint-sha256` | Exclusive pin | 64 hex chars or colon octets | Post-quantum ML-DSA SHA-256 leaf certificate pin; exactly one pin option is required on `bauta`. |
| `ml-dsa-algorithm` | Optional with ML-DSA pin | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | Restricts the verified ML-DSA signature algorithm; rejected unless `ml-dsa-cert-fingerprint-sha256` is set. |
| `ech-config` | Optional | Base64 `ECHConfigList` | Enables TLS 1.3 Encrypted ClientHello. |
| `obfuscation-key` | Required if `fec=true` | 32-byte Base64 key | Enables UDP packet obfuscation; mandatory when `fec = true`. |
| `fec` | Optional | boolean (default `false`) | Enables sliding-window forward error correction (`+14` bytes wire trailer per packet). |
| `fec-burst-mb` | Optional with `fec=true` | `1..=16` | FEC token-bucket burst limit in megabytes; rejected when `fec = false`. |
| `fec-rate-mbps` | Optional with `fec=true` | `1..=32` | FEC token-bucket refill cap in megabits per second; rejected when `fec = false`. |
| `initial-rtt-ms` | Optional | `10..=10000` | Initial QUIC RTT estimate in milliseconds. |
| `datapath` | Optional | `auto`, `network-framework`, `socket` | Direct OS UDP datapath selector (`auto` selects `socket` automatically for loopback, `192.168.128.0/17`, and non-primary bridge interfaces where Apple `Network.framework` channels are unavailable, and `network-framework` on Apple primary interfaces). |
| `ip-version` | Optional | `dual`, `v4-only`, `v6-only`, `prefer-v4`, `prefer-v6` | Address family preference when dialing the server (default `dual`). |
| `interface` | Optional | BSD interface name (for example `en0`) | Explicit egress network interface preference stored in `[Proxy]` metadata. |
| `underlying-proxy` | Optional | policy name | Routes this outbound's QUIC UDP packets through another UDP-capable proxy. |

### Standard and pinned masque outbound

The `masque` proxy type speaks standard HTTP/3 `CONNECT` and RFC 9298 `CONNECT-UDP` over `quinn` and `aws-lc-rs`. When neither `server-cert-fingerprint-sha256` nor `ml-dsa-cert-fingerprint-sha256` is configured, Velum verifies the server certificate against the platform trust store via `rustls-platform-verifier`. When a fingerprint pin is configured, `masque` uses pinned TLS verification and supports `sni`, `username`, `password`, `ml-dsa-algorithm`, `datapath` (`auto`, `network-framework`, `socket`), `ip-version`, `interface`, and `underlying-proxy`.

### Shadowsocks outbound

The `ss` proxy type implements classical AEAD and Shadowsocks-2022 TCP and UDP transports on `aws-lc-rs`, `blake3`, `md-5`, and pure-Rust `HChaCha20`.

| Cipher (`encrypt-method`) | Family | Key / Salt length | SIP023 EIH support |
|---|---|---|---|
| `aes-128-gcm` | Classical AEAD | 16 bytes | No |
| `aes-256-gcm` | Classical AEAD | 32 bytes | No |
| `chacha20-ietf-poly1305` | Classical AEAD | 32 bytes | No |
| `2022-blake3-aes-128-gcm` | Shadowsocks-2022 | 16-byte Base64 PSK | Yes |
| `2022-blake3-aes-256-gcm` | Shadowsocks-2022 | 32-byte Base64 PSK | Yes |
| `2022-blake3-chacha20-poly1305` | Shadowsocks-2022 | 32-byte Base64 PSK | No |

Supported `ss` options are `encrypt-method` (also accepted as `method` or `cipher`), `password`, `udp-relay` (default `false`; UDP flows return HTTP 403 rejection when `false`), `eih` (colon-separated Base64 identity keys for SIP023 Extensible Identity Headers, or colon-separated `iPSK:uPSK` directly inside `password` for AES-2022 ciphers), `ip-version`, `interface`, and `underlying-proxy`.

### Chaining via underlying-proxy and cumulative MTU overhead

Any `bauta`, `masque`, or `ss` proxy can specify `underlying-proxy = <policy>` to form an arbitrary directed acyclic graph (DAG). Profile validation rejects unknown targets, cycles, chaining over terminal `reject` policies, and chaining a QUIC transport (`bauta` or `masque`) over an underlying path whose `ss` hop sets `udp-relay = false`.

Velum computes cumulative per-packet UDP encapsulation overhead across every hop in a chain against the 1472-byte Ethernet IPv4 UDP ceiling (`1500 - 20 - 8`) and the 1200-byte RFC 9000 QUIC Initial minimum. A `masque` hop adds 40 bytes, a `bauta` hop adds 40 bytes without FEC or 54 bytes with `fec = true` (`40 + 14`), classical Shadowsocks adds 51 bytes (`aes-128-gcm`) or 67 bytes (`aes-256-gcm`, `chacha20-ietf-poly1305`), AES-2022 Shadowsocks adds `62 + 16 * eih_count` bytes, and `2022-blake3-chacha20-poly1305` adds 86 bytes.

```ini
[Proxy]
DIRECT = direct
REJECT = reject
relay-node = ss, 198.51.100.10, 443, encrypt-method=2022-blake3-aes-256-gcm, password=REPLACE_WITH_BASE64_PSK, udp-relay=true
edge-bauta = bauta, 203.0.113.20, 443, sni=edge.example.com, username=alice, password=REPLACE_WITH_PASSWORD, ml-dsa-cert-fingerprint-sha256=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff, ml-dsa-algorithm=ml-dsa-65, obfuscation-key=REPLACE_WITH_32B_BASE64_KEY, fec=true, fec-burst-mb=4, fec-rate-mbps=16, underlying-proxy=relay-node
backup-masque = masque, edge.example.com, 443, username=alice, password=REPLACE_WITH_PASSWORD
```

## Proxy Group section

`[Proxy Group]` supports `select` and `smart` group types. Both types accept static member names, nested group names, and the options below.

- `select`: forwards traffic to the operator-chosen member and persists the active selection across profile reloads.
- `smart`: scores members by exponentially weighted moving average (EWMA) RTT (`alpha = 0.3`) plus consecutive-failure penalties (`250 ms` per failure) and exponential failure cooldown (`5 s` base, `60 s` maximum). Incumbent hysteresis uses `tolerance` (default `100 ms`) to avoid switching on minor latency jitter. When dialing fails with `DialError::PreConnect` or `DialError::Refused` (zero target bytes delivered), `smart` automatically fails over to the next ranked member and replays buffered client early bytes. Once the target tunnel opens, any later I/O error surfaces as `DialError::PostConnect` and is never replayed so non-idempotent TCP writes are protected.

| Option | Type | Description |
|---|---|---|
| `policy-path` | URL | External subscription URL providing additional proxy definitions (repeatable; redacted in logs and `Debug` output). |
| `policy-regex-filter` | regex | Regular expression filtering imported members from `policy-path` and `include-all-proxies`. |
| `policy-priority` | semicolon-separated `pattern:factor` pairs | Multiplies `smart` effective latency scores (`0.05..=20.0`) for matching member names (for example `"HK:0.8;JP:1.2"`). |
| `include-all-proxies` | boolean (default `false`) | Includes all non-built-in `[Proxy]` entries (filtered by `policy-regex-filter` when set). |
| `include-other-group` | CSV of group names | Includes members from one or more other defined proxy groups. |
| `update-interval` | integer seconds (default `43200`) | Periodic conditional refresh interval for `policy-path` subscriptions. |
| `hidden` | boolean (default `false`) | Hides the group from the primary Menu Bar quick switcher. |
| `url` | URL | Group-specific latency probe URL overriding `[General]` `proxy-test-url`. |
| `interval` | integer seconds | Periodic background probe interval for group members. |
| `tolerance` | integer milliseconds | Hysteresis margin granted to the current sticky `smart` member before switching. |

```ini
[Proxy Group]
SMART = smart, edge-bauta, backup-masque, url=http://www.example.com/generate_204, interval=300, tolerance=80
PROXY = select, SMART, edge-bauta, backup-masque, DIRECT
```

## Host section

`[Host]` defines static DNS overrides evaluated before upstream queries. Each line maps an exact domain or wildcard pattern (`*.example.com`) to one of four target forms.

- Static IP list: `api.example.com = 192.0.2.10, 2001:db8::10` returns the configured IPv4 and IPv6 addresses directly.
- Custom DNS server: `*.corp.example.com = server:198.51.100.53` forwards matching queries to the specified upstream resolver.
- System resolver delegation: `printer.local = server:system` delegates resolution to the host system resolver.
- Hostname alias: `alias.example.com = target.example.com` resolves the alias through the target hostname.

When `use-local-host-item-for-proxy = false` (the default), `[Host]` overrides apply to `DIRECT` traffic while proxied flows transmit the original hostname to the remote proxy. Setting `read-etc-hosts = true` also imports `/etc/hosts` into the local resolver table.

## Rule section

`[Rule]` entries are evaluated top-to-bottom until the first matching rule selects a policy or group.

| Predicate | Syntax | Notes |
|---|---|---|
| `DOMAIN` | `DOMAIN,example.com,PROXY` | Exact domain match indexed in the arena byte-trie. |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.com,PROXY` | Suffix domain match indexed in the arena byte-trie. |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,cdn,PROXY` | Case-insensitive domain substring match. |
| `DOMAIN-WILDCARD` | `DOMAIN-WILDCARD,*.cdn?.example.com,PROXY` | Case-insensitive linear-time glob domain match (`*` matches 0+ characters, `?` matches 1 character). |
| `DOMAIN-SET` | `DOMAIN-SET,https://example.com/domains.txt,PROXY` | External line-delimited domain list fetched via policy-routed HTTPS and cached by ETag. |
| `IP-CIDR` | `IP-CIDR,192.0.2.0/24,DIRECT,no-resolve` | IPv4 (or IPv6) CIDR match. |
| `IP-CIDR6` | `IP-CIDR6,2001:db8::/32,DIRECT,no-resolve` | IPv6 CIDR match. |
| `GEOIP` | `GEOIP,LAN,DIRECT` | MaxMind Country MMDB lookup (`LAN` matches private/loopback/link-local ranges). |
| `IP-ASN` | `IP-ASN,64496,DIRECT,no-resolve` | MaxMind ASN lookup by numeric Autonomous System Number. |
| `PROCESS-NAME` | `PROCESS-NAME,curl,DIRECT` | Originating local process executable name (`pcblist_n` + `proc_pidpath` on macOS). |
| `DEST-PORT` | `DEST-PORT,443,PROXY` | Single port or inclusive range (`8000-8080`). |
| `SRC-IP` | `SRC-IP,127.0.0.1/32,DIRECT` | Source client IP or CIDR. |
| `IN-PORT` | `IN-PORT,6154,PROXY` | Inbound listener port (for example routing local MTProto traffic). |
| `PROTOCOL` | `PROTOCOL,UDP,PROXY` | Transport or application protocol (`TCP`, `UDP`, `HTTP`, `HTTPS`, `QUIC`, `SOCKS5`, `MTPROTO`). |
| `RULE-SET` | `RULE-SET,https://example.com/rules.list,PROXY` | External Surge rule list fetched via policy-routed HTTPS and cached by ETag. |
| `AND` | `AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),PROXY` | Matches when all nested child predicates match (max nesting depth 32). |
| `OR` | `OR,((DEST-PORT,80),(DEST-PORT,443)),PROXY` | Matches when at least one nested child predicate matches. |
| `NOT` | `NOT,((GEOIP,CN)),PROXY` | Matches when its single child predicate does not match. |
| `FINAL` | `FINAL,PROXY,dns-failed` | Catch-all fallback rule; accepts optional `dns-failed` modifier. |

Rule modifiers control DNS resolution timing:

- `no-resolve`: skips DNS resolution when evaluating `IP-CIDR`, `IP-CIDR6`, `GEOIP`, `IP-ASN`, or `RULE-SET` against an unresolved domain name.
- `pre-matching`: evaluates a domain `REJECT` rule at DNS query time inside `dns-fakeip` before any TCP or UDP flow opens.
- `dns-failed`: attached to `FINAL`, triggers the fallback policy immediately when Tier-2 DNS resolution fails.

Velum evaluates rules in two phases to prevent domestic DNS leaks. Phase 1 matches the arena byte-trie (`DOMAIN` and `DOMAIN-SUFFIX`), metadata rules (`PROCESS-NAME`, `DEST-PORT`, `SRC-IP`, `IN-PORT`, `PROTOCOL`), and `no-resolve` rules without issuing any DNS query. If Phase 1 reaches a non-`no-resolve` IP, `GEOIP`, or `IP-ASN` rule for an unresolved domain, evaluation pauses, resolves the domain over Tier-2 proxied `rule-dns-server`, and resumes Phase 2 at that exact rule index. Before any IP rule runs, IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) normalize to IPv4 and RFC 6052 NAT64 addresses (`64:ff9b::/96`) extract their embedded IPv4 address.

## Local Telegram MTProto inbound

Velum includes a native local Telegram MTProto `obfuscated2` inbound on `aws-lc-rs` so Telegram clients can route directly into Velum's rule engine (`IN-PORT`) without running a separate proxy binary. Both `mtproto-listen` and `mtproto-secret` must be set in `[General]` to activate the listener.

Three secret formats are supported in hexadecimal or URL-safe Base64:

- `Standard`: 16-byte raw key (32 hex characters).
- `dd` padded intermediate: `0xdd` prefix followed by a 16-byte key (34 hex characters).
- `ee` Fake-TLS: `0xee` prefix followed by a 16-byte key and an ASCII cover domain of 1 to 182 bytes containing at least one dot (for example `example.com`).

Generate or inspect ready-to-import `tg://proxy` deep links with `velumctl tg-link`. Passing `--regenerate` creates a fresh CSPRNG `ee` Fake-TLS secret and writes it back to the profile CST. When `allow-wifi-access = true`, `velumctl tg-link` emits both the primary loopback link and a second link bound to the host's primary LAN IP address.

```ini
[General]
mtproto-listen = 127.0.0.1:6154
mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d
```

## Runtime .sgmodule overlays

Velum applies Surge `.sgmodule` extensions as runtime overlays without mutating base `.conf` CST rule slots. Installed overlays are stored under `<profile_dir>/modules/` and indexed in `<state_dir>/modules.json` (`0600`), managed via `velumctl module <list | add | enable | disable | remove | args>` or `Modules & Hosts` in `Velum.app`.

Supported `.sgmodule` sections (`[General]`, `[Host]`, `[Rule]`, `[Proxy]`, `[Proxy Group]`) merge deterministically on top of the active profile during compilation and hot-reload via `ArcSwap`, while unsupported sections such as `[MITM]` or `[Script]` are recorded as inert warnings. Use `velumctl config diff` to inspect active `.sgmodule` and ephemeral `rule temp` overlays relative to the base profile.

## Importing Surge profiles

Existing Surge configurations that invoke `bauta` as an `external` proxy can be converted and sanitized into pure Velum configuration with `velumctl import-surge` (or via the native file-picker Surge Import Wizard in `Velum.app`). Supply one `--bauta-toml <surge-config-arg>=<local-file>` flag per companion `bauta.toml` file referenced in the Surge profile, pass `--keep-detached` to preserve `#!include *.dconf` fragments as separate sanitized files rather than inlining them, and optionally pass `--sgmodule <PATH>` (or `--surge-active-modules`) to install active Surge modules as runtime overlays (or add `--bake-modules` to inline them into the output `.conf`).

```sh
velumctl import-surge /path/to/Surge.conf \
  --bauta-toml /etc/bauta/edge.toml=/path/to/edge.toml \
  --keep-detached \
  --out /path/to/velum.conf
```

The importer translates each matching `external` `bauta` entry into a first-class `[Proxy]` `bauta` line carrying its SNI, certificate fingerprint pin, ML-DSA algorithm, ECH config, obfuscation key, FEC parameters, and Basic auth credentials, upgrades `url-test` and `fallback` groups to `smart`, and strips out-of-scope Surge sections (`[MITM]`, `[Script]`, `[URL Rewrite]`, etc.), unrecognized `[General]` keys, unsupported proxy protocols (`snell`, `trojan`, unconverted `external`), dead `[Proxy Group]` member references, and unsupported rules so the resulting `.conf` and `.dconf` files compile with zero warnings. Pass `--via-daemon <profile-name>` to submit the conversion directly to a running `velumd` instance, or run `velumctl profile clean` to scrub an already-installed profile in place (with automatic `.prev` backup).
