<p align="center"><img src="assets/logo.png" width="96" alt="Velum"></p>

# Velum

Velum is a privilege-separated macOS proxy client written in Rust with a lossless Surge-grammar CST profile engine, userspace `utun` TCP/UDP networking, two-tier DoQ and Fake-IP DNS, fail-closed `pf` `com.velum` `vif-lockdown`, and in-process `bauta`, RFC 9298/9114 `masque`, and Shadowsocks AEAD / SS-2022 outbounds.

## Install

Download `Velum-<version>-macos-arm64.dmg` (Apple Silicon) or `Velum-<version>-macos-x86_64.dmg` (Intel), verify `SHA256SUMS` and GitHub build provenance, drag `Velum.app` to `/Applications`, and run `sudo /Applications/Velum.app/Contents/Resources/install-macos.sh install`. See [Release DMG installation and verification](operations.md#release-dmg-installation-and-verification) and [Privilege-separated macOS deployment](operations.md#privilege-separated-macos-deployment).

## This manual

- [Configuration](configuration.md): [lossless CST editing and `daemon-settings.json`](configuration.md#profile-format-and-lossless-cst-editing), [`[General]` keys](configuration.md#general-section), [`[Proxy]` transports and DAG chaining](configuration.md#proxy-section), [`[Proxy Group]` `select` and `smart` failover](configuration.md#proxy-group-section), [`[Rule]` two-phase evaluation](configuration.md#rule-section), [runtime `.sgmodule` overlays](configuration.md#runtime-sgmodule-overlays), [local Telegram MTProto inbound](configuration.md#local-telegram-mtproto-inbound), and [importing Surge profiles](configuration.md#importing-surge-profiles).
- [Operations](operations.md): [Release DMG installation and verification](operations.md#release-dmg-installation-and-verification), [privilege-separated LaunchDaemons](operations.md#privilege-separated-macos-deployment), [Enhanced Mode and `pf` `com.velum`](operations.md#enhanced-mode-and-pf-comvelum-anchor), [`HelperLockdownMachine` recovery](operations.md#helperlockdownmachine-state-transitions), and the [`velumctl` CLI reference](operations.md#velumctl-cli-reference).
- [Architecture](architecture.md): [workspace `unsafe` boundaries](architecture.md#workspace-layout), [data-plane packet flow](architecture.md#data-plane-packet-flow), [privilege separation and VIF lockdown](architecture.md#privilege-separation-and-vif-lockdown), [Apple SwiftUI shell](architecture.md#apple-swiftui-shell), and [formal verification and interoperability](architecture.md#formal-verification-and-interoperability).

## Reference

- [API documentation](https://vcarus.github.io/velum/api/): workspace rustdoc rebuilt from `main`.
- [Source repository](https://github.com/vcarus/velum): source code, issue tracker, and tracked documentation.
- [Releases](https://github.com/vcarus/velum/releases): architecture-specific macOS DMGs (`arm64` and `x86_64`) with `SHA256SUMS` and build provenance attestations.
- [Security policy](https://github.com/vcarus/velum/blob/main/SECURITY.md): private vulnerability reporting instructions.
