import Darwin
import Foundation
import XCTest
@testable import SharedUI
@testable import VelumMac
@testable import VelumPacketTunnel
#if canImport(NetworkExtension)
import NetworkExtension
#endif
#if os(macOS)
import AppKit
#endif

final class VelumAppleTests: XCTestCase {

    // MARK: - 1. Exact Rust Serde JSON Wire Compatibility

    func testControlRequestUnitAndPayloadWireFormat() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        // Unit variants must omit the "params" key completely to match Rust serde adjacent tagging.
        let unitRequests: [(ControlRequest, String)] = [
            (.ping, "ping"),
            (.getOverview, "get_overview"),
            (.listPolicies, "list_policies"),
            (.listProfiles, "list_profiles"),
            (.reloadProfile, "reload_profile"),
            (.getRawProfile, "get_raw_profile"),
            (.getCompiledProfile, "get_compiled_profile"),
            (.listExternalResources, "list_external_resources"),
            (.listModules, "list_modules"),
            (.listTempRules, "list_temp_rules"),
            (.clearTempRules, "clear_temp_rules"),
            (.configDiff, "config_diff"),
            (.rollbackProfile, "rollback_profile"),
            (.flushDns, "flush_dns"),
            (.exportDiagnosticsBundle, "export_diagnostics_bundle"),
        ]

        for (request, expectedMethod) in unitRequests {
            let data = try encoder.encode(request)
            let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(obj["method"] as? String, expectedMethod)
            XCTAssertNil(obj["params"], "Unit request \(expectedMethod) must not emit params")
            let decoded = try decoder.decode(ControlRequest.self, from: data)
            XCTAssertEqual(decoded, request)
        }

        // Struct variant with nested snake_case params.
        let selectReq = ControlRequest.selectGroupMember(group: "SMART", member: "edge-bauta")
        let selectData = try encoder.encode(selectReq)
        let selectObj = try XCTUnwrap(JSONSerialization.jsonObject(with: selectData) as? [String: Any])
        XCTAssertEqual(selectObj["method"] as? String, "select_group_member")
        let params = try XCTUnwrap(selectObj["params"] as? [String: Any])
        XCTAssertEqual(params["group"] as? String, "SMART")
        XCTAssertEqual(params["member"] as? String, "edge-bauta")
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: selectData), selectReq)

        // DryRunRule verifies PascalCase TransportProtocol inside snake_case params.
        let dryReq = ControlRequest.dryRunRule(
            host: "example.com",
            port: 443,
            protocolKind: .udp,
            processName: "curl",
            inboundPort: 6152
        )
        let dryData = try encoder.encode(dryReq)
        let dryObj = try XCTUnwrap(JSONSerialization.jsonObject(with: dryData) as? [String: Any])
        XCTAssertEqual(dryObj["method"] as? String, "dry_run_rule")
        let dryParams = try XCTUnwrap(dryObj["params"] as? [String: Any])
        XCTAssertEqual(dryParams["protocol"] as? String, "Udp")
        XCTAssertEqual(dryParams["process_name"] as? String, "curl")
        XCTAssertEqual(dryParams["inbound_port"] as? Int, 6152)
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: dryData), dryReq)

        // Module management request/response round-trip matching Rust serde wire format.
        let installReq = ControlRequest.installModule(
            id: "adblock-dns",
            content: "#!name=Adblock DNS\n[Rule]\nDOMAIN-WILDCARD,ad*.example.com,REJECT\n",
            url: "https://example.com/adblock.sgmodule",
            enabled: true
        )
        let installData = try encoder.encode(installReq)
        let installObj = try XCTUnwrap(JSONSerialization.jsonObject(with: installData) as? [String: Any])
        XCTAssertEqual(installObj["method"] as? String, "install_module")
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: installData), installReq)

        let setModReq = ControlRequest.setModuleEnabled(id: "adblock-dns", enabled: false)
        XCTAssertEqual(
            try decoder.decode(ControlRequest.self, from: try encoder.encode(setModReq)),
            setModReq
        )
        let removeModReq = ControlRequest.removeModule(id: "adblock-dns")
        XCTAssertEqual(
            try decoder.decode(ControlRequest.self, from: try encoder.encode(removeModReq)),
            removeModReq
        )

        let modView = ModuleView(
            id: "adblock-dns",
            name: "Adblock DNS",
            description: "Wildcard domain filter",
            enabled: true,
            urlRedacted: "https://example.com/[REDACTED]",
            arguments: ["mode": "strict"],
            updatedUnixSecs: 1_700_000_000,
            applied: true,
            skippedReason: nil,
            generalKeysApplied: 1,
            hostsAdded: 0,
            rulesAdded: 1,
            ignoredSections: ["MITM"]
        )
        let modListResp = ControlResponse.modules([modView])
        XCTAssertEqual(
            try decoder.decode(ControlResponse.self, from: try encoder.encode(modListResp)),
            modListResp
        )
        let modInstResp = ControlResponse.moduleInstalled(modView)
        XCTAssertEqual(
            try decoder.decode(ControlResponse.self, from: try encoder.encode(modInstResp)),
            modInstResp
        )
        XCTAssertEqual(RuleKind.domainWildcard.surgeKeyword, "DOMAIN-WILDCARD")
        XCTAssertEqual(
            try decoder.decode(RuleKind.self, from: Data(#""DomainWildcard""#.utf8)),
            .domainWildcard
        )

        // Wave 2 diagnostic, temp-rule, config-diff, fake-ip, http-probe, and reload-error round-trips.
        let wave2Requests: [ControlRequest] = [
            .addTempRule(ruleLine: "DOMAIN,temp.example.com,REJECT"),
            .removeTempRule(target: "0"),
            .explainRule(
                host: "example.com",
                port: 443,
                protocolKind: .tcp,
                processName: "curl",
                inboundPort: 1089
            ),
            .ruleStats(reset: true),
            .queryFakeIp(query: "example", limit: 50),
            .httpProbe(url: "https://example.com/", policy: "SMART", method: "HEAD"),
        ]
        for req in wave2Requests {
            let data = try encoder.encode(req)
            XCTAssertEqual(try decoder.decode(ControlRequest.self, from: data), req)
        }

        let wave2Responses: [ControlResponse] = [
            .tempRules(["DOMAIN,temp.example.com,REJECT"]),
            .ruleExplain(
                RuleExplainReport(
                    host: "example.com",
                    port: 443,
                    protocolKind: .tcp,
                    tier2DnsRan: false,
                    resolvedIps: [],
                    winningSource: "temp",
                    winningIndex: 0,
                    winningLine: 1,
                    winningSummary: "DOMAIN,example.com,REJECT",
                    winningAction: "REJECT",
                    outboundChain: ["REJECT"],
                    evalMicros: 5,
                    skipped: [
                        RuleExplainStepView(
                            index: 0,
                            source: "profile",
                            line: 4,
                            summary: "IN-PORT,1089,DIRECT",
                            reason: "skipped: IN-PORT mismatch"
                        )
                    ]
                )
            ),
            .ruleStats([
                RuleHitStatView(
                    index: 0,
                    source: "temp",
                    line: 1,
                    summary: "DOMAIN,example.com,REJECT",
                    action: "REJECT",
                    hits: 7
                )
            ]),
            .configDiff(
                ConfigDiffReport(
                    profileName: "default",
                    activeModules: ["adblock"],
                    tempRuleCount: 1,
                    overlays: [
                        ConfigDiffOverlayItem(
                            kind: "temp_rule",
                            source: "temp",
                            detail: "DOMAIN,temp.example.com,REJECT"
                        )
                    ]
                )
            ),
            .fakeIpEntries([FakeIpEntry(ip: "198.18.0.3", domain: "example.com")]),
            .dnsFlushed(clearedFakeIpEntries: 3),
            .httpProbe(
                HttpProbeReport(
                    urlRedacted: "https://example.com/[REDACTED]",
                    method: "HEAD",
                    resolvedPolicy: "SMART",
                    outboundChain: ["SMART", "edge-bauta"],
                    tcpConnectMs: 12,
                    tlsHandshakeMs: 24,
                    ttfbMs: 31,
                    totalMs: 67,
                    statusCode: 200,
                    statusLine: "HTTP/1.1 200 OK",
                    alpn: "http/1.1",
                    error: nil
                )
            ),
        ]
        for resp in wave2Responses {
            let data = try encoder.encode(resp)
            XCTAssertEqual(try decoder.decode(ControlResponse.self, from: data), resp)
        }

        var ovWithErr = Self.sampleOverview()
        ovWithErr.lastReloadError = "profile compile failed: invalid line"
        ovWithErr.outboundMode = .global
        ovWithErr.globalPolicy = "SMART"
        ovWithErr.httpListen = "127.0.0.1:6152"
        ovWithErr.socks5Listen = "127.0.0.1:6153"
        let ovDecoded = try decoder.decode(OverviewSnapshot.self, from: try encoder.encode(ovWithErr))
        XCTAssertEqual(ovDecoded.lastReloadError, "profile compile failed: invalid line")
        XCTAssertEqual(ovDecoded.outboundMode, .global)
        XCTAssertEqual(ovDecoded.globalPolicy, "SMART")
        XCTAssertEqual(ovDecoded.httpListen, "127.0.0.1:6152")
        XCTAssertEqual(ovDecoded.socks5Listen, "127.0.0.1:6153")

        // OutboundMode SetOutboundMode / OutboundModeUpdated wire format parity with Rust serde.
        for mode in OutboundMode.allCases {
            let setModeReq = ControlRequest.setOutboundMode(mode: mode, globalPolicy: "Proxy")
            let data = try encoder.encode(setModeReq)
            let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(obj["method"] as? String, "set_outbound_mode")
            let params = try XCTUnwrap(obj["params"] as? [String: Any])
            XCTAssertEqual(params["mode"] as? String, mode.rawValue)
            XCTAssertEqual(params["global_policy"] as? String, "Proxy")
            XCTAssertEqual(try decoder.decode(ControlRequest.self, from: data), setModeReq)

            let updatedResp = ControlResponse.outboundModeUpdated(mode: mode, globalPolicy: "Proxy")
            let respData = try encoder.encode(updatedResp)
            let respObj = try XCTUnwrap(JSONSerialization.jsonObject(with: respData) as? [String: Any])
            XCTAssertEqual(respObj["status"] as? String, "outbound_mode_updated")
            let respInner = try XCTUnwrap(respObj["data"] as? [String: Any])
            XCTAssertEqual(respInner["mode"] as? String, mode.rawValue)
            XCTAssertEqual(respInner["global_policy"] as? String, "Proxy")
            XCTAssertEqual(try decoder.decode(ControlResponse.self, from: respData), updatedResp)
        }

        // Decoding Rust JSON without optional outbound_mode defaults cleanly to .rule.
        let legacyOverviewJson = Data(
            #"{"daemon_version":"0.1.0","uptime_secs":1,"active_profile":"default","system_proxy_enabled":false,"enhanced_mode_enabled":false,"lockdown_state":{"state":"disarmed"},"upload_bps":0,"download_bps":0,"sparkline_up_bps":[],"sparkline_down_bps":[],"active_tcp_flows":0,"active_udp_flows":0,"traffic_totals":{"direct_tx":0,"direct_rx":0,"proxy_tx":0,"proxy_rx":0,"rejected_flows":0,"tcp_tx":0,"tcp_rx":0,"udp_tx":0,"udp_rx":0,"dns_queries":0},"pf_anchor_active":false}"#
                .utf8
        )
        let legacyOverview = try decoder.decode(OverviewSnapshot.self, from: legacyOverviewJson)
        XCTAssertEqual(legacyOverview.outboundMode, .rule)
        XCTAssertNil(legacyOverview.globalPolicy)
        XCTAssertNil(legacyOverview.httpListen)
        XCTAssertNil(legacyOverview.socks5Listen)

        // All five Surge 6.13.1 BlockQuicMode cases round-trip cleanly.
        for mode in BlockQuicMode.allCases {
            let encoded = try encoder.encode(mode)
            XCTAssertEqual(try decoder.decode(BlockQuicMode.self, from: encoded), mode)
        }
        XCTAssertEqual(BlockQuicMode.adaptive.surgeValue, "adaptive")
        XCTAssertEqual(BlockQuicMode.perPolicy.surgeValue, "per-policy")
        XCTAssertEqual(BlockQuicMode.on.surgeValue, "all-proxy")
        XCTAssertEqual(BlockQuicMode.off.surgeValue, "always-allow")
    }

    func testControlResponseAndRustEnumWireCompatibility() throws {
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()

        // Unit Ok response must omit "data".
        let okData = try encoder.encode(ControlResponse.ok)
        let okObj = try XCTUnwrap(JSONSerialization.jsonObject(with: okData) as? [String: Any])
        XCTAssertEqual(okObj["status"] as? String, "ok")
        XCTAssertNil(okObj["data"])
        XCTAssertEqual(
            try decoder.decode(ControlResponse.self, from: Data(#"{"status":"ok"}"#.utf8)),
            .ok
        )

        // Pong response decodes Rust's {"status":"pong","data":{"daemon_version":"0.1.0"}}.
        let pongJson = Data(#"{"status":"pong","data":{"daemon_version":"0.1.0-test"}}"#.utf8)
        XCTAssertEqual(
            try decoder.decode(ControlResponse.self, from: pongJson),
            .pong(daemonVersion: "0.1.0-test")
        )

        // InboundSource exact Rust serde: "Tun", "Http", "Socks5", and {"MtProto":{"dc":2}}.
        XCTAssertEqual(try decoder.decode(InboundSource.self, from: Data(#""Tun""#.utf8)), .tun)
        XCTAssertEqual(try decoder.decode(InboundSource.self, from: Data(#""Http""#.utf8)), .http)
        XCTAssertEqual(
            try decoder.decode(InboundSource.self, from: Data(#""Socks5""#.utf8)),
            .socks5
        )
        let mtJson = Data(#"{"MtProto":{"dc":2}}"#.utf8)
        let decodedMt = try decoder.decode(InboundSource.self, from: mtJson)
        XCTAssertEqual(decodedMt, .mtProto(dc: 2))
        let reEncodedMt = try encoder.encode(decodedMt)
        let mtObj = try XCTUnwrap(JSONSerialization.jsonObject(with: reEncodedMt) as? [String: Any])
        let innerMt = try XCTUnwrap(mtObj["MtProto"] as? [String: Any])
        XCTAssertEqual(innerMt["dc"] as? Int, 2)

        // LockdownState internally tagged with "state".
        let bypassJson = Data(#"{"state":"captive_portal_bypass","remaining_secs":180}"#.utf8)
        XCTAssertEqual(
            try decoder.decode(LockdownState.self, from: bypassJson),
            .captivePortalBypass(remainingSecs: 180)
        )
        XCTAssertEqual(
            try decoder.decode(LockdownState.self, from: Data(#"{"state":"lockdown_hold"}"#.utf8)),
            .lockdownHold
        )

        // RuleExpr and HostValue exact Rust external tagging.
        let ruleJson = Data(
            #"{"And":[{"Leaf":{"kind":"DomainSuffix","pattern":"example.com","options":{"no_resolve":false,"pre_matching":false,"dns_failed":false}}},{"Not":{"Leaf":{"kind":"GeoIp","pattern":"US","options":{"no_resolve":true,"pre_matching":false,"dns_failed":false}}}}]}"#
                .utf8
        )
        let ruleExpr = try decoder.decode(RuleExpr.self, from: ruleJson)
        XCTAssertEqual(
            try decoder.decode(RuleExpr.self, from: try encoder.encode(ruleExpr)),
            ruleExpr
        )
        XCTAssertTrue(ruleExpr.surgeText.contains("DOMAIN-SUFFIX,example.com"))

        XCTAssertEqual(try decoder.decode(HostValue.self, from: Data(#""System""#.utf8)), .system)
        XCTAssertEqual(
            try decoder.decode(HostValue.self, from: Data(#"{"Ips":["127.0.0.1"]}"#.utf8)),
            .ips(["127.0.0.1"])
        )
        XCTAssertEqual(
            try decoder.decode(HostValue.self, from: Data(#"{"DnsServer":"127.0.0.1"}"#.utf8)),
            .dnsServer("127.0.0.1")
        )
    }

    func testAllSixteenConfigMutationsAndHelperAdminWireFormat() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let mutations: [ConfigMutation] = [
            .setGeneralKey(key: "http-listen", value: "127.0.0.1:6152"),
            .removeGeneralKey(key: "socks5-listen"),
            .upsertProxy(name: "edge-bauta", specRhs: "bauta, 192.0.2.10, 443"),
            .removeProxy(name: "old-proxy"),
            .reorderProxies(orderedNames: ["edge-bauta", "relay-node"]),
            .upsertProxyGroup(name: "SMART", specRhs: "smart, edge-bauta, relay-node"),
            .removeProxyGroup(name: "OLD"),
            .setProxyGroupMembers(group: "SMART", members: ["relay-node", "edge-bauta"]),
            .reorderProxyGroups(orderedNames: ["SMART"]),
            .insertRule(index: 0, ruleLine: "DOMAIN,example.com,SMART"),
            .updateRule(index: 0, ruleLine: "DOMAIN-SUFFIX,example.com,DIRECT"),
            .removeRule(index: 1),
            .setRuleEnabled(index: 0, enabled: false),
            .reorderRules(permutation: [1, 0]),
            .upsertHost(host: "local.example.com", value: "127.0.0.1"),
            .removeHost(host: "local.example.com"),
        ]

        for mutation in mutations {
            let encoded = try encoder.encode(mutation)
            let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
            XCTAssertNotNil(obj["op"] as? String)
            let roundTripped = try decoder.decode(ConfigMutation.self, from: encoded)
            XCTAssertEqual(roundTripped, mutation)
        }

        // AdminHelperRequest & AdminHelperResponse exact Rust tags.
        let disarmData = try encoder.encode(AdminHelperRequest.emergencyDisarmLockdown)
        let disarmObj = try XCTUnwrap(JSONSerialization.jsonObject(with: disarmData) as? [String: Any])
        XCTAssertEqual(disarmObj["verb"] as? String, "emergency_disarm_lockdown")

        let bypassData = try encoder.encode(AdminHelperRequest.captivePortalBypass(durationSecs: 180))
        let bypassObj = try XCTUnwrap(JSONSerialization.jsonObject(with: bypassData) as? [String: Any])
        XCTAssertEqual(bypassObj["verb"] as? String, "captive_portal_bypass")
        XCTAssertEqual(bypassObj["duration_secs"] as? Int, 180)

        let helperStatusJson = Data(
            #"{"status":"status","mode":{"state":"armed_lockdown","utun_name":"utun4"},"pf_anchor_loaded":true,"engine_connected":true}"#
                .utf8
        )
        let decodedHelper = try decoder.decode(AdminHelperResponse.self, from: helperStatusJson)
        XCTAssertEqual(
            decodedHelper,
            .status(
                mode: .armedLockdown(utunName: "utun4"),
                pfAnchorLoaded: true,
                engineConnected: true
            )
        )
    }

    // MARK: - 2. Real POSIX AF_UNIX Length-Prefixed Socket Round-Trip

    func testRealPosixUnixSocketControlAndHelperRoundTrip() async throws {
        // Keep paths short (< 90 bytes) to respect Darwin sockaddr_un sun_path bounds.
        let controlSockPath = "/tmp/velum-swift-ctl-\(shortId()).sock"
        let helperSockPath = "/tmp/velum-swift-hlp-\(shortId()).sock"

        let controlServer = try PosixTestUnixServer(socketPath: controlSockPath) { reqData in
            let req = try JSONDecoder().decode(ControlRequest.self, from: reqData)
            let resp: ControlResponse
            switch req {
            case .ping:
                resp = .pong(daemonVersion: "0.3.0-swift-test")
            case .getOverview:
                resp = .overview(Self.sampleOverview())
            case let .setOutboundMode(mode, globalPolicy):
                resp = .outboundModeUpdated(mode: mode, globalPolicy: globalPolicy ?? "SMART")
            case .selectGroupMember:
                resp = .ok
            case let .dryRunRule(host, _, _, _, _):
                resp = .dryRunRule(
                    DryRunRuleResult(
                        action: "SMART",
                        ruleSummary: "DOMAIN,\(host),SMART",
                        ruleIndex: 0,
                        ruleLine: 12,
                        evalMicros: 9,
                        resolvedIp: "192.0.2.10",
                        outboundChain: ["SMART", "edge-bauta", "relay-node"]
                    )
                )
            default:
                resp = .error(code: .invalidRequest, message: "unsupported test request")
            }
            return try JSONEncoder().encode(resp)
        }
        defer { controlServer.stop() }
        controlServer.start(maxConnections: 6)

        let controlClient = VelumControlClient(socketPath: controlSockPath, timeoutSeconds: 5.0)
        let version = try await controlClient.ping()
        XCTAssertEqual(version, "0.3.0-swift-test")

        let overview = try await controlClient.getOverview()
        XCTAssertEqual(overview.activeProfile, "default")
        XCTAssertEqual(overview.lockdownState, .armedLockdown)
        XCTAssertTrue(overview.pfAnchorActive)

        let modeUpdated = try await controlClient.setOutboundMode(mode: .global, globalPolicy: "SMART")
        XCTAssertEqual(modeUpdated.mode, .global)
        XCTAssertEqual(modeUpdated.globalPolicy, "SMART")

        try await controlClient.selectGroupMember(group: "SMART", member: "edge-bauta")

        let dryRun = try await controlClient.dryRunRule(
            host: "example.com",
            port: 443,
            protocolKind: .tcp,
            processName: "curl",
            inboundPort: 6152
        )
        XCTAssertEqual(dryRun.action, "SMART")
        XCTAssertEqual(dryRun.outboundChain, ["SMART", "edge-bauta", "relay-node"])

        do {
            _ = try await controlClient.listProfiles()
            XCTFail("Expected remoteControlError for unhandled verb")
        } catch let err as VelumTransportError {
            XCTAssertEqual(
                err,
                .remoteControlError(code: .invalidRequest, message: "unsupported test request")
            )
        }

        // Helper admin socket round-trip test.
        let helperServer = try PosixTestUnixServer(socketPath: helperSockPath) { reqData in
            let req = try JSONDecoder().decode(AdminHelperRequest.self, from: reqData)
            let resp: AdminHelperResponse
            switch req {
            case .getStatus:
                resp = .status(mode: .lockdownHold, pfAnchorLoaded: true, engineConnected: false)
            case .emergencyDisarmLockdown:
                resp = .ok(mode: .disarmed)
            case let .captivePortalBypass(durationSecs):
                resp = .ok(mode: .captivePortalBypass(remainingSecs: UInt64(durationSecs)))
            }
            return try JSONEncoder().encode(resp)
        }
        defer { helperServer.stop() }
        helperServer.start(maxConnections: 3)

        let helperClient = VelumHelperAdminClient(socketPath: helperSockPath, timeoutSeconds: 5.0)
        let status = try await helperClient.getStatus()
        XCTAssertEqual(status.mode, .lockdownHold)
        XCTAssertTrue(status.pfAnchorLoaded)
        XCTAssertFalse(status.engineConnected)

        let bypassMode = try await helperClient.captivePortalBypass(durationSecs: 180)
        XCTAssertEqual(bypassMode, .captivePortalBypass(remainingSecs: 180))

        let disarmedMode = try await helperClient.emergencyDisarmLockdown()
        XCTAssertEqual(disarmedMode, .disarmed)

        // Client-side validation rejects out-of-range bypass durations before touching the socket.
        do {
            _ = try await helperClient.captivePortalBypass(durationSecs: 0)
            XCTFail("Expected invalidParameter for 0s bypass")
        } catch let err as VelumTransportError {
            if case .invalidParameter = err {
                // Expected.
            } else {
                XCTFail("Unexpected error: \(err)")
            }
        }
    }

    // MARK: - 3. @MainActor VelumStore Emergency Helper Fallback & CST Lifecycle

    @MainActor
    func testVelumStoreOfflineHelperFallbackForLockdownHoldAndBypass() async {
        let failingControl = MockControlTransport(failWithOffline: true)
        let mockHelper = MockHelperAdminTransport(initialMode: .lockdownHold)
        let store = VelumStore(controlTransport: failingControl, helperTransport: mockHelper)

        // 1. Daemon unreachable: store queries helper-admin.sock and surfaces LockdownHold.
        await store.refreshOverview()
        XCTAssertFalse(store.daemonReachable)
        XCTAssertEqual(store.helperFallbackMode, .lockdownHold)
        XCTAssertEqual(store.effectiveLockdownState, .lockdownHold)
        XCTAssertTrue(store.isInLockdownHold)

        // 2. Captive bypass falls back to helper-admin.sock when velumd is offline.
        await store.triggerCaptiveBypass(durationSecs: 240)
        XCTAssertEqual(store.helperFallbackMode, .captivePortalBypass(remainingSecs: 240))
        XCTAssertEqual(store.effectiveLockdownState, .captivePortalBypass(remainingSecs: 240))

        // 3. Disarming lockdown calls emergency_disarm_lockdown directly on helper-admin.sock.
        await store.setLockdown(false)
        XCTAssertEqual(store.helperFallbackMode, .disarmed)
        XCTAssertEqual(store.effectiveLockdownState, .disarmed)
        XCTAssertFalse(store.isInLockdownHold)
        let recordedHelperCalls = await mockHelper.recordedRequests()
        XCTAssertEqual(
            recordedHelperCalls,
            [.getStatus, .captivePortalBypass(durationSecs: 240), .emergencyDisarmLockdown]
        )
    }

    @MainActor
    func testVelumStoreCstMutationsRawDirtyStateAndLogCursorProgression() async {
        let mockControl = MockControlTransport(failWithOffline: false)
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        // Load initial configuration and verify raw profile clean state.
        await store.loadConfiguration()
        XCTAssertEqual(store.rawProfileName, "default")
        XCTAssertFalse(store.rawProfileDirty)
        XCTAssertEqual(store.compiledProfile?.general.httpListen, "127.0.0.1:6152")

        // Apply a CST mutation and verify compiledProfile + raw text sync cleanly.
        let ok = await store.applyMutations([
            .setGeneralKey(key: "http-listen", value: "127.0.0.1:7890")
        ])
        XCTAssertTrue(ok)
        XCTAssertEqual(store.compiledProfile?.general.httpListen, "127.0.0.1:7890")
        XCTAssertFalse(store.rawProfileDirty)

        // Edit raw profile text -> marks dirty, saveRawProfile clears dirty flag.
        store.updateRawProfileDraft("[General]\nhttp-listen = 127.0.0.1:8888\n")
        XCTAssertTrue(store.rawProfileDirty)
        let saved = await store.saveRawProfile()
        XCTAssertTrue(saved)
        XCTAssertFalse(store.rawProfileDirty)

        // Switching OutboundMode updates store.activeOutboundMode and shellExportCommand.
        await store.setOutboundMode(.global, globalPolicy: "Proxy")
        XCTAssertEqual(store.activeOutboundMode, .global)
        XCTAssertEqual(store.activeGlobalPolicy, "Proxy")
        XCTAssertTrue(store.shellExportCommand.contains("http_proxy=http://127.0.0.1:7890"))
        XCTAssertTrue(store.shellExportCommand.contains("all_proxy=socks5://127.0.0.1:6153"))
        await store.setOutboundMode(.direct)
        XCTAssertEqual(store.activeOutboundMode, .direct)
        XCTAssertEqual(store.activeGlobalPolicy, "Proxy")

        // Incremental log tailing advances after_seq without duplicating entries.
        await store.refreshLogs(reset: true, limit: 100)
        XCTAssertEqual(store.logs.map(\.seq), [1, 2])
        await mockControl.appendLog(
            LogEntry(
                seq: 3,
                timestampUnixMs: 1_700_000_003_000,
                level: .warn,
                subsystem: "dns",
                message: "tier2 retry succeeded"
            )
        )
        await store.refreshLogs(reset: false, limit: 100)
        XCTAssertEqual(store.logs.map(\.seq), [1, 2, 3])
        let lastAfterSeq = await mockControl.lastLogAfterSeq()
        XCTAssertEqual(lastAfterSeq, 2)
    }

    // MARK: - 3b. Wave 4 Audit Regression Tests

    @MainActor
    func testSwitchProfileUsesCompiledProfileAndReplacesDirtyRawDraft() async throws {
        // Real POSIX socket check for VelumControlClient.switchProfile returning CompiledProfile.
        let sockPath = "/tmp/velum-swift-sw-\(shortId()).sock"
        let server = try PosixTestUnixServer(socketPath: sockPath) { reqData in
            let req = try JSONDecoder().decode(ControlRequest.self, from: reqData)
            if case let .switchProfile(name) = req {
                let port = name == "profile-b" ? "127.0.0.1:7002" : "127.0.0.1:6152"
                let view = ProfileView(general: GeneralView(httpListen: port))
                return try JSONEncoder().encode(ControlResponse.compiledProfile(view))
            }
            return try JSONEncoder().encode(
                ControlResponse.error(code: .invalidRequest, message: "unexpected")
            )
        }
        defer { server.stop() }
        server.start(maxConnections: 1)

        let client = VelumControlClient(socketPath: sockPath)
        XCTAssertEqual(client.timeoutSeconds, 35.0)
        let switchedView = try await client.switchProfile(name: "profile-b")
        XCTAssertEqual(switchedView.general.httpListen, "127.0.0.1:7002")

        // Store-level test: dirty draft on Profile A must be discarded and replaced by Profile B.
        let mockControl = MockControlTransport(failWithOffline: false)
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        await store.loadConfiguration()
        XCTAssertEqual(store.rawProfileName, "default")
        store.updateRawProfileDraft("[General]\n# unsaved draft for Profile A\n")
        XCTAssertTrue(store.rawProfileDirty)

        await store.switchProfile(name: "profile-b")
        XCTAssertNil(store.lastError)
        XCTAssertFalse(store.rawProfileDirty)
        XCTAssertEqual(store.rawProfileName, "profile-b")
        XCTAssertEqual(store.rawProfileText, "[General]\nhttp-listen = 127.0.0.1:7002\n")
        XCTAssertEqual(store.compiledProfile?.general.httpListen, "127.0.0.1:7002")

        // Failed switch must leave dirty draft untouched and record lastError.
        store.updateRawProfileDraft("[General]\n# dirty B draft\n")
        await store.switchProfile(name: "missing-profile")
        XCTAssertNotNil(store.lastError)
        XCTAssertTrue(store.rawProfileDirty)
        XCTAssertEqual(store.rawProfileText, "[General]\n# dirty B draft\n")
    }

    @MainActor
    func testRuleCstIndexSynchronizationAcrossInertUnsupportedRules() async throws {
        // Verify backward-compatible decoding when cst_index / total_cst_rules are omitted.
        let legacyRuleJson = Data(
            #"{"line":5,"enabled":true,"expr":{"Leaf":{"kind":"Domain","pattern":"example.com","options":{"no_resolve":false,"pre_matching":false,"dns_failed":false}}},"policy":"DIRECT","options":{"no_resolve":false,"pre_matching":false,"dns_failed":false}}"#
                .utf8
        )
        let legacyRule = try JSONDecoder().decode(ParsedRuleLine.self, from: legacyRuleJson)
        XCTAssertEqual(legacyRule.cstIndex, 0)
        XCTAssertFalse(legacyRule.isModuleRule)

        // [C1] Decode Rust-shaped JSON containing a runtime `.sgmodule` rule (`cst_index:
        // 4294967295`, `source_module: "always-real-ip"`) without Int overflow or ID collision,
        // and verify `ImportReport.notes` decoding.
        let moduleRuleJson = Data(
            #"{"line":5,"cst_index":4294967295,"enabled":true,"expr":{"Leaf":{"kind":"Domain","pattern":"mod.example.com","options":{"no_resolve":false,"pre_matching":false,"dns_failed":false}}},"policy":"REJECT","options":{"no_resolve":false,"pre_matching":false,"dns_failed":false},"source_module":"always-real-ip"}"#
                .utf8
        )
        let modRule = try JSONDecoder().decode(ParsedRuleLine.self, from: moduleRuleJson)
        XCTAssertEqual(modRule.cstIndex, 4_294_967_295)
        XCTAssertEqual(modRule.sourceModule, "always-real-ip")
        XCTAssertTrue(modRule.isModuleRule)
        XCTAssertNotEqual(modRule.id, legacyRule.id)

        let reportJson = Data(
            #"{"converted_proxies":[],"skipped_sections":["MITM"],"added_udp_reject_default":true,"warnings":[],"notes":["Skipped MITM section"]}"#
                .utf8
        )
        let decodedReport = try JSONDecoder().decode(ImportReport.self, from: reportJson)
        XCTAssertEqual(decodedReport.notes, ["Skipped MITM section"])

        let mockControl = MockControlTransport(failWithOffline: false)
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        // Reordering editable profile rules across a spliced read-only module rule must permute
        // only base CST slots (0..<2) without overflowing on `4_294_967_295`.
        let mixedControl = MockControlTransport(failWithOffline: false)
        let mixedStore = VelumStore(controlTransport: mixedControl, helperTransport: mockHelper)
        let mixedRules = [
            ParsedRuleLine(
                line: 10,
                cstIndex: 0,
                enabled: true,
                expr: .leaf(kind: .domain, pattern: "a.example.com", options: RuleOptions()),
                policy: "DIRECT"
            ),
            modRule,
            ParsedRuleLine(
                line: 11,
                cstIndex: 1,
                enabled: true,
                expr: .leaf(kind: .finalRule, pattern: nil, options: RuleOptions()),
                policy: "SMART"
            ),
        ]
        await mixedControl.setCustomCompiledProfile(
            ProfileView(general: GeneralView(), rules: mixedRules, totalCstRules: 2)
        )
        await mixedStore.refreshCompiledProfile()
        let cannotMoveModule = await mixedStore.reorderCompiledRule(at: 1, delta: -1)
        XCTAssertFalse(cannotMoveModule)
        let movedAcrossModule = await mixedStore.reorderCompiledRule(at: 0, delta: 1)
        XCTAssertTrue(movedAcrossModule)
        let recordedAcross = await mixedControl.recordedMutations()
        XCTAssertEqual(recordedAcross, [.reorderRules(permutation: [1, 0])])

        // Slot 1 is an inert URL-REGEX rule omitted from compiled rules; compiled slots are 0,2,3.
        let rules = [
            ParsedRuleLine(
                line: 10,
                cstIndex: 0,
                enabled: true,
                expr: .leaf(kind: .domain, pattern: "a.example.com", options: RuleOptions()),
                policy: "DIRECT"
            ),
            ParsedRuleLine(
                line: 12,
                cstIndex: 2,
                enabled: true,
                expr: .leaf(kind: .domain, pattern: "b.example.com", options: RuleOptions()),
                policy: "SMART"
            ),
            ParsedRuleLine(
                line: 13,
                cstIndex: 3,
                enabled: true,
                expr: .leaf(kind: .finalRule, pattern: nil, options: RuleOptions()),
                policy: "SMART"
            ),
        ]
        let view = ProfileView(rules: rules, totalCstRules: 4)
        let encodedView = try JSONEncoder().encode(view)
        let decodedView = try JSONDecoder().decode(ProfileView.self, from: encodedView)
        XCTAssertEqual(decodedView.totalCstRules, 4)
        XCTAssertEqual(decodedView.rules.map(\.cstIndex), [0, 2, 3])

        await mockControl.setCustomCompiledProfile(view)
        await store.refreshCompiledProfile()

        let toggled = await store.setRuleEnabled(rules[1], enabled: false)
        XCTAssertTrue(toggled)
        let removed = await store.removeRule(rules[2])
        XCTAssertTrue(removed)
        let reordered = await store.reorderCompiledRule(at: 1, delta: 1)
        XCTAssertTrue(reordered)

        let recorded = await mockControl.recordedMutations()
        XCTAssertEqual(
            recorded,
            [
                .setRuleEnabled(index: 2, enabled: false),
                .removeRule(index: 3),
                .reorderRules(permutation: [0, 1, 3, 2]),
            ]
        )
    }

    func testSurgeValueFormattingIdentifierValidationAndNestedRuleOptions() {
        // formatSurgeValue matches crates/config-surge/src/cst.rs::format_surge_value.
        XCTAssertEqual(formatSurgeValue("edge-bauta"), "edge-bauta")
        XCTAssertEqual(formatSurgeValue("192.0.2.10"), "192.0.2.10")
        XCTAssertEqual(formatSurgeValue(""), "\"\"")
        XCTAssertEqual(formatSurgeValue("my proxy"), "\"my proxy\"")
        XCTAssertEqual(formatSurgeValue("a,b=c"), "\"a,b=c\"")
        XCTAssertEqual(formatSurgeValue("https://example.com/list"), "\"https://example.com/list\"")
        XCTAssertEqual(formatSurgeValue(#"pa\"ss#1"#), #""pa\\\"ss#1""#)

        // isValidSurgeIdentifier rejects empty, '=', CR, and LF.
        XCTAssertTrue(isValidSurgeIdentifier("edge-bauta"))
        XCTAssertTrue(isValidSurgeIdentifier("US Node 01"))
        XCTAssertFalse(isValidSurgeIdentifier(""))
        XCTAssertFalse(isValidSurgeIdentifier("   "))
        XCTAssertFalse(isValidSurgeIdentifier("bad=name"))
        XCTAssertFalse(isValidSurgeIdentifier("bad\nname"))
        XCTAssertFalse(isValidSurgeIdentifier("bad\rname"))

        // Nested RuleExpr leaves keep inner options while top-level renders options once.
        let nestedExpr = RuleExpr.and([
            .leaf(kind: .domainSuffix, pattern: "example.com", options: RuleOptions()),
            .not(
                .leaf(
                    kind: .geoIp,
                    pattern: "US",
                    options: RuleOptions(noResolve: true)
                )
            ),
        ])
        XCTAssertEqual(
            nestedExpr.surgeText,
            "AND,((DOMAIN-SUFFIX,example.com),(NOT,((GEOIP,US,no-resolve))))"
        )

        let topLevel = ParsedRuleLine(
            line: 20,
            cstIndex: 0,
            enabled: true,
            expr: .leaf(
                kind: .ipCidr,
                pattern: "192.0.2.0/24",
                options: RuleOptions(noResolve: true)
            ),
            policy: "DIRECT",
            options: RuleOptions(noResolve: true)
        )
        XCTAssertEqual(topLevel.renderedRuleLine, "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve")

        // Millisecond log timestamps include fractional 3-digit seconds.
        let formatted = VelumFormatters.logTimestamp(1_700_000_001_234)
        XCTAssertTrue(formatted.hasSuffix(".234"), "Expected .234 suffix in '\(formatted)'")
    }

    func testUnixFrameSocketAlignmentFreeDecodingAndBoundaryErrors() throws {
        // Odd-offset sliced Data must decode big-endian length without trapping on alignment.
        let padded = Data([0xFF, 0x00, 0x01, 0x02, 0x03])
        let sliced = padded.dropFirst()
        XCTAssertEqual(try UnixFrameSocket.decodeFrameLength(sliced), 0x0001_0203)

        // 1. socketPathTooLong
        let overlongPath = "/tmp/" + String(repeating: "a", count: 160) + ".sock"
        XCTAssertThrowsError(
            try UnixFrameSocket.roundTrip(
                socketPath: overlongPath,
                payload: Data("{}".utf8),
                maxFrameBytes: 1024,
                timeoutSeconds: 1.0
            )
        ) { err in
            XCTAssertEqual(err as? VelumTransportError, .socketPathTooLong(overlongPath))
        }

        // 2. Outbound frameTooLarge
        let bigPayload = Data(repeating: 0x41, count: 128)
        XCTAssertThrowsError(
            try UnixFrameSocket.roundTrip(
                socketPath: "/tmp/velum-unused.sock",
                payload: bigPayload,
                maxFrameBytes: 64,
                timeoutSeconds: 1.0
            )
        ) { err in
            XCTAssertEqual(err as? VelumTransportError, .frameTooLarge(length: 128, max: 64))
        }

        // 3. Inbound frameTooLarge from peer header
        let oversizeSock = "/tmp/velum-swift-big-\(shortId()).sock"
        let oversizeServer = try RawPosixTestServer(socketPath: oversizeSock) { fd in
            let header: [UInt8] = [0x00, 0x01, 0x00, 0x00] // 65536 bytes
            _ = header.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress, 4)
            }
        }
        defer { oversizeServer.stop() }
        oversizeServer.start()

        XCTAssertThrowsError(
            try UnixFrameSocket.roundTrip(
                socketPath: oversizeSock,
                payload: Data("{}".utf8),
                maxFrameBytes: 1024,
                timeoutSeconds: 2.0
            )
        ) { err in
            XCTAssertEqual(err as? VelumTransportError, .frameTooLarge(length: 65_536, max: 1024))
        }

        // 4. unexpectedEOF when peer closes immediately without sending a header
        let eofSock = "/tmp/velum-swift-eof-\(shortId()).sock"
        let eofServer = try RawPosixTestServer(socketPath: eofSock) { _ in }
        defer { eofServer.stop() }
        eofServer.start()

        XCTAssertThrowsError(
            try UnixFrameSocket.roundTrip(
                socketPath: eofSock,
                payload: Data("{}".utf8),
                maxFrameBytes: 1024,
                timeoutSeconds: 2.0
            )
        ) { err in
            XCTAssertEqual(err as? VelumTransportError, .unexpectedEOF)
        }
    }

    @MainActor
    func testErrorIsolationGenerationFencingTimeoutReachabilityAndOfflinePfAnchor() async {
        let fencingTransport = GenerationFencingTransport()
        let mockHelper = MockHelperAdminTransport(initialMode: .lockdownHold)
        let store = VelumStore(controlTransport: fencingTransport, helperTransport: mockHelper)

        // 1. User-facing lastError survives refreshOverview() polling and clears via dismissError.
        store.lastError = "Validation error: missing pin"
        await store.refreshOverview()
        XCTAssertEqual(store.lastError, "Validation error: missing pin")
        XCTAssertNil(store.connectionError)
        XCTAssertTrue(store.daemonReachable)
        store.dismissError()
        XCTAssertNil(store.lastError)

        // 2. Non-overview read timeout (EAGAIN) does not mark daemonReachable false.
        await fencingTransport.setNextPolicyError(
            VelumTransportError.ioFailed(errno: EAGAIN, message: "Resource temporarily unavailable")
        )
        await store.refreshPolicies()
        XCTAssertTrue(store.daemonReachable)

        // Hard disconnect (EPIPE) marks daemonReachable false.
        await fencingTransport.setNextPolicyError(
            VelumTransportError.ioFailed(errno: EPIPE, message: "Broken pipe")
        )
        await store.refreshPolicies()
        XCTAssertFalse(store.daemonReachable)

        // 3. Offline emergency disarm immediately updates effectivePfAnchorActive to false.
        store.overview?.pfAnchorActive = true
        await store.emergencyDisarmViaHelper()
        XCTAssertFalse(store.effectivePfAnchorActive)

        // 4. Stale refreshOverview() started before a mutation is discarded by generation fencing.
        await fencingTransport.armDelayedOverview(activeProfile: "stale-profile")
        let staleOverviewTask = Task { await store.refreshOverview() }
        await fencingTransport.waitUntilDelayedOverviewEntered()
        await store.setSystemProxy(false)
        await fencingTransport.releaseDelayedOverview()
        await staleOverviewTask.value
        XCTAssertNotEqual(store.overview?.activeProfile, "stale-profile")

        // 5. Stale queryLogs() response is discarded after refreshLogs(reset: true).
        await fencingTransport.armDelayedLogQuery(
            entries: [
                LogEntry(
                    seq: 99,
                    timestampUnixMs: 1_700_000_099_000,
                    level: .error,
                    subsystem: "stale",
                    message: "old filter entry"
                )
            ]
        )
        let staleLogTask = Task { await store.refreshLogs(reset: false, limit: 100) }
        await fencingTransport.waitUntilDelayedLogEntered()
        await store.refreshLogs(reset: true, limit: 100)
        await fencingTransport.releaseDelayedLogQuery()
        await staleLogTask.value
        XCTAssertFalse(store.logs.contains(where: { $0.seq == 99 }))
    }

    // MARK: - 4. QRCodeGenerator & VelumPacketTunnel Configuration Builder

    func testQRCodeGeneratorProducesNonNilImage() {
        #if canImport(CoreImage)
        let link = "tg://proxy?server=127.0.0.1&port=1090&secret=00112233445566778899aabbccddeeff"
        let cgImage = QRCodeGenerator.generateCGImage(from: link, scale: 6)
        XCTAssertNotNil(cgImage)
        XCTAssertGreaterThan(cgImage?.width ?? 0, 100)
        XCTAssertGreaterThan(cgImage?.height ?? 0, 100)
        XCTAssertNil(QRCodeGenerator.generateCGImage(from: ""))
        #endif
    }

    func testPacketTunnelConfigurationBuilderAppliesFakeIpAndPlatformHardening() {
        #if canImport(NetworkExtension)
        let input = VelumTunnelSettingsInput(
            tunnelRemoteAddress: "198.18.0.1",
            ipv4Address: "198.18.0.1",
            ipv4SubnetMask: "255.254.0.0",
            ipv6Enabled: true,
            ipv6Address: "fd00:198:18::1",
            ipv6PrefixLength: 48,
            mtu: 4064,
            dnsServers: ["198.18.0.2"],
            includeAllNetworks: true,
            enforceRoutes: true
        )
        let settings = VelumTunnelConfigurationBuilder.buildNetworkSettings(from: input)
        XCTAssertEqual(settings.mtu?.intValue, 4064)
        XCTAssertEqual(settings.ipv4Settings?.addresses, ["198.18.0.1"])
        XCTAssertEqual(settings.ipv4Settings?.subnetMasks, ["255.254.0.0"])
        XCTAssertEqual(settings.ipv6Settings?.addresses, ["fd00:198:18::1"])
        XCTAssertEqual(settings.ipv6Settings?.networkPrefixLengths, [NSNumber(value: 48)])
        XCTAssertEqual(settings.dnsSettings?.servers, ["198.18.0.2"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, [""])

        let proto = NETunnelProviderProtocol()
        VelumTunnelConfigurationBuilder.applyProtocolHardening(to: proto, input: input)
        XCTAssertTrue(proto.enforceRoutes)
        #if os(iOS) || os(macOS)
        XCTAssertTrue(proto.includeAllNetworks)
        #endif
        #endif
    }

    // MARK: - Fixtures

    private func shortId() -> String {
        String(UUID().uuidString.prefix(8)).lowercased()
    }

    private static func sampleOverview() -> OverviewSnapshot {
        OverviewSnapshot(
            daemonVersion: "0.3.0-swift-test",
            uptimeSecs: 3600,
            activeProfile: "default",
            systemProxyEnabled: true,
            enhancedModeEnabled: true,
            lockdownState: .armedLockdown,
            primaryInterface: "en0",
            utunInterface: "utun4",
            utunMtu: 4064,
            uploadBps: 2048,
            downloadBps: 16384,
            sparklineUpBps: [1024, 2048],
            sparklineDownBps: [8192, 16384],
            activeTcpFlows: 4,
            activeUdpFlows: 2,
            trafficTotals: TrafficTotals(
                directTx: 100,
                directRx: 200,
                proxyTx: 300,
                proxyRx: 400,
                rejectedFlows: 1,
                tcpTx: 350,
                tcpRx: 550,
                udpTx: 50,
                udpRx: 50,
                dnsQueries: 20
            ),
            tier1DnsRttMs: 12,
            tier2DnsRttMs: 45,
            pfAnchorActive: true,
            clockSkewWarning: nil
        )
    }
}

// MARK: - In-Process POSIX AF_UNIX Test Server

private final class PosixTestUnixServer: @unchecked Sendable {
    private let socketPath: String
    private let listenFd: Int32
    private let handler: @Sendable (Data) throws -> Data
    private let queue = DispatchQueue(label: "com.velum.test.unixserver")

    init(socketPath: String, handler: @escaping @Sendable (Data) throws -> Data) throws {
        self.socketPath = socketPath
        self.handler = handler
        _ = Darwin.unlink(socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VelumTransportError.ioFailed(errno: errno, message: "socket failed")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                buf[idx] = b
            }
        }
        let addrLen = socklen_t(MemoryLayout.offset(of: \sockaddr_un.sun_path)! + bytes.count + 1)
        addr.sun_len = UInt8(clamping: addrLen)

        let bindRc: Int32 = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, addrLen)
            }
        }
        guard bindRc == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw VelumTransportError.ioFailed(errno: err, message: "bind failed")
        }
        guard Darwin.listen(fd, 8) == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw VelumTransportError.ioFailed(errno: err, message: "listen failed")
        }
        self.listenFd = fd
    }

    func start(maxConnections: Int) {
        let fd = listenFd
        let handler = handler
        queue.async {
            for _ in 0..<maxConnections {
                let clientFd = Darwin.accept(fd, nil, nil)
                if clientFd < 0 {
                    break
                }
                Self.handleClient(clientFd, handler: handler)
                _ = Darwin.close(clientFd)
            }
        }
    }

    func stop() {
        _ = Darwin.close(listenFd)
        _ = Darwin.unlink(socketPath)
    }

    private static func handleClient(_ fd: Int32, handler: @Sendable (Data) throws -> Data) {
        guard let header = readExact(fd: fd, count: 4),
              let len = try? UnixFrameSocket.decodeFrameLength(header)
        else { return }
        guard len > 0, let payload = readExact(fd: fd, count: len) else { return }
        guard let reply = try? handler(payload) else { return }
        var replyLen = UInt32(reply.count).bigEndian
        var frame = Data(capacity: 4 + reply.count)
        withUnsafeBytes(of: &replyLen) { frame.append(contentsOf: $0) }
        frame.append(reply)
        _ = writeAll(fd: fd, data: frame)
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var data = Data(count: count)
        let ok = data.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var offset = 0
            while offset < count {
                let n = Darwin.read(fd, base.advanced(by: offset), count - offset)
                if n > 0 {
                    offset += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        return ok ? data : nil
    }

    private static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var offset = 0
            while offset < data.count {
                let n = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
                if n > 0 {
                    offset += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}

// MARK: - Raw POSIX Server for Socket Framing Edge Cases

private final class RawPosixTestServer: @unchecked Sendable {
    private let socketPath: String
    private let listenFd: Int32
    private let onAccept: @Sendable (Int32) -> Void
    private let queue = DispatchQueue(label: "com.velum.test.rawserver")

    init(socketPath: String, onAccept: @escaping @Sendable (Int32) -> Void) throws {
        self.socketPath = socketPath
        self.onAccept = onAccept
        _ = Darwin.unlink(socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw VelumTransportError.ioFailed(errno: errno, message: "socket failed")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                buf[idx] = b
            }
        }
        let addrLen = socklen_t(MemoryLayout.offset(of: \sockaddr_un.sun_path)! + bytes.count + 1)
        addr.sun_len = UInt8(clamping: addrLen)

        let bindRc: Int32 = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, addrLen)
            }
        }
        guard bindRc == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw VelumTransportError.ioFailed(errno: err, message: "bind failed")
        }
        guard Darwin.listen(fd, 4) == 0 else {
            let err = errno
            _ = Darwin.close(fd)
            throw VelumTransportError.ioFailed(errno: err, message: "listen failed")
        }
        self.listenFd = fd
    }

    func start() {
        let fd = listenFd
        let callback = onAccept
        queue.async {
            let clientFd = Darwin.accept(fd, nil, nil)
            if clientFd >= 0 {
                callback(clientFd)
                _ = Darwin.close(clientFd)
            }
        }
    }

    func stop() {
        _ = Darwin.close(listenFd)
        _ = Darwin.unlink(socketPath)
    }
}

// MARK: - Deterministic Mock Transports

private actor MockControlTransport: VelumControlTransport {
    private let failWithOffline: Bool
    private var activeProfileName: String = "default"
    private var outboundMode: OutboundMode = .rule
    private var globalPolicy: String? = "SMART"
    private var httpListenByProfile: [String: String] = [
        "default": "127.0.0.1:6152",
        "profile-b": "127.0.0.1:7002",
    ]
    private var rawConfByProfile: [String: String] = [
        "default": "[General]\nhttp-listen = 127.0.0.1:6152\n",
        "profile-b": "[General]\nhttp-listen = 127.0.0.1:7002\n",
    ]
    private var customCompiledProfile: ProfileView?
    private var mutationsLog: [ConfigMutation] = []
    private var logEntries: [LogEntry] = [
        LogEntry(
            seq: 1,
            timestampUnixMs: 1_700_000_001_000,
            level: .info,
            subsystem: "engine",
            message: "velumd started"
        ),
        LogEntry(
            seq: 2,
            timestampUnixMs: 1_700_000_002_000,
            level: .info,
            subsystem: "dns",
            message: "tier1 resolver ready"
        ),
    ]
    private var recordedAfterSeq: UInt64?

    init(failWithOffline: Bool) {
        self.failWithOffline = failWithOffline
    }

    func appendLog(_ entry: LogEntry) {
        logEntries.append(entry)
    }

    func lastLogAfterSeq() -> UInt64? {
        recordedAfterSeq
    }

    func setCustomCompiledProfile(_ view: ProfileView?) {
        customCompiledProfile = view
    }

    func recordedMutations() -> [ConfigMutation] {
        mutationsLog
    }

    private func currentCompiledProfile() -> ProfileView {
        if let customCompiledProfile {
            return customCompiledProfile
        }
        let listen = httpListenByProfile[activeProfileName] ?? "127.0.0.1:6152"
        return ProfileView(general: GeneralView(httpListen: listen))
    }

    func send(_ request: ControlRequest) async throws -> ControlResponse {
        if failWithOffline {
            throw VelumTransportError.connectFailed(
                errno: ECONNREFUSED,
                path: VelumSocketPaths.defaultControlSocket,
                message: "Connection refused"
            )
        }

        switch request {
        case .getOverview:
            return .overview(
                OverviewSnapshot(
                    daemonVersion: "0.3.0-mock",
                    uptimeSecs: 60,
                    activeProfile: activeProfileName,
                    systemProxyEnabled: true,
                    enhancedModeEnabled: true,
                    lockdownState: .armedLockdown,
                    pfAnchorActive: true,
                    outboundMode: outboundMode,
                    globalPolicy: globalPolicy,
                    httpListen: httpListenByProfile[activeProfileName],
                    socks5Listen: "127.0.0.1:6153"
                )
            )
        case let .setOutboundMode(mode, target):
            outboundMode = mode
            if let target { globalPolicy = target }
            return .outboundModeUpdated(mode: outboundMode, globalPolicy: globalPolicy)
        case .listPolicies:
            return .policies(PoliciesSnapshot())
        case .listProfiles:
            return .profiles(
                ["default", "profile-b"].map { name in
                    ProfileInfo(
                        name: name,
                        active: name == activeProfileName,
                        proxyCount: 1,
                        ruleCount: 1
                    )
                }
            )
        case let .switchProfile(name):
            guard rawConfByProfile[name] != nil else {
                return .error(code: .notFound, message: "profile '\(name)' not found")
            }
            activeProfileName = name
            return .compiledProfile(currentCompiledProfile())
        case .getCompiledProfile:
            return .compiledProfile(currentCompiledProfile())
        case .getRawProfile:
            return .rawProfile(
                name: activeProfileName,
                content: rawConfByProfile[activeProfileName] ?? ""
            )
        case let .saveRawProfile(content):
            rawConfByProfile[activeProfileName] = content
            return .compiledProfile(currentCompiledProfile())
        case let .applyConfigMutations(mutations):
            mutationsLog.append(contentsOf: mutations)
            for m in mutations {
                if case let .setGeneralKey(key, value) = m, key == "http-listen" {
                    httpListenByProfile[activeProfileName] = value
                    rawConfByProfile[activeProfileName] = "[General]\nhttp-listen = \(value)\n"
                }
            }
            return .compiledProfile(currentCompiledProfile())
        case .listExternalResources:
            return .externalResources([])
        case .listModules:
            return .modules([])
        case .setModuleEnabled:
            return .ok
        case .getTelegramLinks:
            return .telegramLinks(TelegramLinksResponse())
        case let .queryLogs(_, _, afterSeq, limit):
            recordedAfterSeq = afterSeq
            let filtered = logEntries.filter { entry in
                if let afterSeq { return entry.seq > afterSeq }
                return true
            }
            return .logs(Array(filtered.prefix(limit)))
        default:
            return .ok
        }
    }
}

private actor GenerationFencingTransport: VelumControlTransport {
    private var nextPolicyError: Error?
    private var delayedOverviewProfile: String?
    private var overviewEnteredContinuation: CheckedContinuation<Void, Never>?
    private var overviewReleaseContinuation: CheckedContinuation<Void, Never>?
    private var overviewHasEntered = false

    private var delayedLogEntries: [LogEntry]?
    private var logEnteredContinuation: CheckedContinuation<Void, Never>?
    private var logReleaseContinuation: CheckedContinuation<Void, Never>?
    private var logHasEntered = false

    func setNextPolicyError(_ error: Error?) {
        nextPolicyError = error
    }

    func armDelayedOverview(activeProfile: String) {
        delayedOverviewProfile = activeProfile
        overviewHasEntered = false
    }

    func waitUntilDelayedOverviewEntered() async {
        if overviewHasEntered { return }
        await withCheckedContinuation { cont in
            overviewEnteredContinuation = cont
        }
    }

    func releaseDelayedOverview() {
        overviewReleaseContinuation?.resume()
        overviewReleaseContinuation = nil
    }

    func armDelayedLogQuery(entries: [LogEntry]) {
        delayedLogEntries = entries
        logHasEntered = false
    }

    func waitUntilDelayedLogEntered() async {
        if logHasEntered { return }
        await withCheckedContinuation { cont in
            logEnteredContinuation = cont
        }
    }

    func releaseDelayedLogQuery() {
        logReleaseContinuation?.resume()
        logReleaseContinuation = nil
    }

    func send(_ request: ControlRequest) async throws -> ControlResponse {
        switch request {
        case .getOverview:
            if let staleProfile = delayedOverviewProfile {
                delayedOverviewProfile = nil
                overviewHasEntered = true
                overviewEnteredContinuation?.resume()
                overviewEnteredContinuation = nil
                await withCheckedContinuation { cont in
                    overviewReleaseContinuation = cont
                }
                return .overview(
                    OverviewSnapshot(
                        daemonVersion: "0.3.0-fence",
                        uptimeSecs: 10,
                        activeProfile: staleProfile,
                        systemProxyEnabled: true,
                        enhancedModeEnabled: true,
                        lockdownState: .armedLockdown,
                        pfAnchorActive: true
                    )
                )
            }
            return .overview(
                OverviewSnapshot(
                    daemonVersion: "0.3.0-fence",
                    uptimeSecs: 20,
                    activeProfile: "current-profile",
                    systemProxyEnabled: false,
                    enhancedModeEnabled: true,
                    lockdownState: .armedLockdown,
                    pfAnchorActive: true
                )
            )
        case .listPolicies:
            if let err = nextPolicyError {
                nextPolicyError = nil
                throw err
            }
            return .policies(PoliciesSnapshot())
        case .queryLogs:
            if let staleEntries = delayedLogEntries {
                delayedLogEntries = nil
                logHasEntered = true
                logEnteredContinuation?.resume()
                logEnteredContinuation = nil
                await withCheckedContinuation { cont in
                    logReleaseContinuation = cont
                }
                return .logs(staleEntries)
            }
            return .logs([
                LogEntry(
                    seq: 100,
                    timestampUnixMs: 1_700_000_100_000,
                    level: .info,
                    subsystem: "fresh",
                    message: "post-reset entry"
                )
            ])
        default:
            return .ok
        }
    }
}

private actor MockHelperAdminTransport: VelumHelperAdminTransport {
    private var mode: LockdownModeState
    private var requests: [AdminHelperRequest] = []

    init(initialMode: LockdownModeState) {
        self.mode = initialMode
    }

    func recordedRequests() -> [AdminHelperRequest] {
        requests
    }

    func send(_ request: AdminHelperRequest) async throws -> AdminHelperResponse {
        requests.append(request)
        switch request {
        case .getStatus:
            return .status(mode: mode, pfAnchorLoaded: mode != .disarmed, engineConnected: false)
        case .emergencyDisarmLockdown:
            mode = .disarmed
            return .ok(mode: mode)
        case let .captivePortalBypass(durationSecs):
            mode = .captivePortalBypass(remainingSecs: UInt64(durationSecs))
            return .ok(mode: mode)
        }
    }
}

final class ProxyShareLinkAndDaemonSettingsTests: XCTestCase {
    func testParseSip002ShadowsocksShareLink() throws {
        // Base64URL("aes-256-gcm:my-secret-pass")
        let userInfo = Data("aes-256-gcm:my-secret-pass".utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let uri = "ss://\(userInfo)@edge.example.com:8388#Tokyo%20Node"
        let parsed = try ProxyShareLinkParser.parse(uri)
        XCTAssertEqual(parsed.scheme, "ss")
        XCTAssertEqual(parsed.name, "Tokyo Node")
        XCTAssertEqual(parsed.host, "edge.example.com")
        XCTAssertEqual(parsed.port, 8388)
        XCTAssertEqual(parsed.cipher, .aes256Gcm)
        XCTAssertEqual(parsed.password, "my-secret-pass")
    }

    func testParseLegacyShadowsocksShareLink() throws {
        let payload = Data("2022-blake3-aes-256-gcm:PSK123456@198.51.100.10:443".utf8)
            .base64EncodedString()
        let uri = "ss://\(payload)#Legacy%20SS2022"
        let parsed = try ProxyShareLinkParser.parse(uri)
        XCTAssertEqual(parsed.scheme, "ss")
        XCTAssertEqual(parsed.name, "Legacy SS2022")
        XCTAssertEqual(parsed.host, "198.51.100.10")
        XCTAssertEqual(parsed.port, 443)
        XCTAssertEqual(parsed.cipher, .blake3_2022Aes256Gcm)
        XCTAssertEqual(parsed.password, "PSK123456")
    }

    func testParseMasqueAndBautaShareLinks() throws {
        let bauta = try ProxyShareLinkParser.parse("bauta://alice:s3cr3t@192.0.2.5:8443#EdgeBauta")
        XCTAssertEqual(bauta.scheme, "bauta")
        XCTAssertEqual(bauta.name, "EdgeBauta")
        XCTAssertEqual(bauta.host, "192.0.2.5")
        XCTAssertEqual(bauta.port, 8443)
        XCTAssertEqual(bauta.username, "alice")
        XCTAssertEqual(bauta.password, "s3cr3t")

        let https = try ProxyShareLinkParser.parse("https://proxy.example.com:8443#CorpMasque")
        XCTAssertEqual(https.scheme, "masque")
        XCTAssertEqual(https.name, "CorpMasque")
        XCTAssertEqual(https.host, "proxy.example.com")
        XCTAssertEqual(https.port, 8443)
        XCTAssertNil(https.username)
        XCTAssertNil(https.password)
    }

    func testRejectUnsupportedShareLinkSchemesAndPlugins() {
        XCTAssertThrowsError(try ProxyShareLinkParser.parse("vmess://abc")) { err in
            XCTAssertEqual(err as? ProxyShareLinkError, .unsupportedScheme)
        }
        XCTAssertThrowsError(try ProxyShareLinkParser.parse("socks5://192.0.2.1:1080")) { err in
            XCTAssertEqual(err as? ProxyShareLinkError, .unsupportedScheme)
        }
        let userInfo = Data("aes-256-gcm:pw".utf8).base64EncodedString()
        XCTAssertThrowsError(
            try ProxyShareLinkParser.parse(
                "ss://\(userInfo)@198.51.100.1:443?plugin=obfs-local%3Bobfs%3Dhttp#Obfs"
            )
        ) { err in
            XCTAssertEqual(err as? ProxyShareLinkError, .unsupportedPlugin)
        }
    }

    func testDaemonSettingsAndProfileControlRpcRoundTrip() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let requests: [ControlRequest] = [
            .getDaemonSettings,
            .updateDaemonSettings(
                DaemonSettingsPatch(
                    profileDir: "/tmp/profiles",
                    autoReloadProfile: false,
                    logLevelOverride: .debug,
                    clearLogLevelOverride: false,
                    geoipCustomUrl: "https://example.com/Country.mmdb",
                    autoUpdateGeoipWeekly: true
                )
            ),
            .createProfile(name: "Work"),
            .deleteProfile(name: "Work"),
            .installProfileFromUrl(
                url: "https://example.com/default.conf",
                name: "Remote",
                activate: true
            ),
        ]
        for req in requests {
            let data = try encoder.encode(req)
            let decoded = try decoder.decode(ControlRequest.self, from: data)
            XCTAssertEqual(decoded, req)
        }

        let resp = ControlResponse.daemonSettings(
            DaemonSettingsView(
                profileDir: "/tmp/profiles",
                activeProfile: "Default",
                autoReloadProfile: true,
                effectiveLogLevel: .info,
                logLevelOverride: nil,
                stateDir: "/tmp/state",
                geoipDefaultUrl: "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb",
                geoipCustomUrl: nil,
                effectiveGeoipUrl: "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb",
                autoUpdateGeoipWeekly: true,
                geoipLastUpdatedUnixMs: 1_700_000_000_000,
                geoipInstalled: true
            )
        )
        let data = try encoder.encode(resp)
        let decoded = try decoder.decode(ControlResponse.self, from: data)
        XCTAssertEqual(decoded, resp)
    }
}

#if os(macOS)
final class VelumBrandAssetsTests: XCTestCase {
    private func opaqueInkLuminance(of rep: NSBitmapImageRep) -> (count: Int, meanLuminance: Double) {
        var count = 0
        var sum = 0.0
        for y in 0..<rep.pixelsHigh {
            for x in 0..<rep.pixelsWide {
                guard let color = rep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else { continue }
                if color.alphaComponent > 0.5 {
                    let lum =
                        0.2126 * Double(color.redComponent)
                        + 0.7152 * Double(color.greenComponent)
                        + 0.0722 * Double(color.blueComponent)
                    sum += lum
                    count += 1
                }
            }
        }
        return (count, count > 0 ? sum / Double(count) : 0.0)
    }

    private func renderImageToBitmap(
        _ image: NSImage,
        appearance: NSAppearance,
        scale: Int = 2
    ) throws -> NSBitmapImageRep {
        let pixelWidth = Int(image.size.width) * scale
        let pixelHeight = Int(image.size.height) * scale
        let rep = try XCTUnwrap(
            NSBitmapImageRep(
                bitmapDataPlanes: nil,
                pixelsWide: pixelWidth,
                pixelsHigh: pixelHeight,
                bitsPerSample: 8,
                samplesPerPixel: 4,
                hasAlpha: true,
                isPlanar: false,
                colorSpaceName: .calibratedRGB,
                bytesPerRow: 0,
                bitsPerPixel: 0
            )
        )
        rep.size = image.size
        let ctx = try XCTUnwrap(NSGraphicsContext(bitmapImageRep: rep))
        appearance.performAsCurrentDrawingAppearance {
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = ctx
            image.draw(
                in: NSRect(origin: .zero, size: image.size),
                from: .zero,
                operation: .sourceOver,
                fraction: 1.0
            )
            NSGraphicsContext.restoreGraphicsState()
        }
        return rep
    }

    func testEmbeddedTrayIconsHaveMultiRepMetricsAndDistinctLuminance() throws {
        let dark = VelumBrandAssets.trayDarkImage
        let light = VelumBrandAssets.trayLightImage

        for image in [dark, light] {
            XCTAssertEqual(image.size, NSSize(width: 18, height: 18))
            XCTAssertFalse(image.isTemplate)
            let bitmaps = image.representations.compactMap { $0 as? NSBitmapImageRep }
            XCTAssertEqual(bitmaps.count, 2)
            let dims = Set(bitmaps.map { "\($0.pixelsWide)x\($0.pixelsHigh)" })
            XCTAssertEqual(dims, Set(["18x18", "36x36"]))
            for rep in bitmaps {
                XCTAssertTrue(rep.hasAlpha)
                XCTAssertEqual(rep.size, NSSize(width: 18, height: 18))
            }
        }

        let dark2x = try XCTUnwrap(
            dark.representations.compactMap { $0 as? NSBitmapImageRep }.first { $0.pixelsWide == 36 }
        )
        let light2x = try XCTUnwrap(
            light.representations.compactMap { $0 as? NSBitmapImageRep }.first { $0.pixelsWide == 36 }
        )

        let darkStats = opaqueInkLuminance(of: dark2x)
        let lightStats = opaqueInkLuminance(of: light2x)
        XCTAssertGreaterThan(darkStats.count, 50)
        XCTAssertGreaterThan(lightStats.count, 50)
        XCTAssertGreaterThan(darkStats.meanLuminance, 0.85)
        XCTAssertLessThan(lightStats.meanLuminance, 0.15)
        XCTAssertGreaterThan(darkStats.meanLuminance - lightStats.meanLuminance, 0.7)
    }

    func testResolveUseDarkTrayIconMatchesDrawingAppearanceAndFallback() throws {
        let darkAppearance = try XCTUnwrap(NSAppearance(named: .darkAqua))
        let lightAppearance = try XCTUnwrap(NSAppearance(named: .aqua))

        XCTAssertTrue(
            VelumBrandAssets.resolveUseDarkTrayIcon(
                drawingAppearance: darkAppearance,
                preference: .light
            )
        )
        XCTAssertFalse(
            VelumBrandAssets.resolveUseDarkTrayIcon(
                drawingAppearance: lightAppearance,
                preference: .dark
            )
        )
        XCTAssertTrue(
            VelumBrandAssets.resolveUseDarkTrayIcon(drawingAppearance: nil, preference: .dark)
        )
        XCTAssertFalse(
            VelumBrandAssets.resolveUseDarkTrayIcon(drawingAppearance: nil, preference: .light)
        )
        XCTAssertFalse(
            VelumBrandAssets.resolveUseDarkTrayIcon(drawingAppearance: nil, preference: .auto)
        )
    }

    func testStatusBarImageRendersUnderAquaDarkAquaAndEmergencyBadges() throws {
        let darkAppearance = try XCTUnwrap(NSAppearance(named: .darkAqua))
        let lightAppearance = try XCTUnwrap(NSAppearance(named: .aqua))

        let normalImage = VelumBrandAssets.statusBarImage(
            appearanceOverride: .auto,
            lockdownHold: false,
            captiveBypass: false
        )
        XCTAssertEqual(normalImage.size, NSSize(width: 18, height: 18))
        XCTAssertFalse(normalImage.isTemplate)

        let darkRep = try renderImageToBitmap(normalImage, appearance: darkAppearance)
        let lightRep = try renderImageToBitmap(normalImage, appearance: lightAppearance)
        let darkInk = opaqueInkLuminance(of: darkRep)
        let lightInk = opaqueInkLuminance(of: lightRep)
        XCTAssertGreaterThan(darkInk.count, 50)
        XCTAssertGreaterThan(lightInk.count, 50)
        XCTAssertGreaterThan(darkInk.meanLuminance, 0.8)
        XCTAssertLessThan(lightInk.meanLuminance, 0.2)

        // LockdownHold overlays a red status dot in the bottom-right corner.
        let lockdownImage = VelumBrandAssets.statusBarImage(
            appearanceOverride: .auto,
            lockdownHold: true,
            captiveBypass: false
        )
        let lockdownRep = try renderImageToBitmap(lockdownImage, appearance: darkAppearance)
        var redBadgePixels = 0
        for y in 24..<36 {
            for x in 24..<36 {
                guard let c = lockdownRep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else {
                    continue
                }
                if c.alphaComponent > 0.8 && c.redComponent > 0.65 && c.greenComponent < 0.4 {
                    redBadgePixels += 1
                }
            }
        }
        XCTAssertGreaterThan(redBadgePixels, 15)

        // Captive bypass overlays an orange status dot in the bottom-right corner.
        let bypassImage = VelumBrandAssets.statusBarImage(
            appearanceOverride: .auto,
            lockdownHold: false,
            captiveBypass: true
        )
        let bypassRep = try renderImageToBitmap(bypassImage, appearance: lightAppearance)
        var orangeBadgePixels = 0
        for y in 24..<36 {
            for x in 24..<36 {
                guard let c = bypassRep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else {
                    continue
                }
                if c.alphaComponent > 0.8
                    && c.redComponent > 0.7
                    && c.greenComponent > 0.35
                    && c.blueComponent < 0.25
                {
                    orangeBadgePixels += 1
                }
            }
        }
        XCTAssertGreaterThan(orangeBadgePixels, 15)

        // Development checkout resolves the full-color application icon cleanly.
        let appIcon = try XCTUnwrap(VelumBrandAssets.loadApplicationIcon())
        XCTAssertGreaterThan(appIcon.size.width, 0)
        XCTAssertGreaterThan(appIcon.size.height, 0)
    }

    func testCornerModeBadgeAndFixedWidthStatusBarCanvasMetrics() throws {
        let darkAppearance = try XCTUnwrap(NSAppearance(named: .darkAqua))
        let lightAppearance = try XCTUnwrap(NSAppearance(named: .aqua))

        // Corner mode badge leaves outer 18x18 icon geometry intact while drawing high-contrast ink.
        let plain = VelumBrandAssets.statusBarImage(
            appearanceOverride: .auto,
            lockdownHold: false,
            captiveBypass: false,
            outboundModeBadge: nil
        )
        let badged = VelumBrandAssets.statusBarImage(
            appearanceOverride: .auto,
            lockdownHold: false,
            captiveBypass: false,
            outboundModeBadge: .rule
        )
        XCTAssertEqual(badged.size, NSSize(width: 18, height: 18))

        let plainRep = try renderImageToBitmap(plain, appearance: darkAppearance)
        let badgedRep = try renderImageToBitmap(badged, appearance: darkAppearance)
        var changedCornerPixels = 0
        var darkHaloPixels = 0
        for y in 18..<36 {
            for x in 18..<36 {
                let c1 = plainRep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB)
                let c2 = badgedRep.colorAt(x: x, y: y)?.usingColorSpace(.sRGB)
                if c1 != c2 {
                    changedCornerPixels += 1
                }
                if let c2, c2.alphaComponent > 0.25 {
                    let lum =
                        0.2126 * Double(c2.redComponent)
                        + 0.7152 * Double(c2.greenComponent)
                        + 0.0722 * Double(c2.blueComponent)
                    if lum < 0.5 {
                        darkHaloPixels += 1
                    }
                }
            }
        }
        XCTAssertGreaterThan(changedCornerPixels, 20)
        XCTAssertEqual(
            darkHaloPixels,
            0,
            "Dark menu bar pixel-art mode badge must use transparent knockout with zero black halo pixels"
        )

        // Fixed-width canvas stays 20x22 (icon-only) or 68x22 (speed enabled) across 0 B/s..999 MB/s
        // and with or without outboundModeBadge so neighboring menu bar icons never shift.
        for badge in [nil, OutboundMode.rule, OutboundMode.global, OutboundMode.direct] {
            let iconOnly = VelumBrandAssets.statusBarCanvasImage(
                appearanceOverride: .auto,
                lockdownHold: false,
                captiveBypass: false,
                outboundModeBadge: badge,
                showSpeed: false,
                uploadBps: 0,
                downloadBps: 0
            )
            XCTAssertEqual(iconOnly.size, NSSize(width: 20, height: 22))

            let lowSpeed = VelumBrandAssets.statusBarCanvasImage(
                appearanceOverride: .auto,
                lockdownHold: false,
                captiveBypass: false,
                outboundModeBadge: badge,
                showSpeed: true,
                uploadBps: 0,
                downloadBps: 7_168
            )
            let highSpeed = VelumBrandAssets.statusBarCanvasImage(
                appearanceOverride: .auto,
                lockdownHold: false,
                captiveBypass: false,
                outboundModeBadge: badge,
                showSpeed: true,
                uploadBps: 158_334_976,
                downloadBps: 942_669_824
            )
            XCTAssertEqual(lowSpeed.size, NSSize(width: 68, height: 22))
            XCTAssertEqual(highSpeed.size, NSSize(width: 68, height: 22))

            let rendered = try renderImageToBitmap(highSpeed, appearance: lightAppearance)
            XCTAssertGreaterThan(opaqueInkLuminance(of: rendered).count, 80)
        }

        // Enclosing .app bundle extraction resolves outer bundles cleanly.
        XCTAssertEqual(
            MacAppIconCache.enclosingAppBundlePath(
                for: "/Applications/Brave Browser.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
            ),
            "/Applications/Brave Browser.app"
        )
        XCTAssertNil(MacAppIconCache.enclosingAppBundlePath(for: "/usr/local/bin/bauta"))
    }
}
#endif

final class V008DesignSystemAndAdaptiveStoreTests: XCTestCase {
    func testTwoDomainLatencyClassifierAndLegacyProbeFailureDecoding() throws {
        // 1. Proxy Benchmark domain (< 200 ms good, 200..499 ms warn, >= 500 ms critical).
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: nil, failed: false, domain: .defaultProxy),
            .untested
        )
        XCTAssertNil(VelumLatencyClassifier.formattedText(for: .untested))
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 42, isProbing: true, domain: .defaultProxy),
            .probing
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: nil, failed: true, domain: .defaultProxy),
            .failed
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 65, inCooldown: true, domain: .defaultProxy),
            .failed
        )
        XCTAssertEqual(VelumLatencyClassifier.formattedText(for: .failed), "Failed")

        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 62, domain: .defaultProxy),
            .measured(ms: 62, tier: .good)
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 208, domain: .defaultProxy),
            .measured(ms: 208, tier: .warn)
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 540, domain: .defaultProxy),
            .measured(ms: 540, tier: .critical)
        )
        XCTAssertEqual(
            VelumLatencyClassifier.formattedText(for: .measured(ms: 12_400, tier: .critical)),
            "12 s"
        )

        // 2. Underlay Connectivity Quality domain (< 35 ms good, 35..149 ms warn, >= 150 ms critical).
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 14, domain: .connectivityQuality),
            .measured(ms: 14, tier: .good)
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 41, domain: .connectivityQuality),
            .measured(ms: 41, tier: .warn)
        )
        XCTAssertEqual(
            VelumLatencyClassifier.classify(rttMs: 165, domain: .connectivityQuality),
            .measured(ms: 165, tier: .critical)
        )

        // 3. Backward-compatible JSON decoding for GroupMemberStatus / PolicyCard without last_probe_failed.
        let legacyJson = Data(
            #"{"name":"HK01","protocol_chips":["bauta"],"tcp_rtt_ms":48,"in_cooldown":false}"#.utf8
        )
        let decodedMember = try JSONDecoder().decode(GroupMemberStatus.self, from: legacyJson)
        XCTAssertFalse(decodedMember.lastProbeFailed)
        XCTAssertEqual(decodedMember.tcpRttMs, 48)

        let failedCard = PolicyCard(name: "xmHinet", kind: "bauta", lastProbeFailed: true)
        let roundTripped = try JSONDecoder().decode(
            PolicyCard.self,
            from: try JSONEncoder().encode(failedCard)
        )
        XCTAssertTrue(roundTripped.lastProbeFailed)
    }

    func testMonotoneCubicHermiteSplineNeverOvershootsZeroOrPeak() {
        // Sharp step impulse `[100, 100, 4, 100, 100]` in screen Y coordinates (`100` = 0 B/s bottom,
        // `4` = peak top) would overshoot `y > 100` (negative throughput!) under Catmull-Rom.
        let points: [CGPoint] = [
            CGPoint(x: 0, y: 100),
            CGPoint(x: 25, y: 100),
            CGPoint(x: 50, y: 4),
            CGPoint(x: 75, y: 100),
            CGPoint(x: 100, y: 100),
        ]
        let segments = MonotoneWaveformMath.segments(for: points)
        XCTAssertEqual(segments.count, 4)

        for seg in segments {
            let minEndpointY = min(seg.p0.y, seg.p1.y)
            let maxEndpointY = max(seg.p0.y, seg.p1.y)
            for step in 0...40 {
                let t = CGFloat(step) / 40.0
                let mt = 1.0 - t
                let y =
                    mt * mt * mt * seg.p0.y
                    + 3 * mt * mt * t * seg.c1.y
                    + 3 * mt * t * t * seg.c2.y
                    + t * t * t * seg.p1.y
                XCTAssertGreaterThanOrEqual(y, minEndpointY - 1e-5)
                XCTAssertLessThanOrEqual(y, maxEndpointY + 1e-5)
            }
        }
    }

    @MainActor
    func testPerFlowAndProcessLiveRateDeltasPauseBufferingAndNavigationShortcuts() {
        let mockControl = MockControlTransport(failWithOffline: false)
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        let t0 = ContinuousClock.now
        let rowT0 = ConnectionSnapshot(
            flowId: 1,
            active: true,
            protocolKind: .tcp,
            inbound: .tun,
            processName: "bauta",
            processPath: "/usr/local/bin/bauta",
            targetHost: "edge.example.com",
            targetPort: 443,
            ruleAction: "Relay",
            ruleSummary: "FINAL,Relay",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 4,
            outboundChain: ["Relay"],
            txBytes: 1_000,
            rxBytes: 5_000
        )
        store.ingestConnectionRows([rowT0], forceApplyToTable: true, now: t0)
        XCTAssertEqual(store.flowRates[1]?.totalBps, 0)

        // Pause Requests table: live rates still update at t0 + 1s while `store.connections` stays frozen.
        store.isRequestsPaused = true
        var rowT1 = rowT0
        rowT1.txBytes = 5_096
        rowT1.rxBytes = 13_192
        let row2T1 = ConnectionSnapshot(
            flowId: 2,
            active: true,
            protocolKind: .udp,
            inbound: .tun,
            processName: "Brave Browser",
            processPath: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            targetHost: "quic.example.com",
            targetPort: 443,
            ruleAction: "Proxy",
            ruleSummary: "FINAL,Proxy",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 3,
            outboundChain: ["Proxy"],
            txBytes: 2_048,
            rxBytes: 4_096
        )
        store.ingestConnectionRows([rowT1, row2T1], forceApplyToTable: false, now: t0.advanced(by: .seconds(1)))
        XCTAssertEqual(store.connections.count, 1, "Paused table must freeze visible rows")
        XCTAssertEqual(store.flowRates[1]?.txBps, 4_096)
        XCTAssertEqual(store.flowRates[1]?.rxBps, 8_192)
        XCTAssertEqual(store.processRates["bauta"]?.totalBps, 12_288)

        // Sub-200ms burst poll (e.g. menuWillOpen right after background tick) must preserve live rates.
        store.ingestConnectionRows(
            [rowT1, row2T1],
            forceApplyToTable: false,
            now: t0.advanced(by: .milliseconds(1_050))
        )
        XCTAssertEqual(store.flowRates[1]?.txBps, 4_096)
        XCTAssertEqual(store.processRates["bauta"]?.totalBps, 12_288)

        // Unpausing flushes the buffered snapshot immediately.
        store.isRequestsPaused = false
        XCTAssertEqual(store.connections.count, 2)

        // Categorized navigation (V011) & preferences threshold clamping.
        XCTAssertEqual(DashboardSection.primarySidebarSections.count, 7)
        let nav = VelumNavigationState()
        XCTAssertEqual(nav.selectedSection, .console)
        nav.openModules()
        XCTAssertEqual(nav.selectedSection, .modulesAndHosts)
        XCTAssertEqual(nav.profilesModulesTab, .modules)
        nav.openLogs()
        XCTAssertEqual(nav.selectedSection, .dnsAndLogs)
        XCTAssertEqual(nav.dnsLogsTab, .logbook)

        let suiteName = "com.velum.tests.v008.\(UUID().uuidString)"
        let customDefaults = UserDefaults(suiteName: suiteName)!
        defer { customDefaults.removePersistentDomain(forName: suiteName) }
        let prefs = VelumPreferences(defaults: customDefaults)
        XCTAssertEqual(prefs.proxyGoodRttMs, 200)
        XCTAssertEqual(prefs.proxyWarnRttMs, 500)
        prefs.proxyGoodRttMs = 480
        XCTAssertGreaterThanOrEqual(prefs.proxyWarnRttMs, 530)
        prefs.resetLatencyThresholdsToDefaults()
        XCTAssertEqual(prefs.proxyGoodRttMs, 200)
        XCTAssertEqual(prefs.proxyWarnRttMs, 500)
    }
}

private actor MockV009ControlTransport: VelumControlTransport {
    private var avoided: Set<String> = []
    private var pcapActive: Bool = false
    private var pcapPackets: UInt64 = 0
    private var pcapBytes: UInt64 = 0
    private var pcapStopReason: String? = nil
    private var pcapPath: String? = nil

    func send(_ request: ControlRequest) async throws -> ControlResponse {
        switch request {
        case .listPolicies:
            let card = PolicyCard(
                name: "HK01",
                kind: "bauta",
                tcpRttMs: 42,
                avoided: avoided.contains("HK01")
            )
            let member = GroupMemberStatus(
                name: "HK01",
                protocolChips: ["bauta"],
                tcpRttMs: 42,
                avoided: avoided.contains("HK01")
            )
            let group = ProxyGroupCard(
                name: "Smart",
                kind: .smart,
                selected: "HK01",
                members: [member]
            )
            return .policies(PoliciesSnapshot(groups: [group], proxies: [card]))
        case let .setPolicyAvoided(policy, isAvoided):
            if isAvoided {
                avoided.insert(policy)
            } else {
                avoided.remove(policy)
            }
            return .avoidedPolicies(avoided.sorted())
        case .clearAvoidedPolicies:
            avoided.removeAll()
            return .avoidedPolicies([])
        case .listAvoidedPolicies:
            return .avoidedPolicies(avoided.sorted())
        case let .listSmartDecisions(group, _):
            let all = [
                SmartDecisionEntry(
                    timestampUnixMs: 1_750_000_001_000,
                    group: "Smart",
                    targetHost: "api.example.com",
                    previousPolicy: "JP01",
                    chosenPolicy: "HK01",
                    reason: "ewma_improved",
                    chosenEwmaMs: 38
                ),
                SmartDecisionEntry(
                    timestampUnixMs: 1_750_000_002_000,
                    group: "Media",
                    targetHost: "cdn.example.net",
                    previousPolicy: nil,
                    chosenPolicy: "SG01",
                    reason: "initial_pick",
                    chosenEwmaMs: 55
                ),
            ]
            let filtered = group.map { g in all.filter { $0.group == g } } ?? all
            return .smartDecisions(filtered)
        case let .diagnosePolicy(policy, _, _):
            return .policyDiagnostics(
                PolicyDiagnosticsReport(
                    policy: policy,
                    outboundChain: ["Smart", policy],
                    externalIp: "203.0.113.42",
                    traceColo: "HKG",
                    externalCountry: "HK",
                    externalAsn: 13335,
                    externalAsOrg: "Example Cloud",
                    httpRttMs: 64,
                    stunNatType: .fullCone,
                    stunMappedAddr: "203.0.113.42:54321",
                    stunRttMs: 31,
                    stunServer: "stun.example.net:3478"
                )
            )
        case let .lookupGeoIp(ip):
            return .geoIpLookup(
                GeoIpLookupView(
                    ip: ip,
                    country: "JP",
                    asn: 2497,
                    asOrg: "IIJ",
                    databaseLoaded: true
                )
            )
        case let .startPcapCapture(maxBytes, maxPackets, durationSecs):
            pcapActive = true
            pcapPackets = 42
            pcapBytes = 32_768
            pcapStopReason = nil
            pcapPath = "/var/tmp/velum-capture-test.pcap"
            return .pcapStatus(
                PcapCaptureStatus(
                    active: true,
                    filePath: pcapPath,
                    packetsWritten: pcapPackets,
                    bytesWritten: pcapBytes,
                    maxBytes: maxBytes ?? 8 * 1024 * 1024,
                    maxPackets: maxPackets ?? 10_000,
                    maxDurationSecs: durationSecs ?? 60,
                    startedUnixMs: 1_750_000_000_000,
                    remainingSecs: durationSecs ?? 60,
                    stopReason: nil
                )
            )
        case .stopPcapCapture:
            pcapActive = false
            pcapStopReason = "user_stopped"
            return .pcapStatus(
                PcapCaptureStatus(
                    active: false,
                    filePath: pcapPath,
                    packetsWritten: pcapPackets,
                    bytesWritten: pcapBytes,
                    maxBytes: 8 * 1024 * 1024,
                    maxPackets: 10_000,
                    maxDurationSecs: 60,
                    startedUnixMs: 1_750_000_000_000,
                    remainingSecs: 0,
                    stopReason: pcapStopReason
                )
            )
        case .getPcapStatus:
            return .pcapStatus(
                PcapCaptureStatus(
                    active: pcapActive,
                    filePath: pcapPath,
                    packetsWritten: pcapPackets,
                    bytesWritten: pcapBytes,
                    stopReason: pcapStopReason
                )
            )
        case .getEnginePerformance:
            return .enginePerformance(
                EnginePerformanceReport(
                    uptimeSecs: 3_600,
                    physFootprintBytes: 24 * 1024 * 1024,
                    residentSizeBytes: 31 * 1024 * 1024,
                    activeTcpFlows: 18,
                    activeUdpFlows: 4,
                    retainedClosedFlows: 120,
                    fakeIpAllocated: 64,
                    fakeIpCapacity: 65_534,
                    dnsCacheEntries: 92,
                    compiledRules: 420,
                    tempRules: 3,
                    avoidedPolicies: avoided.count,
                    smartDecisionEntries: 12,
                    retainedLogs: 256,
                    geoipLoaded: true,
                    pcapActive: pcapActive
                )
            )
        default:
            return .ok
        }
    }
}

final class V009ObservabilityAndDiagnosticsTests: XCTestCase {
    func testV009WireModelsAndControlEnvelopeRoundTrips() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let usage = SubscriptionUsage(
            uploadBytes: 1_073_741_824,
            downloadBytes: 3_221_225_472,
            totalBytes: 10_737_418_240,
            expireUnixSecs: 1_893_456_000
        )
        let resource = ExternalResourceStatus(
            name: "ProviderA",
            kind: .policyPath,
            urlRedacted: "https://example.com/sub?token=***",
            entryCount: 24,
            fetchedUnixSecs: 1_750_000_000,
            etag: "\"v1\"",
            subscriptionUsage: usage
        )
        let decodedResource = try decoder.decode(
            ExternalResourceStatus.self,
            from: try encoder.encode(resource)
        )
        XCTAssertEqual(decodedResource, resource)
        XCTAssertEqual(decodedResource.subscriptionUsage?.usedBytes, 4_294_967_296)
        XCTAssertEqual(decodedResource.subscriptionUsage?.remainingBytes, 6_442_450_944)
        XCTAssertEqual(decodedResource.subscriptionUsage?.usedFraction ?? 0, 0.4, accuracy: 0.0001)

        let conn = ConnectionSnapshot(
            flowId: 99,
            active: true,
            protocolKind: .tcp,
            inbound: .tun,
            targetHost: "edge.example.com",
            targetPort: 443,
            ruleAction: "Smart",
            ruleSummary: "DOMAIN-SUFFIX,example.com,Smart",
            ruleIndex: 1,
            ruleLine: 12,
            evalMicros: 15,
            outboundChain: ["Smart", "HK01"],
            handshakeMs: 42,
            rttMs: 44,
            dstIp: "203.0.113.9",
            dstCountry: "HK",
            dstAsn: 13335,
            dstAsOrg: "Example Net",
            dnsResolveMs: 8,
            firstByteMs: 65
        )
        let decodedConn = try decoder.decode(
            ConnectionSnapshot.self,
            from: try encoder.encode(conn)
        )
        XCTAssertEqual(decodedConn, conn)

        let avoidedCard = PolicyCard(name: "HK01", kind: "bauta", avoided: true)
        XCTAssertEqual(
            try decoder.decode(PolicyCard.self, from: try encoder.encode(avoidedCard)),
            avoidedCard
        )
        let avoidedMember = GroupMemberStatus(name: "HK01", avoided: true)
        XCTAssertEqual(
            try decoder.decode(GroupMemberStatus.self, from: try encoder.encode(avoidedMember)),
            avoidedMember
        )

        let requests: [ControlRequest] = [
            .lookupGeoIp(ip: "203.0.113.1"),
            .setPolicyAvoided(policy: "HK01", avoided: true),
            .clearAvoidedPolicies,
            .listAvoidedPolicies,
            .listSmartDecisions(group: "Smart", limit: 50),
            .diagnosePolicy(
                policy: "HK01",
                traceUrl: "https://example.com/trace",
                stunServer: "stun.example.net:3478"
            ),
            .startPcapCapture(maxBytes: 4_194_304, maxPackets: 5_000, durationSecs: 45),
            .stopPcapCapture,
            .getPcapStatus,
            .getEnginePerformance,
        ]
        for req in requests {
            let decoded = try decoder.decode(ControlRequest.self, from: try encoder.encode(req))
            XCTAssertEqual(decoded, req)
        }

        let responses: [ControlResponse] = [
            .geoIpLookup(
                GeoIpLookupView(
                    ip: "203.0.113.1",
                    country: "US",
                    asn: 64512,
                    asOrg: "Example ASN",
                    databaseLoaded: true
                )
            ),
            .avoidedPolicies(["HK01", "JP02"]),
            .smartDecisions([
                SmartDecisionEntry(
                    timestampUnixMs: 1_750_000_000_000,
                    group: "Smart",
                    targetHost: "example.com",
                    previousPolicy: "JP01",
                    chosenPolicy: "HK01",
                    reason: "cooldown_failover",
                    chosenEwmaMs: 41
                )
            ]),
            .policyDiagnostics(
                PolicyDiagnosticsReport(
                    policy: "HK01",
                    outboundChain: ["HK01"],
                    externalIp: "203.0.113.42",
                    traceColo: "HKG",
                    externalCountry: "HK",
                    externalAsn: 13335,
                    externalAsOrg: "Example",
                    httpRttMs: 55,
                    stunNatType: .portRestrictedCone,
                    stunMappedAddr: "203.0.113.42:50000",
                    stunRttMs: 28,
                    stunServer: "stun.example.net:3478"
                )
            ),
            .pcapStatus(
                PcapCaptureStatus(
                    active: true,
                    filePath: "/var/tmp/test.pcap",
                    packetsWritten: 128,
                    bytesWritten: 65_536,
                    remainingSecs: 52
                )
            ),
            .enginePerformance(
                EnginePerformanceReport(
                    uptimeSecs: 900,
                    physFootprintBytes: 18_000_000,
                    residentSizeBytes: 22_000_000,
                    activeTcpFlows: 10,
                    activeUdpFlows: 2,
                    retainedClosedFlows: 50,
                    fakeIpAllocated: 32,
                    fakeIpCapacity: 65_534,
                    dnsCacheEntries: 44,
                    compiledRules: 300,
                    tempRules: 2,
                    avoidedPolicies: 1,
                    smartDecisionEntries: 8,
                    retainedLogs: 128,
                    geoipLoaded: true,
                    pcapActive: true
                )
            ),
        ]
        for resp in responses {
            let decoded = try decoder.decode(ControlResponse.self, from: try encoder.encode(resp))
            XCTAssertEqual(decoded, resp)
        }

        XCTAssertTrue(StunNatType.fullCone.isHealthyForQuicAndGaming)
        XCTAssertFalse(StunNatType.symmetric.isHealthyForQuicAndGaming)
        XCTAssertFalse(StunNatType.udpBlocked.isHealthyForQuicAndGaming)
    }

    func testTimingWaterfallAndSubscriptionFormatterEdgeCases() {
        XCTAssertNil(
            VelumTimingWaterfall(
                dnsResolveMs: nil,
                evalMicros: nil,
                handshakeMs: nil,
                firstByteMs: nil
            )
        )

        let full = VelumTimingWaterfall(
            dnsResolveMs: 10,
            evalMicros: 5,
            handshakeMs: 40,
            firstByteMs: 50
        )
        XCTAssertNotNil(full)
        if let full {
            XCTAssertEqual(full.segments.count, 4)
            XCTAssertEqual(full.totalMicros, 100_005)
            let fractionSum = full.segments.reduce(0.0) { $0 + $1.fraction }
            XCTAssertEqual(fractionSum, 1.0, accuracy: 1e-6)
            // Rule stage at 5 us still receives a visible non-zero floor fraction.
            let ruleSeg = full.segments.first(where: { $0.kind == .rule })
            XCTAssertGreaterThan(ruleSeg?.fraction ?? 0, 0.03)
            XCTAssertEqual(ruleSeg?.formattedDuration, "5 us")
            XCTAssertEqual(full.segments.first(where: { $0.kind == .dns })?.formattedDuration, "10 ms")
        }

        let zeroOnly = VelumTimingWaterfall(
            dnsResolveMs: 0,
            evalMicros: 0,
            handshakeMs: nil,
            firstByteMs: nil
        )
        XCTAssertEqual(zeroOnly?.segments.count, 2)
        XCTAssertEqual(zeroOnly?.segments[0].fraction ?? 0, 0.5, accuracy: 1e-6)

        // Subscription-Userinfo formatting & expiry urgency buckets.
        let withTotal = SubscriptionUsage(
            uploadBytes: 1_073_741_824,
            downloadBytes: 2_147_483_648,
            totalBytes: 10_737_418_240,
            expireUnixSecs: 1_767_225_600 // 2026-01-01 00:00:00 UTC
        )
        XCTAssertEqual(
            VelumSubscriptionFormatter.quotaSummary(for: withTotal),
            "3.00 GB / 10.00 GB"
        )

        let withoutTotal = SubscriptionUsage(uploadBytes: 2_048, downloadBytes: 4_096)
        XCTAssertEqual(
            VelumSubscriptionFormatter.quotaSummary(for: withoutTotal),
            "Up 2.0 KB · Down 4.0 KB"
        )

        let emptyUsage = SubscriptionUsage()
        XCTAssertEqual(VelumSubscriptionFormatter.quotaSummary(for: emptyUsage), "--")
        XCTAssertNil(VelumSubscriptionFormatter.expirySummary(expireUnixSecs: nil))

        let expNormal = VelumSubscriptionFormatter.expirySummary(
            expireUnixSecs: 1_767_225_600,
            nowUnixSecs: 1_767_225_600 - 30 * 86_400
        )
        XCTAssertEqual(expNormal?.text, "Exp 2026-01-01")
        XCTAssertEqual(expNormal?.urgency, .normal)

        let expSoon = VelumSubscriptionFormatter.expirySummary(
            expireUnixSecs: 1_767_225_600,
            nowUnixSecs: 1_767_225_600 - 3 * 86_400
        )
        XCTAssertEqual(expSoon?.urgency, .expiringSoon)

        let expExpired = VelumSubscriptionFormatter.expirySummary(
            expireUnixSecs: 1_767_225_600,
            nowUnixSecs: 1_767_225_600 + 60
        )
        XCTAssertEqual(expExpired?.urgency, .expired)
    }

    @MainActor
    func testVelumStoreV009AsyncWorkflows() async {
        let mockControl = MockV009ControlTransport()
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        await store.setPolicyAvoided(policy: "HK01", avoided: true)
        XCTAssertEqual(store.avoidedPolicies, ["HK01"])
        XCTAssertEqual(store.policies.proxies.first?.avoided, true)
        XCTAssertEqual(store.policies.groups.first?.members.first?.avoided, true)

        await store.clearAvoidedPolicies()
        XCTAssertTrue(store.avoidedPolicies.isEmpty)
        XCTAssertEqual(store.policies.proxies.first?.avoided, false)

        await store.refreshSmartDecisions(group: "Smart", limit: 50)
        XCTAssertEqual(store.smartDecisions.count, 1)
        XCTAssertEqual(store.smartDecisions.first?.chosenPolicy, "HK01")

        let diag = await store.diagnosePolicy("HK01")
        XCTAssertFalse(store.isDiagnosingPolicy)
        XCTAssertEqual(diag?.externalIp, "203.0.113.42")
        XCTAssertEqual(diag?.stunNatType, .fullCone)
        XCTAssertEqual(store.policyDiagnostics?.traceColo, "HKG")

        let geo = await store.lookupGeoIp("203.0.113.9")
        XCTAssertEqual(geo?.country, "JP")
        XCTAssertEqual(store.geoIpLookupResult?.asn, 2497)

        await store.startPcapCapture(maxBytes: 4 * 1024 * 1024, maxPackets: 5_000, durationSecs: 60)
        XCTAssertEqual(store.pcapStatus?.active, true)
        XCTAssertEqual(store.pcapStatus?.packetsWritten, 42)
        XCTAssertEqual(store.pcapStatus?.filePath, "/var/tmp/velum-capture-test.pcap")

        await store.stopPcapCapture()
        XCTAssertEqual(store.pcapStatus?.active, false)
        XCTAssertEqual(store.pcapStatus?.stopReason, "user_stopped")

        await store.refreshEnginePerformance()
        XCTAssertEqual(store.enginePerformance?.physFootprintBytes, 24 * 1024 * 1024)
        XCTAssertEqual(store.enginePerformance?.compiledRules, 420)
        XCTAssertEqual(store.enginePerformance?.tempRules, 3)
        XCTAssertNil(store.lastError)
    }

    func testV010TrafficStatsRoundTripAndSaturatingTotals() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let getReq = ControlRequest.getTrafficStats(period: .thisMonth)
        let getReqData = try encoder.encode(getReq)
        let getReqText = try XCTUnwrap(String(data: getReqData, encoding: .utf8))
        XCTAssertTrue(getReqText.contains("\"get_traffic_stats\""))
        XCTAssertTrue(getReqText.contains("\"this_month\""))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: getReqData), getReq)

        let resetReq = ControlRequest.resetTrafficStats
        let resetReqData = try encoder.encode(resetReq)
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: resetReqData), resetReq)

        let report = TrafficStatsReport(
            period: .today,
            todaySummary: TrafficPeriodSummary(
                label: "2027-01-02",
                directTx: 1_000,
                directRx: 2_000,
                proxyTx: 3_000,
                proxyRx: 4_000,
                requests: 12
            ),
            thisMonthSummary: TrafficPeriodSummary(
                label: "2027-01",
                directTx: 10_000,
                directRx: 20_000,
                proxyTx: 30_000,
                proxyRx: 40_000,
                requests: 99
            ),
            lastMonthSummary: TrafficPeriodSummary(label: "2026-12"),
            todayHourly: [
                HourlyTrafficBucket(
                    hour: 9,
                    directTx: 100,
                    directRx: 200,
                    proxyTx: 300,
                    proxyRx: 400
                )
            ],
            byPolicy: [
                TrafficDimensionEntry(name: "HK01", txBytes: 3_000, rxBytes: 4_000, requests: 8)
            ],
            byProcess: [
                TrafficDimensionEntry(
                    name: "Safari",
                    path: "/Applications/Safari.app",
                    txBytes: 2_500,
                    rxBytes: 3_500,
                    requests: 7
                )
            ],
            byHost: [
                TrafficDimensionEntry(
                    name: "example.com",
                    txBytes: 500,
                    rxBytes: 1_500,
                    requests: 4
                )
            ]
        )
        let resp = ControlResponse.trafficStats(report)
        let respData = try encoder.encode(resp)
        let decodedResp = try decoder.decode(ControlResponse.self, from: respData)
        XCTAssertEqual(decodedResp, resp)

        let saturated = TrafficPeriodSummary(
            label: "2027-01-02",
            directTx: UInt64.max,
            directRx: 100,
            proxyTx: UInt64.max,
            proxyRx: 50,
            requests: 1
        )
        XCTAssertEqual(saturated.directBytes, UInt64.max)
        XCTAssertEqual(saturated.proxyBytes, UInt64.max)
        XCTAssertEqual(saturated.totalBytes, UInt64.max)
    }

    func testV010ConfigMutationPreservePolicyPathsAndExtendedViews() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let mutation = ConfigMutation.upsertProxyGroup(
            name: "Proxy",
            specRhs: "select, HK01",
            preservePolicyPaths: true
        )
        let mutData = try encoder.encode(mutation)
        let mutText = try XCTUnwrap(String(data: mutData, encoding: .utf8))
        XCTAssertTrue(mutText.contains("\"preserve_policy_paths\":true"))
        XCTAssertEqual(try decoder.decode(ConfigMutation.self, from: mutData), mutation)

        let legacyMutationJson = Data(
            #"{"op":"upsert_proxy_group","name":"Proxy","spec_rhs":"select, HK01"}"#.utf8
        )
        XCTAssertEqual(
            try decoder.decode(ConfigMutation.self, from: legacyMutationJson),
            .upsertProxyGroup(name: "Proxy", specRhs: "select, HK01", preservePolicyPaths: false)
        )

        let setModArgs = ControlRequest.setModuleArguments(
            id: "adblock",
            arguments: ["host": "example.com"]
        )
        let setModArgsData = try encoder.encode(setModArgs)
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: setModArgsData), setModArgs)

        let general = GeneralView(
            mtprotoIpv6: true,
            loglevel: "notify",
            proxyTestUdp: "google.com@1.1.1.1:53"
        )
        let decodedGeneral = try decoder.decode(GeneralView.self, from: try encoder.encode(general))
        XCTAssertEqual(decodedGeneral.mtprotoIpv6, true)
        XCTAssertEqual(decodedGeneral.loglevel, "notify")
        XCTAssertEqual(decodedGeneral.proxyTestUdp, "google.com@1.1.1.1:53")

        let proxy = ProxyView(
            name: "SS2022",
            kind: "ss",
            host: "192.0.2.10",
            port: 8388,
            cipher: .blake3_2022Aes256Gcm,
            blockQuic: .on,
            hasEih: true
        )
        let decodedProxy = try decoder.decode(ProxyView.self, from: try encoder.encode(proxy))
        XCTAssertEqual(decodedProxy.blockQuic, .on)
        XCTAssertEqual(decodedProxy.blockQuic?.surgeValue, "on")
        XCTAssertTrue(decodedProxy.hasEih)

        let group = ProxyGroupView(
            name: "Auto",
            kind: .smart,
            policyPriority: "HK:0.8;JP:1.0",
            includeAllProxies: true,
            updateIntervalSecs: 3600
        )
        let decodedGroup = try decoder.decode(
            ProxyGroupView.self,
            from: try encoder.encode(group)
        )
        XCTAssertEqual(decodedGroup.policyPriority, "HK:0.8;JP:1.0")
        XCTAssertTrue(decodedGroup.includeAllProxies)
        XCTAssertEqual(decodedGroup.updateIntervalSecs, 3600)

        let module = ModuleView(
            id: "custom",
            name: "Custom Overlay",
            arguments: ["region": "jp"],
            defaultArguments: ["region": "hk", "port": "443"]
        )
        let decodedModule = try decoder.decode(
            ModuleView.self,
            from: try encoder.encode(module)
        )
        XCTAssertEqual(decodedModule.defaultArguments, ["region": "hk", "port": "443"])
        XCTAssertEqual(decodedModule.arguments, ["region": "jp"])
    }

    func testV011SanitizeSummaryAndProfileSanitizeRpcRoundTrip() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let summary = SanitizeSummary(
            removedSections: ["MITM", "Script"],
            removedGeneralKeys: ["http-api"],
            removedProxies: ["LegacySnell", "OldTrojan"],
            removedGroups: ["WifiAuto"],
            prunedGroupMembers: 3,
            removedRules: 4
        )
        XCTAssertEqual(summary.totalChanges, 13)

        let decodedSummary = try decoder.decode(
            SanitizeSummary.self,
            from: try encoder.encode(summary)
        )
        XCTAssertEqual(decodedSummary, summary)

        let req = ControlRequest.sanitizeProfile(name: "default")
        let reqData = try encoder.encode(req)
        let reqJson = String(data: reqData, encoding: .utf8) ?? ""
        XCTAssertTrue(reqJson.contains("\"method\":\"sanitize_profile\""))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: reqData), req)

        let nilReq = ControlRequest.sanitizeProfile(name: nil)
        let nilReqData = try encoder.encode(nilReq)
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: nilReqData), nilReq)

        let resp = ControlResponse.profileSanitized(profileName: "default", summary: summary)
        let respData = try encoder.encode(resp)
        let respJson = String(data: respData, encoding: .utf8) ?? ""
        XCTAssertTrue(respJson.contains("\"status\":\"profile_sanitized\""))
        XCTAssertEqual(try decoder.decode(ControlResponse.self, from: respData), resp)

        let reportJson = """
        {
          "converted_proxies": [],
          "skipped_sections": ["MITM"],
          "added_udp_reject_default": true,
          "warnings": [],
          "notes": []
        }
        """
        let decodedReport = try decoder.decode(
            ImportReport.self,
            from: Data(reportJson.utf8)
        )
        XCTAssertEqual(decodedReport.sanitize, SanitizeSummary())
        XCTAssertEqual(decodedReport.sanitize.totalChanges, 0)
    }

    func testV011DetachedConfigsAndSurgeImportDetachedFilesRoundTrip() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let info = DetachedConfigInfo(
            filename: "nodes.dconf",
            sizeBytes: 2048,
            referencedByActive: true
        )
        XCTAssertEqual(info.id, "nodes.dconf")

        let listReq = ControlRequest.listDetachedConfigs
        let listReqData = try encoder.encode(listReq)
        XCTAssertTrue((String(data: listReqData, encoding: .utf8) ?? "").contains("list_detached_configs"))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: listReqData), listReq)

        let saveReq = ControlRequest.saveDetachedConfig(
            filename: "nodes.dconf",
            content: "[Proxy]\nEdge = direct\n"
        )
        let saveReqData = try encoder.encode(saveReq)
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: saveReqData), saveReq)

        let listResp = ControlResponse.detachedConfigs([info])
        let listRespData = try encoder.encode(listResp)
        XCTAssertEqual(try decoder.decode(ControlResponse.self, from: listRespData), listResp)

        let fileResp = ControlResponse.detachedConfig(
            filename: "nodes.dconf",
            content: "[Proxy]\nEdge = direct\n"
        )
        let fileRespData = try encoder.encode(fileResp)
        XCTAssertEqual(try decoder.decode(ControlResponse.self, from: fileRespData), fileResp)

        let previewReq = ControlRequest.previewSurgeImport(
            surgeConf: "[General]\n#!include nodes.dconf\n",
            bautaTomls: [:],
            detachedFiles: ["nodes.dconf": "[Proxy]\nEdge = direct\n"]
        )
        let previewReqData = try encoder.encode(previewReq)
        let previewReqJson = String(data: previewReqData, encoding: .utf8) ?? ""
        XCTAssertTrue(previewReqJson.contains("\"detached_files\""))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: previewReqData), previewReq)

        let preview = SurgeImportPreview(
            convertedConf: "[General]\n",
            report: ImportReport(),
            convertedDetachedFiles: ["nodes.dconf": "[Proxy]\nEdge = direct\n"]
        )
        let decodedPreview = try decoder.decode(
            SurgeImportPreview.self,
            from: try encoder.encode(preview)
        )
        XCTAssertEqual(decodedPreview, preview)
    }

    @MainActor
    func testV011DashboardSectionCategoriesAndCompatibilityAliases() {
        XCTAssertEqual(SidebarCategory.allCases, [.monitor, .proxy, .system])
        XCTAssertEqual(SidebarCategory.monitor.sections, [.activity, .traffic])
        XCTAssertEqual(SidebarCategory.proxy.sections, [.policies, .rules])
        XCTAssertEqual(
            SidebarCategory.system.sections,
            [.profiles, .modulesAndHosts, .diagnostics]
        )
        XCTAssertEqual(DashboardSection.primarySidebarSections.count, 7)
        XCTAssertEqual(DashboardSection.console, .activity)
        XCTAssertEqual(DashboardSection.processes, .traffic)
        XCTAssertEqual(DashboardSection.profilesAndModules, .profiles)
        XCTAssertEqual(DashboardSection.dnsAndLogs, .diagnostics)
        XCTAssertEqual(DashboardSection.requests.shortcutKey, "d")

        let nav = VelumNavigationState(selectedSection: .policies)
        var openedClient: String? = nil
        var openCalls = 0
        nav.onRequestOpenDashboardWindow = { client in
            openedClient = client
            openCalls += 1
        }
        nav.openRequests(client: "bauta")
        XCTAssertEqual(openCalls, 1)
        XCTAssertEqual(openedClient, "bauta")
        XCTAssertEqual(nav.requestsClientFilter, "bauta")
        XCTAssertEqual(
            nav.selectedSection,
            .policies,
            "Opening standalone Dashboard window must not mutate main window selectedSection"
        )
    }

    func testV011ModuleContentRpcWireFormatParity() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let getReq = ControlRequest.getModuleContent(id: "adblock")
        let getReqData = try encoder.encode(getReq)
        let getReqJson = try XCTUnwrap(String(data: getReqData, encoding: .utf8))
        XCTAssertTrue(getReqJson.contains("\"method\":\"get_module_content\""))
        XCTAssertTrue(getReqJson.contains("\"id\":\"adblock\""))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: getReqData), getReq)

        let source = "#!name=AdBlock\n#!desc=Block ads\n\n[Rule]\nDOMAIN,ads.example.com,REJECT\n"
        let saveReq = ControlRequest.saveModuleContent(id: "adblock", content: source)
        let saveReqData = try encoder.encode(saveReq)
        let saveReqJson = try XCTUnwrap(String(data: saveReqData, encoding: .utf8))
        XCTAssertTrue(saveReqJson.contains("\"method\":\"save_module_content\""))
        XCTAssertTrue(saveReqJson.contains("\"id\":\"adblock\""))
        XCTAssertTrue(saveReqJson.contains("\"content\""))
        XCTAssertEqual(try decoder.decode(ControlRequest.self, from: saveReqData), saveReq)

        let resp = ControlResponse.moduleContent(id: "adblock", content: source)
        let respData = try encoder.encode(resp)
        let respJson = try XCTUnwrap(String(data: respData, encoding: .utf8))
        XCTAssertTrue(respJson.contains("\"status\":\"module_content\""))
        XCTAssertTrue(respJson.contains("\"id\":\"adblock\""))
        XCTAssertTrue(respJson.contains("\"content\""))
        XCTAssertEqual(try decoder.decode(ControlResponse.self, from: respData), resp)
    }

    @MainActor
    func testV011IngestConnectionRowsKeepsSelectedFlowNilOnInitialLoad() {
        let mockControl = MockControlTransport(failWithOffline: false)
        let mockHelper = MockHelperAdminTransport(initialMode: .disarmed)
        let store = VelumStore(controlTransport: mockControl, helperTransport: mockHelper)

        let row1 = ConnectionSnapshot(
            flowId: 101,
            active: true,
            protocolKind: .tcp,
            inbound: .tun,
            processName: "bauta",
            targetHost: "edge.example.com",
            targetPort: 443,
            ruleAction: "Proxy",
            ruleSummary: "FINAL,Proxy",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 4,
            outboundChain: ["Proxy"],
            txBytes: 512,
            rxBytes: 1_024
        )
        let row2 = ConnectionSnapshot(
            flowId: 102,
            active: true,
            protocolKind: .udp,
            inbound: .tun,
            processName: "Safari",
            targetHost: "cdn.example.com",
            targetPort: 443,
            ruleAction: "DIRECT",
            ruleSummary: "FINAL,DIRECT",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 2,
            outboundChain: ["DIRECT"],
            txBytes: 256,
            rxBytes: 512
        )

        XCTAssertNil(store.selectedFlowId)
        store.ingestConnectionRows([row1, row2], forceApplyToTable: true)
        XCTAssertNil(
            store.selectedFlowId,
            "Initial load must leave selectedFlowId nil so Dashboard opens as a clean 2-pane table"
        )

        store.selectedFlowId = 101
        store.ingestConnectionRows([row2], forceApplyToTable: true)
        XCTAssertNil(
            store.selectedFlowId,
            "Disappearing selected flow must reset selectedFlowId to nil instead of auto-selecting"
        )
    }

    func testV011RuleDraftCodecRoundTripValidationAndNestedFallback() throws {
        // Leaf rule with options, platform tag, and inline comment round-trips cleanly.
        let leafDraft = VelumRuleDraft(
            ruleType: .ipCidr,
            pattern: "198.18.0.0/16",
            policy: "DIRECT",
            noResolve: true,
            platformScope: .macosOnly,
            comment: "Fake-IP bypass"
        )
        XCTAssertNil(VelumRuleDraftCodec.validationError(for: leafDraft))
        let leafLine = VelumRuleDraftCodec.serialize(leafDraft)
        XCTAssertEqual(leafLine, "IP-CIDR,198.18.0.0/16,DIRECT,no-resolve #!macos-only // Fake-IP bypass")
        let parsedLeaf = try XCTUnwrap(VelumRuleDraftCodec.parse(leafLine))
        XCTAssertEqual(parsedLeaf, leafDraft)

        // IP-ASN normalizes leading AS prefix during serialization.
        let asnDraft = VelumRuleDraft(
            ruleType: .ipAsn,
            pattern: "AS13335",
            policy: "Proxy",
            noResolve: true
        )
        XCTAssertNil(VelumRuleDraftCodec.validationError(for: asnDraft))
        let asnLine = VelumRuleDraftCodec.serialize(asnDraft)
        XCTAssertEqual(asnLine, "IP-ASN,13335,Proxy,no-resolve")
        let parsedAsn = try XCTUnwrap(VelumRuleDraftCodec.parse(asnLine))
        XCTAssertEqual(parsedAsn.ruleType, .ipAsn)
        XCTAssertEqual(parsedAsn.pattern, "13335")
        XCTAssertTrue(parsedAsn.noResolve)

        // Compound AND, OR, and NOT rules serialize and parse back with clause fidelity.
        let andDraft = VelumRuleDraft(
            ruleType: .and,
            clauses: [
                CompoundClause(kind: .domainSuffix, pattern: "example.com"),
                CompoundClause(kind: .destPort, pattern: "443"),
            ],
            policy: "Proxy",
            platformScope: .macosOnly,
            comment: "HTTPS only"
        )
        XCTAssertNil(VelumRuleDraftCodec.validationError(for: andDraft))
        let andLine = VelumRuleDraftCodec.serialize(andDraft)
        XCTAssertEqual(
            andLine,
            "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),Proxy #!macos-only // HTTPS only"
        )
        let parsedAnd = try XCTUnwrap(VelumRuleDraftCodec.parse(andLine))
        XCTAssertEqual(parsedAnd.ruleType, .and)
        XCTAssertEqual(parsedAnd.clauses.count, 2)
        XCTAssertEqual(parsedAnd.clauses[0].kind, .domainSuffix)
        XCTAssertEqual(parsedAnd.clauses[0].pattern, "example.com")
        XCTAssertEqual(parsedAnd.clauses[1].kind, .destPort)
        XCTAssertEqual(parsedAnd.clauses[1].pattern, "443")
        XCTAssertEqual(parsedAnd.platformScope, .macosOnly)
        XCTAssertEqual(parsedAnd.comment, "HTTPS only")

        let orLine = "OR,((DOMAIN,a.example.com),(IP-CIDR,10.0.0.0/8,no-resolve)),DIRECT"
        let parsedOr = try XCTUnwrap(VelumRuleDraftCodec.parse(orLine))
        XCTAssertEqual(parsedOr.ruleType, .or)
        XCTAssertEqual(parsedOr.clauses.count, 2)
        XCTAssertTrue(parsedOr.clauses[1].noResolve)
        XCTAssertEqual(VelumRuleDraftCodec.serialize(parsedOr), orLine)

        let notLine = "NOT,((GEOIP,CN,no-resolve)),Proxy"
        let parsedNot = try XCTUnwrap(VelumRuleDraftCodec.parse(notLine))
        XCTAssertEqual(parsedNot.ruleType, .not)
        XCTAssertEqual(parsedNot.clauses.count, 1)
        XCTAssertEqual(parsedNot.clauses[0].kind, .geoIp)
        XCTAssertEqual(parsedNot.clauses[0].pattern, "CN")
        XCTAssertEqual(VelumRuleDraftCodec.serialize(parsedNot), notLine)

        // CIDR and port-range validation errors are reported inline before submission.
        let badCidr = VelumRuleDraft(ruleType: .ipCidr, pattern: "999.0.0.1/33", policy: "DIRECT")
        XCTAssertNotNil(VelumRuleDraftCodec.validationError(for: badCidr))

        let badPortRange = VelumRuleDraft(ruleType: .destPort, pattern: "8080-443", policy: "DIRECT")
        XCTAssertNotNil(VelumRuleDraftCodec.validationError(for: badPortRange))

        let goodPortRange = VelumRuleDraft(ruleType: .destPort, pattern: "8000-8080", policy: "DIRECT")
        XCTAssertNil(VelumRuleDraftCodec.validationError(for: goodPortRange))

        // Multi-level nested logical expressions return nil so Text mode preserves complex trees.
        let nestedLine = "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(DEST-PORT,443)),Proxy"
        XCTAssertNil(VelumRuleDraftCodec.parse(nestedLine))
    }

    func testV011VelumHigSpatialAndMenuTokens() {
        XCTAssertEqual(VelumHIG.menuWidth, 284)
        XCTAssertEqual(VelumHIG.menuRowHeight, 22)
        XCTAssertEqual(VelumHIG.menuLeftAxis, 24)

        let spacings: [CGFloat] = [
            VelumHIG.spacingXS,
            VelumHIG.spacingSM,
            VelumHIG.spacingMD,
            VelumHIG.spacingLG,
            VelumHIG.spacingXL,
        ]
        XCTAssertEqual(spacings, [4, 8, 12, 16, 20])
        for spacing in spacings {
            XCTAssertEqual(spacing.truncatingRemainder(dividingBy: 4), 0)
        }
        XCTAssertEqual(VelumHIG.controlRadius, 6)
        XCTAssertEqual(VelumHIG.wellRadius, 8)
        XCTAssertEqual(VelumHIG.cardRadius, 10)
    }

    #if os(macOS)
    @MainActor
    func testV011MacConfEditorGutterDoesNotOverlapTextScrollView() throws {
        let scrollView = NSScrollView()
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.automaticallyAdjustsContentInsets = false
        scrollView.contentInsets = NSEdgeInsetsZero

        let textView = ConfEditorTextView(frame: NSRect(x: 0, y: 0, width: 500, height: 300))
        textView.string = "[General]\nhttp-listen = 127.0.0.1:23333\n"
        scrollView.documentView = textView

        let gutter = ConfLineNumberGutterView(scrollView: scrollView, textView: textView)
        gutter.translatesAutoresizingMaskIntoConstraints = false

        let container = ConfEditorContainerView(gutterView: gutter, scrollView: scrollView)
        container.frame = NSRect(x: 0, y: 0, width: 600, height: 300)
        container.layoutSubtreeIfNeeded()

        XCTAssertTrue(container.clipsToBounds)
        XCTAssertFalse(scrollView.automaticallyAdjustsContentInsets)
        XCTAssertEqual(gutter.frame.minX, 0, accuracy: 0.01)
        XCTAssertEqual(gutter.frame.width, 44, accuracy: 0.01)
        XCTAssertEqual(scrollView.frame.minX, 44, accuracy: 0.01)
        XCTAssertEqual(scrollView.frame.width, 556, accuracy: 0.01)
        XCTAssertLessThanOrEqual(gutter.frame.maxX, scrollView.frame.minX)
    }

    @MainActor
    func testV011VibrantMenuPaletteAndDashboardUpDownColumns() throws {
        let vibrantDark = try XCTUnwrap(NSAppearance(named: .vibrantDark))
        let vibrantLight = try XCTUnwrap(NSAppearance(named: .vibrantLight))
        XCTAssertTrue(VelumMenuRowView.isDarkMenuAppearance(vibrantDark))
        XCTAssertFalse(VelumMenuRowView.isDarkMenuAppearance(vibrantLight))

        let darkPalette = VelumMenuRowView.resolvePalette(
            isDarkMenu: true,
            highlighted: false,
            isSectionHeader: false,
            titleTint: nil
        )
        let darkSec = try XCTUnwrap(darkPalette.secondary.usingColorSpace(.sRGB))
        let darkChev = try XCTUnwrap(darkPalette.chevron.usingColorSpace(.sRGB))
        XCTAssertGreaterThan(darkSec.redComponent, 0.95)
        XCTAssertGreaterThanOrEqual(darkSec.alphaComponent, 0.70)
        XCTAssertGreaterThanOrEqual(darkChev.alphaComponent, 0.75)

        let darkHeader = VelumMenuRowView.resolvePalette(
            isDarkMenu: true,
            highlighted: false,
            isSectionHeader: true,
            titleTint: nil
        )
        let darkHeaderPri = try XCTUnwrap(darkHeader.primary.usingColorSpace(.sRGB))
        XCTAssertGreaterThan(darkHeaderPri.redComponent, 0.95)
        XCTAssertGreaterThanOrEqual(darkHeaderPri.alphaComponent, 0.60)

        let lightPalette = VelumMenuRowView.resolvePalette(
            isDarkMenu: false,
            highlighted: false,
            isSectionHeader: false,
            titleTint: nil
        )
        let lightSec = try XCTUnwrap(lightPalette.secondary.usingColorSpace(.sRGB))
        XCTAssertLessThan(lightSec.redComponent, 0.05)
        XCTAssertGreaterThanOrEqual(lightSec.alphaComponent, 0.50)

        XCTAssertEqual(LockdownBadgeView.compactLabel(for: .armedLockdown), "Lockdown")
        XCTAssertEqual(LockdownBadgeView.compactLabel(for: .lockdownHold), "Traffic Locked")
        XCTAssertEqual(LockdownBadgeView.compactLabel(for: .armedFailOpen), "Fail-Open")
        XCTAssertEqual(
            LockdownBadgeView.compactLabel(for: .captivePortalBypass(remainingSecs: 120)),
            "Bypass 120s"
        )
        XCTAssertEqual(LockdownBadgeView.compactLabel(for: .disarmed), "Disarmed")

        // Fresh UserDefaults suite enables the menu bar [R]/[G]/[D] badge and inactive dimming by default.
        let suiteName = "io.github.vcarus.velum.tests.\(UUID().uuidString)"
        let isolatedDefaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { isolatedDefaults.removePersistentDomain(forName: suiteName) }
        let prefs = VelumPreferences(defaults: isolatedDefaults)
        XCTAssertTrue(prefs.showOutboundModeInMenuBar)
        XCTAssertTrue(prefs.grayOutWhenInactive)
        XCTAssertNil(prefs.preferredColorScheme)
        prefs.themeMode = .dark
        XCTAssertEqual(prefs.preferredColorScheme, .dark)
        prefs.themeMode = .light
        XCTAssertEqual(prefs.preferredColorScheme, .light)
        prefs.themeMode = .auto
        XCTAssertNil(prefs.preferredColorScheme)

        // Module overlay presentation summarizes [General] keys, unsupported MITM sections, and
        // native raw-TCP HTTP-engine modules truthfully instead of showing "0 rules · 0 hosts".
        let generalMod = ModuleView(
            id: "real-ip",
            name: "Always Real IP",
            enabled: true,
            applied: true,
            generalKeysApplied: 1
        )
        let generalDesc = ModulesAndHostsDashboardView.describeOverlay(for: generalMod)
        XCTAssertEqual(generalDesc.listSubtitle, "1 setting")
        XCTAssertFalse(generalDesc.isUnsupportedWarning)

        let rewriteMod = ModuleView(
            id: "url-rewrite",
            name: "URL Rewrite",
            enabled: true,
            applied: true,
            ignoredSections: ["URL Rewrite", "MITM"]
        )
        let rewriteDesc = ModulesAndHostsDashboardView.describeOverlay(for: rewriteMod)
        XCTAssertEqual(rewriteDesc.listSubtitle, "Unsupported (URL Rewrite, MITM)")
        XCTAssertTrue(rewriteDesc.isUnsupportedWarning)

        let nativeMod = ModuleView(
            id: "disable-http",
            name: "Disable HTTP Engine",
            enabled: true,
            applied: true
        )
        let nativeDesc = ModulesAndHostsDashboardView.describeOverlay(for: nativeMod)
        XCTAssertEqual(nativeDesc.listSubtitle, "Native default")
        XCTAssertFalse(nativeDesc.isUnsupportedWarning)

        // Flow-seeded New Rule... classifies domain vs IPv4/IPv6 literals and carries process context.
        let domainConn = ConnectionSnapshot(
            flowId: 201,
            active: true,
            protocolKind: .tcp,
            inbound: .tun,
            processName: "DingTalk",
            targetHost: "h-adashx.dingtalkapps.com",
            targetPort: 443,
            ruleAction: "Others",
            ruleSummary: "FINAL,Others",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 60,
            outboundChain: ["Others"],
            txBytes: 0,
            rxBytes: 0
        )
        let domainSeed = ActivityDashboardView.makeFlowRuleSeed(for: domainConn)
        XCTAssertEqual(domainSeed.kind, .domainSuffix)
        XCTAssertEqual(domainSeed.pattern, "dingtalkapps.com")
        XCTAssertFalse(domainSeed.noResolve)
        XCTAssertEqual(domainSeed.contextHost, "h-adashx.dingtalkapps.com")
        XCTAssertEqual(domainSeed.contextProcessName, "DingTalk")

        let ipv4Conn = ConnectionSnapshot(
            flowId: 202,
            active: true,
            protocolKind: .udp,
            inbound: .tun,
            processName: "Surge",
            targetHost: "114.80.150.220",
            targetPort: 52489,
            ruleAction: "DIRECT",
            ruleSummary: "IP-CIDR,114.80.0.0/12",
            ruleIndex: 1,
            ruleLine: 2,
            evalMicros: 120,
            outboundChain: ["DIRECT"],
            txBytes: 0,
            rxBytes: 0
        )
        let ipv4Seed = ActivityDashboardView.makeFlowRuleSeed(for: ipv4Conn)
        XCTAssertEqual(ipv4Seed.kind, .ipCidr)
        XCTAssertEqual(ipv4Seed.pattern, "114.80.150.220/32")
        XCTAssertTrue(ipv4Seed.noResolve)
        XCTAssertNil(ipv4Seed.contextHost)
        XCTAssertEqual(ipv4Seed.contextProcessName, "Surge")
    }

    func testOverviewSparklineSequenceDecodingAndBackwardsCompatibility() throws {
        let withSeqJSON = """
        {
          "daemon_version": "0.1.0",
          "uptime_secs": 42,
          "active_profile": "default",
          "system_proxy_enabled": true,
          "enhanced_mode_enabled": true,
          "lockdown_state": {"state": "armed_lockdown"},
          "upload_bps": 100,
          "download_bps": 200,
          "sparkline_up_bps": [10, 20, 30],
          "sparkline_down_bps": [40, 50, 60],
          "sparkline_sample_seq": 500,
          "sparkline_latest_unix_secs": 1735689600,
          "active_tcp_flows": 1,
          "active_udp_flows": 0,
          "traffic_totals": {
            "direct_tx": 0, "direct_rx": 0,
            "proxy_tx": 0, "proxy_rx": 0,
            "rejected_flows": 0, "tcp_tx": 0, "tcp_rx": 0,
            "udp_tx": 0, "udp_rx": 0, "dns_queries": 0
          },
          "pf_anchor_active": true
        }
        """
        let decoded = try JSONDecoder().decode(
            OverviewSnapshot.self,
            from: Data(withSeqJSON.utf8)
        )
        XCTAssertEqual(decoded.sparklineSampleSeq, 500)
        XCTAssertEqual(decoded.sparklineLatestUnixSecs, 1_735_689_600)

        let legacyJSON = """
        {
          "daemon_version": "0.1.0",
          "uptime_secs": 42,
          "active_profile": "default",
          "system_proxy_enabled": false,
          "enhanced_mode_enabled": false,
          "lockdown_state": {"state": "disarmed"},
          "upload_bps": 0,
          "download_bps": 0,
          "sparkline_up_bps": [],
          "sparkline_down_bps": [],
          "active_tcp_flows": 0,
          "active_udp_flows": 0,
          "traffic_totals": {
            "direct_tx": 0, "direct_rx": 0,
            "proxy_tx": 0, "proxy_rx": 0,
            "rejected_flows": 0, "tcp_tx": 0, "tcp_rx": 0,
            "udp_tx": 0, "udp_rx": 0, "dns_queries": 0
          },
          "pf_anchor_active": false
        }
        """
        let legacyDecoded = try JSONDecoder().decode(
            OverviewSnapshot.self,
            from: Data(legacyJSON.utf8)
        )
        XCTAssertEqual(legacyDecoded.sparklineSampleSeq, 0)
        XCTAssertEqual(legacyDecoded.sparklineLatestUnixSecs, 0)
    }

    func testWaveformWallClockAndScrollingPinMath() {
        let latestUnix: UInt64 = 1_735_689_600 // 2025-01-01 00:00:00 UTC
        XCTAssertEqual(
            MonotoneWaveformMath.sampleUnixSecs(index: 59, count: 60, latestUnixSecs: latestUnix),
            latestUnix
        )
        XCTAssertEqual(
            MonotoneWaveformMath.sampleUnixSecs(index: 40, count: 60, latestUnixSecs: latestUnix),
            latestUnix - 19
        )
        let utc = TimeZone(secondsFromGMT: 0)!
        XCTAssertEqual(
            VelumFormatters.wallClockSeconds(latestUnix - 19, timeZone: utc),
            "23:59:41"
        )
        XCTAssertEqual(
            VelumFormatters.wallClockSeconds(latestUnix, timeZone: utc),
            "00:00:00"
        )

        // Pinning sample index 50 when latestSampleSeq == 1000 yields seq 991.
        let pinnedSeq = MonotoneWaveformMath.sampleSeq(index: 50, count: 60, latestSampleSeq: 1000)
        XCTAssertEqual(pinnedSeq, 991)
        XCTAssertEqual(
            MonotoneWaveformMath.pinnedIndex(pinnedSeq: pinnedSeq, latestSampleSeq: 1000, count: 60),
            50
        )
        // After 10 ticks, pinned sample moves 10 slots left to index 40.
        XCTAssertEqual(
            MonotoneWaveformMath.pinnedIndex(pinnedSeq: pinnedSeq, latestSampleSeq: 1010, count: 60),
            40
        )
        // At index 0 (50 ticks later), still visible; 1 tick later it scrolls off and returns nil.
        XCTAssertEqual(
            MonotoneWaveformMath.pinnedIndex(pinnedSeq: pinnedSeq, latestSampleSeq: 1050, count: 60),
            0
        )
        XCTAssertNil(
            MonotoneWaveformMath.pinnedIndex(pinnedSeq: pinnedSeq, latestSampleSeq: 1051, count: 60)
        )
    }

    func testFallbackClientDisplayNameAndDomainRuleSeed() {
        XCTAssertEqual(ConnectionSnapshot.fallbackClientDisplayName, "System")
        let nilProc = ConnectionSnapshot(
            flowId: 1,
            active: true,
            protocolKind: .tcp,
            inbound: .tun,
            processName: nil,
            targetHost: "api.dropboxapi.com",
            targetPort: 443,
            ruleAction: "Proxy",
            ruleSummary: "FINAL,Proxy",
            ruleIndex: 0,
            ruleLine: 1,
            evalMicros: 10,
            outboundChain: ["Proxy"]
        )
        XCTAssertEqual(nilProc.clientDisplayName, "System")

        let seed = HostLiteralClassifier.suggestedDomainRuleSeed(
            host: "api.dropboxapi.com",
            suggestedPolicy: "Proxy",
            processName: "Dropbox"
        )
        XCTAssertEqual(seed.kind, .domainSuffix)
        XCTAssertEqual(seed.pattern, "dropboxapi.com")
        XCTAssertEqual(seed.contextHost, "api.dropboxapi.com")
        XCTAssertEqual(seed.contextProcessName, "Dropbox")
    }

    @MainActor
    func testEffectiveColorSchemeAlwaysConcreteAcrossAllThemeModes() {
        let suiteName = "com.velum.tests.appearance.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs = VelumPreferences(defaults: defaults)
        prefs.themeMode = .light
        XCTAssertEqual(prefs.effectiveColorScheme, .light)
        XCTAssertEqual(prefs.preferredColorScheme, .light)

        prefs.themeMode = .dark
        XCTAssertEqual(prefs.effectiveColorScheme, .dark)
        XCTAssertEqual(prefs.preferredColorScheme, .dark)

        prefs.themeMode = .auto
        XCTAssertNil(prefs.preferredColorScheme)
        XCTAssertTrue(
            prefs.effectiveColorScheme == .light || prefs.effectiveColorScheme == .dark
        )
    }

    func testFakeIpEntryDecodingAndDnsTableOrdering() throws {
        let decoder = JSONDecoder()

        let richJson = """
        {
            "ip": "155.102.4.145, 155.102.4.146",
            "domain": "api.example.com",
            "kind": "Real-IP Cache",
            "record_type": "A",
            "source": "Encrypted DNS (Direct)",
            "ttl_secs": 120,
            "server": "quic://223.5.5.5",
            "resolved_result": "155.102.4.145, 155.102.4.146",
            "fake_ip": "198.18.0.42"
        }
        """
        let rich = try decoder.decode(FakeIpEntry.self, from: Data(richJson.utf8))
        XCTAssertEqual(rich.server, "quic://223.5.5.5")
        XCTAssertEqual(rich.resolvedResult, "155.102.4.145, 155.102.4.146")
        XCTAssertEqual(rich.fakeIp, "198.18.0.42")
        XCTAssertEqual(rich.ttlSecs, 120)

        let legacyFakeJson = """
        {
            "ip": "198.18.0.99",
            "domain": "proxy-only.example.org"
        }
        """
        let legacyFake = try decoder.decode(FakeIpEntry.self, from: Data(legacyFakeJson.utf8))
        XCTAssertEqual(legacyFake.kind, "Fake-IP")
        XCTAssertEqual(legacyFake.server, "")
        XCTAssertNil(legacyFake.resolvedResult)
        XCTAssertEqual(legacyFake.fakeIp, "198.18.0.99")

        let legacyHostJson = """
        {
            "ip": "10.0.0.1",
            "domain": "router.lan",
            "kind": "Static [Host]",
            "record_type": "HOST",
            "source": "[Host]"
        }
        """
        let legacyHost = try decoder.decode(FakeIpEntry.self, from: Data(legacyHostJson.utf8))
        XCTAssertEqual(legacyHost.server, "")
        XCTAssertEqual(legacyHost.resolvedResult, "10.0.0.1")
        XCTAssertNil(legacyHost.fakeIp)

        XCTAssertEqual(
            ActivityDashboardView.DnsCategory.allCases.map(\.rawValue),
            ["All Records", "Resolved Cache", "Static [Host]", "Fake-IP Pool"]
        )

        let secondResolved = FakeIpEntry(
            ip: "93.184.216.34",
            domain: "second.example.net",
            kind: "Real-IP Cache",
            recordType: "A",
            source: "Remote Rule DNS",
            ttlSecs: 60,
            server: "quic://dns.adguard-dns.com",
            resolvedResult: "93.184.216.34",
            fakeIp: nil
        )

        // Input puts Fake-IP first, Static [Host] second, and two Real-IP Cache entries last.
        let orderedAll = ActivityDashboardView.filterAndSortDnsEntries(
            [legacyFake, legacyHost, rich, secondResolved],
            category: .all,
            query: ""
        )
        XCTAssertEqual(
            orderedAll.map(\.domain),
            ["api.example.com", "second.example.net", "router.lan", "proxy-only.example.org"]
        )

        // Correlated Fake-IP on a Real-IP Cache entry must also appear under Fake-IP Pool, ahead of
        // pure Fake-IP entries.
        let fakePoolRows = ActivityDashboardView.filterAndSortDnsEntries(
            [legacyFake, legacyHost, rich, secondResolved],
            category: .fakeIpPool,
            query: ""
        )
        XCTAssertEqual(fakePoolRows.map(\.domain), ["api.example.com", "proxy-only.example.org"])

        // Search must match answering server and resolved result IPs.
        let byServer = ActivityDashboardView.filterAndSortDnsEntries(
            [legacyFake, legacyHost, rich, secondResolved],
            category: .all,
            query: "adguard-dns"
        )
        XCTAssertEqual(byServer.map(\.domain), ["second.example.net"])

        let byFakeIp = ActivityDashboardView.filterAndSortDnsEntries(
            [legacyFake, legacyHost, rich, secondResolved],
            category: .all,
            query: "198.18.0.42"
        )
        XCTAssertEqual(byFakeIp.map(\.domain), ["api.example.com"])
    }
    #endif
}
