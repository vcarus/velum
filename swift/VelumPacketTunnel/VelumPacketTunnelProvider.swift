import Foundation
#if canImport(NetworkExtension)
import NetworkExtension
#endif

/// Input parameters for constructing `NEPacketTunnelNetworkSettings` in the reserved Milestone 4
/// iOS/tvOS `VelumPacketTunnel` extension (V001).
public struct VelumTunnelSettingsInput: Sendable, Equatable {
    public var tunnelRemoteAddress: String
    public var ipv4Address: String
    public var ipv4SubnetMask: String
    public var ipv6Enabled: Bool
    public var ipv6Address: String
    public var ipv6PrefixLength: Int
    public var mtu: Int
    public var dnsServers: [String]
    public var includeAllNetworks: Bool
    public var enforceRoutes: Bool

    public init(
        tunnelRemoteAddress: String = "198.18.0.1",
        ipv4Address: String = "198.18.0.1",
        ipv4SubnetMask: String = "255.254.0.0",
        ipv6Enabled: Bool = false,
        ipv6Address: String = "fd00:198:18::1",
        ipv6PrefixLength: Int = 48,
        mtu: Int = 4064,
        dnsServers: [String] = ["198.18.0.2"],
        includeAllNetworks: Bool = true,
        enforceRoutes: Bool = true
    ) {
        self.tunnelRemoteAddress = tunnelRemoteAddress
        self.ipv4Address = ipv4Address
        self.ipv4SubnetMask = ipv4SubnetMask
        self.ipv6Enabled = ipv6Enabled
        self.ipv6Address = ipv6Address
        self.ipv6PrefixLength = ipv6PrefixLength
        self.mtu = mtu
        self.dnsServers = dnsServers
        self.includeAllNetworks = includeAllNetworks
        self.enforceRoutes = enforceRoutes
    }
}

#if canImport(NetworkExtension)
/// Builds `NEPacketTunnelNetworkSettings` and applies platform-gated leak-prevention protocol
/// flags across iOS, macOS, and tvOS (V001).
public enum VelumTunnelConfigurationBuilder {
    /// Constructs `NEPacketTunnelNetworkSettings` assigning the Fake-IP `198.18.0.1/15` interface,
    /// optional IPv6 `fd00:198:18::1/48` address, full-domain DNS capture (`matchDomains = [""]`),
    /// and configured `mtu`.
    public static func buildNetworkSettings(
        from input: VelumTunnelSettingsInput = VelumTunnelSettingsInput()
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: input.tunnelRemoteAddress
        )
        settings.mtu = NSNumber(value: input.mtu)

        let ipv4 = NEIPv4Settings(
            addresses: [input.ipv4Address],
            subnetMasks: [input.ipv4SubnetMask]
        )
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        if input.ipv6Enabled {
            let ipv6 = NEIPv6Settings(
                addresses: [input.ipv6Address],
                networkPrefixLengths: [NSNumber(value: input.ipv6PrefixLength)]
            )
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        }

        let dns = NEDNSSettings(servers: input.dnsServers)
        // Empty string forces all DNS queries onto the tunnel resolver instead of leaking to ISP.
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        return settings
    }

    /// Applies Apple `NEVPNProtocol` leak-prevention properties while respecting tvOS API
    /// availability: Apple marks `includeAllNetworks` `API_UNAVAILABLE(tvos)`, so tvOS relies on
    /// `enforceRoutes = true` instead (V001).
    public static func applyProtocolHardening(
        to protocolConfig: NEVPNProtocol,
        input: VelumTunnelSettingsInput = VelumTunnelSettingsInput()
    ) {
        #if os(iOS) || os(macOS)
        protocolConfig.includeAllNetworks = input.includeAllNetworks
        protocolConfig.enforceRoutes = input.enforceRoutes
        #elseif os(tvOS)
        protocolConfig.enforceRoutes = input.enforceRoutes
        #endif
    }
}

/// Reserved Milestone 4 `NEPacketTunnelProvider` scaffold bridging `packetFlow` into the in-process
/// Rust `velum_engine` static library once paid Apple Developer Program entitlements are enabled
/// (V001).
open class VelumPacketTunnelProvider: NEPacketTunnelProvider {
    private var tunnelSettingsInput = VelumTunnelSettingsInput()

    open override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        if let rawMtu = options?["mtu"] as? NSNumber {
            tunnelSettingsInput.mtu = rawMtu.intValue
        }
        if let ipv6Flag = options?["ipv6_vif"] as? NSNumber {
            tunnelSettingsInput.ipv6Enabled = ipv6Flag.boolValue
        }

        let networkSettings = VelumTunnelConfigurationBuilder.buildNetworkSettings(
            from: tunnelSettingsInput
        )
        // NEPacketTunnelProvider's Objective-C override omits @Sendable on completionHandler.
        nonisolated(unsafe) let finish = completionHandler
        setTunnelNetworkSettings(networkSettings) { error in
            finish(error)
        }
    }

    open override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        _ = reason
        completionHandler()
    }

    open override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        // Milestone 4 binds this IPC channel to the in-process `velum-control` RPC handler so the
        // container iOS/tvOS app talks to the extension with the exact same JSON schema (V001).
        completionHandler?(messageData)
    }
}
#endif
