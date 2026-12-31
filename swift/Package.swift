// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "VelumApple",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
        .tvOS(.v18),
    ],
    products: [
        .library(name: "SharedUI", targets: ["SharedUI"]),
        .library(name: "VelumMac", targets: ["VelumMac"]),
        .library(name: "VelumPacketTunnel", targets: ["VelumPacketTunnel"]),
    ],
    targets: [
        .target(name: "SharedUI", path: "SharedUI"),
        .target(name: "VelumMac", dependencies: ["SharedUI"], path: "VelumMac"),
        .target(name: "VelumPacketTunnel", path: "VelumPacketTunnel"),
    ]
)
