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
        .executable(name: "VelumApp", targets: ["VelumApp"]),
        .library(name: "VelumPacketTunnel", targets: ["VelumPacketTunnel"]),
    ],
    targets: [
        .target(name: "SharedUI", path: "SharedUI"),
        .target(name: "VelumMac", dependencies: ["SharedUI"], path: "VelumMac"),
        .executableTarget(
            name: "VelumApp",
            dependencies: ["VelumMac", "SharedUI"],
            path: "VelumApp"
        ),
        .target(
            name: "VelumPacketTunnel",
            dependencies: ["SharedUI"],
            path: "VelumPacketTunnel"
        ),
        .testTarget(
            name: "VelumAppleTests",
            dependencies: ["SharedUI", "VelumMac", "VelumPacketTunnel"],
            path: "Tests/VelumAppleTests"
        ),
    ]
)
