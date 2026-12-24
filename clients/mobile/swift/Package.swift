// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Oluso",
    platforms: [.iOS(.v15), .macOS(.v12), .tvOS(.v15), .watchOS(.v8)],
    products: [.library(name: "Oluso", targets: ["Oluso"])],
    targets: [
        .target(name: "Oluso"),
        .testTarget(name: "OlusoTests", dependencies: ["Oluso"]),
    ]
)
