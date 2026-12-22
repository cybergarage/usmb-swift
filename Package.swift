// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "USMB",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "USMB", targets: ["USMB"])],
    targets: [.target(name: "USMB"), .testTarget(name: "USMBTests", dependencies: ["USMB"])]
)
