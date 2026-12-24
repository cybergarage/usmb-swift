// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "USMB",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "USMB", targets: ["USMB"]), .executable(name: "usmb", targets: ["USMBCLI"]), .executable(name: "usmbsearch", targets: ["USMBSearchCLI"])],
    targets: [.target(name: "USMB"), .executableTarget(name: "USMBCLI", dependencies: ["USMB"]),
              .executableTarget(name: "USMBSearchCLI", dependencies: ["USMB"]), .testTarget(name: "USMBSearchCLITests", dependencies: ["USMBSearchCLI", "USMB"]),
              .testTarget(name: "USMBTests", dependencies: ["USMB"])]
)
