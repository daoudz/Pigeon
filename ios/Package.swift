// swift-tools-version: 5.10
import Foundation
import PackageDescription

var testSwiftSettings: [SwiftSetting] = []
#if os(macOS)
let cltTestingPluginDir = "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"
let developerDir = ProcessInfo.processInfo.environment["DEVELOPER_DIR"] ?? ""
let usingCommandLineTools = developerDir.contains("CommandLineTools")
    || (!developerDir.contains("Xcode") && !FileManager.default.fileExists(atPath: "/Applications/Xcode.app"))
if usingCommandLineTools && FileManager.default.fileExists(atPath: "\(cltTestingPluginDir)/libTestingMacros.dylib") {
    testSwiftSettings.append(.unsafeFlags(["-plugin-path", cltTestingPluginDir]))
}
#endif

let package = Package(
    name: "Pigeon",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "PigeonCore", targets: ["PigeonCore"]),
        .library(name: "PigeonUI", targets: ["PigeonUI"])
    ],
    targets: [
        .target(
            name: "PigeonCore",
            path: "Sources/PigeonCore"
        ),
        .target(
            name: "PigeonUI",
            dependencies: ["PigeonCore"],
            path: "Sources/PigeonUI"
        ),
        .testTarget(
            name: "PigeonTests",
            dependencies: ["PigeonCore", "PigeonUI"],
            path: "Tests/PigeonTests",
            swiftSettings: testSwiftSettings
        )
    ]
)
