// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "watchd",
    platforms: [
        .macOS(.v11) // CoreBluetooth central role
    ],
    targets: [
        .executableTarget(
            name: "watchd",
            path: "Sources/watchd",
            linkerSettings: [
                // Embed Info.plist into the __TEXT,__info_plist section so TCC can
                // read NSBluetoothAlwaysUsageDescription. A bare CLI executable has
                // no bundle Info.plist; without this, CoreBluetooth is blocked and
                // the central manager silently hangs in the .unknown state.
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", "Info.plist"
                ])
            ]
        )
    ]
)
