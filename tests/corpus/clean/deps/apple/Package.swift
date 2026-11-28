// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "ShopKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "ShopKit", targets: ["ShopKit"]),
    ],
    dependencies: [
        // .package(url: "https://github.com/example/experimental.git", branch: "main"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.6.2"),
        .package(
            url: "https://github.com/apple/swift-collections.git",
            "1.1.0"..<"2.0.0"
        ),
        .package(url: "https://github.com/pointfreeco/swift-snapshot-testing", exact: "1.17.6"),
        .package(path: "../ShopCore"),
    ],
    targets: [
        .target(
            name: "ShopKit",
            dependencies: [
                .product(name: "Logging", package: "swift-log"),
                .product(name: "Collections", package: "swift-collections"),
                "ShopCore",
            ]
        ),
        .testTarget(
            name: "ShopKitTests",
            dependencies: [
                "ShopKit",
                .product(name: "SnapshotTesting", package: "swift-snapshot-testing"),
            ]
        ),
    ]
)
