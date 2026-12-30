// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "nist-sp-800-38d",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "NIST SP 800-38D", targets: ["NIST SP 800-38D"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/cardinal", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-sp-800", branch: "main"),
        .package(url: "https://github.com/rule-codes/nist-fips-197", branch: "main"),
        .package(url: "https://github.com/rule-codes/cpu", branch: "main"),
    ],
    targets: [
        .target(
            name: "NIST SP 800-38D",
            dependencies: [
                .product(name: "NIST SP 800", package: "nist-sp-800"),
                .product(name: "NIST FIPS 197", package: "nist-fips-197"),
                .product(name: "CPU", package: "cpu"),
                .product(name: "Cardinal", package: "cardinal"),
            ]
        ),
        .testTarget(
            name: "NIST SP 800-38D Tests",
            dependencies: [
                .target(name: "NIST SP 800-38D"),
                .product(name: "Cardinal", package: "cardinal"),
            ],
            exclude: ["Fixtures"]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
