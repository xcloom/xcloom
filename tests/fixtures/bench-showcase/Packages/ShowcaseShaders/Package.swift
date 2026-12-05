// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "ShowcaseShaders",
    platforms: [
        .iOS(.v17),
    ],
    products: [
        .library(
            name: "ShowcaseShaders",
            targets: ["ShowcaseShaders"]
        ),
    ],
    targets: [
        .target(
            name: "ShowcaseShaders",
            resources: [
                .process("RippleShader.metal"),
            ]
        ),
    ]
)
