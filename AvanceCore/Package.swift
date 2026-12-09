// swift-tools-version: 5.9
// AvanceCore : protocole et crypto partagés entre l'app iOS et l'agent macOS.
// Règle du projet : aucune dépendance externe (CryptoKit et Foundation seulement).
import PackageDescription

let package = Package(
    name: "AvanceCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "AvanceCore", targets: ["AvanceCore"]),
    ],
    targets: [
        .target(name: "AvanceCore"),
        .testTarget(name: "AvanceCoreTests", dependencies: ["AvanceCore"]),
    ]
)
