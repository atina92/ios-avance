import AppKit
import AvanceCore
import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI

/// Agent macOS : une fenêtre principale (ouverte au lancement, icône dans le Dock)
/// et une icône de barre de menus.
/// [E4] Aucun port réseau, aucun service XPC : la seule interface est cette UI.
@main
struct AvanceAgentApp: App {
    @StateObject private var model = AgentModel()
    @StateObject private var log = EventLog.shared

    var body: some Scene {
        Window("Avance Agent", id: "main") {
            MainView()
                .environmentObject(model)
                .environmentObject(log)
        }
        .defaultSize(width: 520, height: 640)

        MenuBarExtra {
            MenuContent()
                .environmentObject(model)
        } label: {
            Image(systemName: model.menuIcon)
        }
    }
}

extension AgentModel {
    var stateText: String {
        guard let presence else { return isPaired ? "Démarrage…" : "Non appairé" }
        switch presence {
        case .present: return "Présent"
        case .doubt: return "Doute : verrouillage si l'iPhone ne répond pas"
        case .locked: return "Verrouillé"
        case .paused: return "En pause"
        }
    }

    var connectionText: String {
        if isSecured { return "iPhone connecté, canal chiffré" }
        if isConnected { return "Connexion en cours…" }
        return "iPhone hors de portée"
    }

    var menuIcon: String {
        switch presence {
        case .present: return "lock.shield"
        case .doubt: return "exclamationmark.shield"
        case .locked: return "lock.fill"
        case .paused: return "pause.circle"
        case nil: return "iphone.slash"
        }
    }
}

struct MainView: View {
    @EnvironmentObject private var model: AgentModel
    @EnvironmentObject private var log: EventLog

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox("État") {
                VStack(alignment: .leading, spacing: 6) {
                    Label(model.stateText, systemImage: model.menuIcon).font(.title3)
                    if model.isPaired {
                        Text(model.connectionText)
                        if let rssi = model.lastRSSI { Text("RSSI \(rssi) dBm").foregroundStyle(.secondary) }
                    }
                    if !model.hardwareBacked {
                        Text("Pas de Secure Enclave : clé logicielle").foregroundStyle(.orange)
                    }
                    ForEach(model.warnings, id: \.self) { Text("⚠️ \($0)").foregroundStyle(.orange) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            if model.isPaired {
                HStack {
                    Button("Pause 30 min…") { model.pause() }
                    Button("Désappairer l'iPhone…") { model.unpairLocally() }
                }
            } else {
                GroupBox("Appairage") {
                    PairingPanel().frame(maxWidth: .infinity)
                }
            }

            GroupBox("Journal") {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(Array(log.lines.enumerated()), id: \.offset) { index, line in
                                Text(line).font(.system(.caption, design: .monospaced)).id(index)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                    }
                    .onChange(of: log.lines.count) { _, count in
                        if count > 0 { proxy.scrollTo(count - 1, anchor: .bottom) }
                    }
                }
                .frame(minHeight: 180)
            }
        }
        .padding(20)
        .frame(minWidth: 460)
    }
}

/// QR valable 60 s, à scanner avec l'app iOS.
struct PairingPanel: View {
    @EnvironmentObject private var model: AgentModel

    var body: some View {
        VStack(spacing: 12) {
            if let qr = model.qrString, let image = Self.qrImage(qr) {
                Text("Scannez ce code avec l'app Avance sur l'iPhone")
                Image(nsImage: image)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 240, height: 240)
                Text("Valable 60 secondes, une seule fois.").foregroundStyle(.secondary)
            } else {
                Button("Afficher un QR d'appairage") { model.showPairingQR() }
                    .controlSize(.large)
            }
        }
        .padding(8)
    }

    static func qrImage(_ text: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let cgImage = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return NSImage(cgImage: cgImage, size: NSSize(width: output.extent.width, height: output.extent.height))
    }
}

struct MenuContent: View {
    @EnvironmentObject private var model: AgentModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.stateText)
        if model.isPaired { Text(model.connectionText) }
        Divider()
        Button("Ouvrir la fenêtre Avance") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        if model.isPaired {
            Button("Pause 30 min (mot de passe)…") { model.pause() }
        }
        Divider()
        Button("Quitter") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }
}
