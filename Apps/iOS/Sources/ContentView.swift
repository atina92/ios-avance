import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: PhoneModel
    @ObservedObject private var log = EventLog.shared
    @State private var showScanner = false

    var body: some View {
        NavigationStack {
            List {
                Section("État") {
                    Label(statusText, systemImage: statusIcon)
                        .foregroundStyle(statusColor)
                    if let since = model.macLockedSince {
                        let time = since.formatted(date: .omitted, time: .standard)
                        VStack(alignment: .leading, spacing: 4) {
                            Label(model.macLockConfirmed ? "Mac verrouillé" : "Mac probablement verrouillé",
                                  systemImage: "lock.fill")
                                .foregroundStyle(.orange)
                            Text(model.macLockConfirmed
                                 ? "Verrouillé depuis \(time), confirmé par le Mac. Disparaît quand le Mac est déverrouillé."
                                 : "Lien perdu à \(time). Sans votre iPhone, le Mac se verrouille environ 15 s plus tard, sauf s'il était en pause.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let date = model.lastChallengeAt {
                        LabeledContent("Dernier défi", value: date.formatted(date: .omitted, time: .standard))
                    }
                    if !model.hardwareBacked {
                        Label("Pas de Secure Enclave : clé logicielle (mode test)", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                }

                Section {
                    if model.isPaired {
                        Button("Désappairer (Face ID)", role: .destructive) { model.unpair() }
                    } else if model.isPairingPending {
                        Text("QR lu. Laissez l'app ouverte près du Mac, la connexion se fait seule.")
                        Button("Annuler l'appairage", role: .cancel) { model.cancelPairing() }
                    } else {
                        Button("Scanner le QR du Mac") { showScanner = true }
                    }
                } footer: {
                    Text("L'app peut rester en arrière-plan, iPhone verrouillé dans la poche. Si vous la quittez de force, le Mac se verrouille.")
                }

                Section("Journal") {
                    ForEach(Array(log.lines.suffix(40).enumerated().reversed()), id: \.offset) { _, line in
                        Text(line).font(.system(.caption2, design: .monospaced))
                    }
                }
            }
            .navigationTitle("Avance")
            .sheet(isPresented: $showScanner) {
                QRScannerView { code in
                    showScanner = false
                    model.startPairing(qrString: code)
                }
                .ignoresSafeArea()
            }
            .alert("Erreur", isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.errorMessage = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(model.errorMessage ?? "")
            }
        }
    }

    private var statusText: String {
        switch model.status {
        case .unpaired: return "Non appairé"
        case .waitingForMac: return "En attente du Mac"
        case .handshaking: return "Connexion sécurisée en cours"
        case .secured: return "Connecté au Mac, présence active"
        }
    }

    private var statusIcon: String {
        switch model.status {
        case .unpaired: return "link.badge.plus"
        case .waitingForMac: return "antenna.radiowaves.left.and.right"
        case .handshaking: return "lock.rotation"
        case .secured: return "lock.shield"
        }
    }

    private var statusColor: Color {
        model.status == .secured ? .green : .secondary
    }
}
