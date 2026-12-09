import Foundation
import os

/// Journal des étapes (connexion, handshake, défis), affiché à l'écran et dans la console Xcode.
/// [I3] On n'y écrit que des étapes et des erreurs : jamais de clé, de secret, de défi ni de QR.
final class EventLog: ObservableObject {
    static let shared = EventLog()

    @Published private(set) var lines: [String] = []
    private let logger = Logger(subsystem: "fr.m2.avance.ios", category: "journal")
    private let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    func add(_ text: String) {
        logger.notice("\(text, privacy: .public)")
        let line = "\(formatter.string(from: Date())) \(text)"
        if Thread.isMainThread {
            append(line)
        } else {
            DispatchQueue.main.async { self.append(line) }
        }
    }

    private func append(_ line: String) {
        lines.append(line)
        if lines.count > 200 { lines.removeFirst(lines.count - 200) }
    }
}

/// Raccourci : `journal("…")`.
func journal(_ text: String) {
    EventLog.shared.add(text)
}
