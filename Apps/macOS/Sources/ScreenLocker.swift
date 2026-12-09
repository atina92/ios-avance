import CoreGraphics
import Darwin
import Foundation
import os

/// Verrouillage et contrôles des réglages macOS.
///
/// [E2] Il n'existe ici, et nulle part dans l'agent, aucune fonction qui déverrouille :
/// seul l'utilisateur, avec son mot de passe, sort de l'écran verrouillé.
/// [E5] Tout fonctionne avec les droits de l'utilisateur, sans root ni outil privilégié.
enum ScreenLocker {
    private static let log = Logger(subsystem: "fr.m2.avance.mac", category: "lock")

    /// Verrouille vraiment la session, puis éteint l'écran.
    ///
    /// [D6] `pmset displaysleepnow` seul ne fait qu'éteindre l'écran : la session n'est
    /// verrouillée que si « Exiger le mot de passe… » vaut « Immédiatement ». Avec un délai
    /// (réglage par défaut fréquent), le Mac se met en veille mais reste ouvert.
    /// On appelle donc d'abord la fonction qu'utilise le menu Pomme > Verrouiller l'écran
    /// (⌃⌘Q) : `SACLockScreenImmediate`, qui verrouille quel que soit ce réglage.
    static func lock() {
        log.notice("verrouillage demandé")
        if lockScreenImmediate() {
            journal("Verrouillage : session verrouillée (SACLockScreenImmediate)")
        } else {
            journal("Verrouillage : SACLockScreenImmediate indisponible, repli sur la veille de l'écran")
        }
        run("/usr/bin/pmset", ["displaysleepnow"])
    }

    /// `SACLockScreenImmediate` vient du framework privé login.framework (celui du menu
    /// Pomme). Chargé dynamiquement : s'il disparaît dans une future version de macOS,
    /// l'agent ne plante pas, il renvoie false et on retombe sur la veille de l'écran.
    /// [E5] Aucun droit particulier : l'appel agit sur la session de l'utilisateur courant.
    private static func lockScreenImmediate() -> Bool {
        typealias LockFunction = @convention(c) () -> Int32
        let path = "/System/Library/PrivateFrameworks/login.framework/Versions/Current/login"
        guard let handle = dlopen(path, RTLD_LAZY) else {
            log.error("login.framework introuvable")
            return false
        }
        guard let symbol = dlsym(handle, "SACLockScreenImmediate") else {
            log.error("SACLockScreenImmediate introuvable")
            return false
        }
        let lockNow = unsafeBitCast(symbol, to: LockFunction.self)
        let status = lockNow()
        if status != 0 { log.error("SACLockScreenImmediate a renvoyé \(status)") }
        return status == 0
    }

    /// true si la session est verrouillée (clé CGSSessionScreenIsLocked de la session courante).
    static func isSessionLocked() -> Bool {
        guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
    }

    /// [D6] Après un verrouillage, vérifie qu'il a vraiment pris. Sinon, seconde tentative,
    /// puis `onFailure` pour alerter l'utilisateur si la session n'est toujours pas verrouillée.
    static func verifyLock(after delay: TimeInterval = 3, onFailure: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
            guard !isSessionLocked() else { return }
            log.error("verrouillage non effectif, seconde tentative")
            journal("Verrouillage non constaté après \(Int(delay)) s, seconde tentative")
            _ = lockScreenImmediate()
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                if !isSessionLocked() { onFailure() }
            }
        }
    }

    // MARK: - Contrôles au démarrage

    enum PasswordDelay: Equatable {
        case immediate
        case delayed(String)
        case off
        case unknown
    }

    /// [D6] Lit le réglage « Exiger le mot de passe » via `sysadminctl -screenLock status`
    /// (pas besoin d'être administrateur pour lire le statut).
    static func passwordDelay() -> PasswordDelay {
        guard let raw = run("/usr/sbin/sysadminctl", ["-screenLock", "status"]) else {
            journal("Contrôle D6 : sysadminctl n'a pas pu être lancé")
            return .unknown
        }
        // Sortie brute dans le journal tant qu'on calibre l'analyse (aucune donnée sensible).
        journal("Contrôle D6 : sysadminctl répond « \(raw.trimmingCharacters(in: .whitespacesAndNewlines).suffix(160)) »")
        let output = raw.lowercased()
        if output.contains("immediate") || output.contains("delay is 0 second") { return .immediate }
        if output.contains("screenlock is off") { return .off }
        if let range = output.range(of: "delay is ") {
            return .delayed(String(output[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return .unknown
    }

    /// [S5] true si un verrouillage par inactivité existe (économiseur ou mise en veille de l'écran).
    static func idleLockEnabled() -> Bool? {
        let saver = run("/usr/bin/defaults", ["-currentHost", "read", "com.apple.screensaver", "idleTime"])
            .flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        if let saver, saver > 0 { return true }

        guard let pm = run("/usr/bin/pmset", ["-g"]) else { return saver == nil ? nil : false }
        for line in pm.split(separator: "\n") {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            if parts.count >= 2, parts[0] == "displaysleep", let minutes = Int(parts[1]) {
                return minutes > 0
            }
        }
        return saver == nil ? nil : false
    }

    /// Lance un outil système et renvoie stdout + stderr. Chemins absolus, arguments fixes :
    /// aucune entrée extérieure n'arrive jusqu'ici.
    @discardableResult
    private static func run(_ path: String, _ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
        } catch {
            log.error("échec de \(path, privacy: .public)")
            return nil
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(data: data, encoding: .utf8)
    }
}
