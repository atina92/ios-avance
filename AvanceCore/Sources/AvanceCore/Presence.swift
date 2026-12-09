import Foundation

// Présence (lot 1.5) : machine d'états du Mac et suivi des défis.
//
// Présent --(2 défis manqués de suite)--> Doute --(10 s sans retour à Présent)--> Verrouillé
// Doute --(3 défis réussis de suite)--> Présent
// Verrouillé ne sort que par un déverrouillage fait par l'utilisateur lui-même (mot de passe macOS).
// L'agent ne déverrouille jamais [E2] : la machine n'a aucune sortie « déverrouiller ».
//
// Au démarrage et après un déverrouillage manuel, on part en Doute avec un délai plus long
// (startupGrace) : le temps que le BLE se reconnecte et que le handshake se fasse.

public struct PresenceConfig: Equatable, Sendable {
    public var challengeInterval: TimeInterval = 2
    public var responseDeadline: TimeInterval = 1
    public var missesToDoubt = 2
    public var doubtDuration: TimeInterval = 10
    public var successesToPresent = 3
    public var startupGrace: TimeInterval = 30
    /// Réponse reçue avec un RSSI plus faible que ce seuil = iPhone trop loin, compté comme manqué.
    public var minimumRSSI = -80
    /// Pause locale maximale [D1].
    public var maxPause: TimeInterval = 30 * 60

    public init() {}
    public static let `default` = PresenceConfig()
}

public enum PresenceState: Equatable, Sendable {
    case present
    /// Verrouillage prévu à `lockAt` si l'iPhone ne revient pas.
    case doubt(lockAt: TimeInterval)
    case locked
    case paused(until: TimeInterval)
}

public enum PresenceEvent: Equatable, Sendable {
    /// Écho valide reçu à temps. `rssi` mesuré par le Mac, nil si inconnu.
    case challengeAnswered(rssi: Int?)
    /// Pas de réponse à temps, réponse fausse, échec de déchiffrement ou pas de connexion.
    case challengeMissed
    /// Passage du temps (vérifie l'échéance de Doute et de pause).
    case tick
    /// L'utilisateur a déverrouillé la session lui-même.
    case screenUnlockedByUser
    /// Pause demandée après authentification macOS. Bornée à maxPause.
    case pause(TimeInterval)
}

public struct PresenceMachine {
    public let config: PresenceConfig
    public private(set) var state: PresenceState
    private var misses = 0
    private var successes = 0

    public init(config: PresenceConfig = .default, now: TimeInterval) {
        self.config = config
        self.state = .doubt(lockAt: now + config.startupGrace)
    }

    /// Applique un événement. Renvoie true quand il faut verrouiller maintenant
    /// (une seule fois, au passage dans l'état Verrouillé).
    @discardableResult
    public mutating func handle(_ event: PresenceEvent, now: TimeInterval) -> Bool {
        // Fin de pause : retour en Doute, l'iPhone doit refaire ses preuves.
        if case .paused(let until) = state, now >= until {
            enterDoubt(lockAt: now + config.doubtDuration)
        }

        switch (state, event) {
        case (.locked, .screenUnlockedByUser):
            enterDoubt(lockAt: now + config.startupGrace)
        case (.locked, _), (.paused, .challengeAnswered), (.paused, .challengeMissed), (.paused, .tick):
            break

        case (.present, .pause(let duration)), (.doubt, .pause(let duration)), (.paused, .pause(let duration)):
            let bounded = min(max(duration, 0), config.maxPause)
            state = .paused(until: now + bounded)

        case (_, .challengeAnswered(let rssi)):
            if let rssi, rssi < config.minimumRSSI {
                recordMiss(now: now)
            } else {
                recordSuccess()
            }
        case (_, .challengeMissed):
            recordMiss(now: now)
        case (_, .tick), (_, .screenUnlockedByUser):
            break
        }

        if case .doubt(let lockAt) = state, now >= lockAt {
            state = .locked
            misses = 0
            successes = 0
            return true
        }
        return false
    }

    private mutating func recordSuccess() {
        misses = 0
        successes += 1
        if case .doubt = state, successes >= config.successesToPresent {
            state = .present
        }
    }

    private mutating func recordMiss(now: TimeInterval) {
        successes = 0
        misses += 1
        if case .present = state, misses >= config.missesToDoubt {
            enterDoubt(lockAt: now + config.doubtDuration)
        }
    }

    private mutating func enterDoubt(lockAt: TimeInterval) {
        state = .doubt(lockAt: lockAt)
        misses = 0
        successes = 0
    }
}

/// Défis du Mac [S1] : 16 octets aléatoires, un seul en cours, réponse acceptée une fois,
/// en moins de `deadline` secondes, et seulement si elle est identique au défi.
public struct ChallengeTracker {
    public static let size = 16
    public let deadline: TimeInterval
    private var outstanding: (value: [UInt8], issuedAt: TimeInterval)?

    public init(deadline: TimeInterval = PresenceConfig.default.responseDeadline) {
        self.deadline = deadline
    }

    public var hasOutstanding: Bool { outstanding != nil }

    /// Nouveau défi. Un défi précédent non résolu doit d'abord passer par `expire`.
    public mutating func issue(now: TimeInterval) -> Data {
        var rng = SystemRandomNumberGenerator()
        let value = (0..<Self.size).map { _ in UInt8.random(in: .min ... .max, using: &rng) }
        outstanding = (value, now)
        return Data(value)
    }

    /// true si `echo` répond correctement et à temps au défi en cours. Le défi est consommé dans tous les cas.
    public mutating func verify(_ echo: Data, now: TimeInterval) -> Bool {
        guard let current = outstanding else { return false }
        outstanding = nil
        let elapsed = now - current.issuedAt
        guard elapsed >= 0, elapsed < deadline else { return false }
        return Self.constantTimeEquals([UInt8](echo), current.value)
    }

    /// true si un défi en cours a dépassé son délai (il est alors retiré : défi manqué).
    public mutating func expire(now: TimeInterval) -> Bool {
        guard let current = outstanding else { return false }
        let elapsed = now - current.issuedAt
        guard elapsed >= deadline || elapsed < 0 else { return false }
        outstanding = nil
        return true
    }

    /// Abandonne le défi en cours (déconnexion) : renvoie true s'il y en avait un.
    public mutating func cancel() -> Bool {
        defer { outstanding = nil }
        return outstanding != nil
    }

    static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}
