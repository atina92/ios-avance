import Foundation

/// Horloge injectée dans tout le code qui dépend du temps (expiration du QR,
/// délai de réponse au défi, fenêtre de Doute). En test, on la remplace par une
/// horloge manuelle : les tests de délais sont instantanés et reproductibles.
///
/// Le temps est un nombre de secondes **monotone** : il ne recule jamais et ne
/// bouge pas si quelqu'un change l'heure du système. Un processus local ne peut
/// donc pas prolonger un QR ou une fenêtre de Doute en reculant l'horloge du Mac.
public protocol Clock {
    /// Secondes depuis une origine arbitraire. Seules les différences ont un sens.
    func now() -> TimeInterval
}

/// Horloge réelle : CLOCK_MONOTONIC de Darwin, qui continue de compter pendant
/// la veille (contrairement à `ProcessInfo.systemUptime`).
public struct SystemClock: Clock {
    public init() {}

    public func now() -> TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000
    }
}
