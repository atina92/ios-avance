import Foundation

// État de la session macOS envoyé à l'iPhone (trame macState, chiffrée sur le canal).
//
// Le Mac l'envoie juste après chaque handshake réussi, puis à chaque verrouillage ou
// déverrouillage de la session. C'est une information d'affichage pour l'iPhone :
// elle ne déclenche jamais rien côté Mac, et aucun chemin ne déverrouille le Mac [E2].
//
// Clair de 16 octets : octet 0 = état (0 déverrouillé, 1 verrouillé), octets 1..15 à zéro.
// Toute autre valeur est rejetée [E6].

public enum MacStateError: Error, Equatable, Sendable {
    case invalidSize
    case unknownState(UInt8)
    case nonZeroPadding
}

public enum MacLockState: UInt8, Equatable, Sendable {
    case unlocked = 0
    case locked = 1

    public static let plaintextSize = 16

    public var plaintext: Data {
        Data([rawValue]) + Data(repeating: 0, count: Self.plaintextSize - 1)
    }

    public init(plaintext: Data) throws {
        let bytes = [UInt8](plaintext)
        guard bytes.count == Self.plaintextSize else { throw MacStateError.invalidSize }
        guard bytes.dropFirst().allSatisfy({ $0 == 0 }) else { throw MacStateError.nonZeroPadding }
        guard let state = MacLockState(rawValue: bytes[0]) else { throw MacStateError.unknownState(bytes[0]) }
        self = state
    }
}
