import CryptoKit
import Foundation

// QR d'appairage (lot 1.2).
//
// Le Mac affiche un QR qui contient :
//   octet  0       version            (UInt8, = 1)
//   octets 1..65   clé publique d'identité du Mac (P-256, X9.63 non compressée)
//   octets 66..97  secret d'appairage ps (32 octets aléatoires, usage unique)
// encodé en base64url sans « = », précédé de "avance1:".
//
// [I6] Le QR ne contient aucun secret durable : la clé est publique, et ps ne
// sert qu'une fois, pendant 60 s au plus. C'est le Mac qui fait foi pour
// l'expiration, car c'est lui qui garde ps (PairingOffer).
//
// [S4] L'iPhone garde la clé du Mac lue dans le QR, canal visuel qu'un attaquant
// BLE ne contrôle pas, et refuse tout handshake signé par une autre clé
// (PairingPayload.verifyMacIdentity). ps sert ensuite à la confirmation de clé
// (lot 1.3) : un attaquant qui n'a pas vu le QR ne peut pas la produire.

public enum PairingError: Error, Equatable, Sendable {
    case invalidFormat
    case invalidPublicKey
    case expired
    case alreadyUsed
    case macIdentityMismatch
}

/// Contenu du QR, tel que l'iPhone le lit.
public struct PairingPayload {
    public static let version: UInt8 = 1
    public static let prefix = "avance1:"
    public static let secretSize = 32
    static let publicKeySize = 65
    static let encodedSize = 1 + publicKeySize + secretSize

    public let macIdentityKey: P256.Signing.PublicKey
    public let pairingSecret: SymmetricKey

    init(macIdentityKey: P256.Signing.PublicKey, pairingSecret: SymmetricKey) {
        self.macIdentityKey = macIdentityKey
        self.pairingSecret = pairingSecret
    }

    /// Lit le texte du QR scanné. Toute entrée invalide lève PairingError, sans planter.
    public init(qrString: String) throws {
        guard qrString.hasPrefix(Self.prefix) else { throw PairingError.invalidFormat }
        let body = String(qrString.dropFirst(Self.prefix.count))
        guard let data = Base64URL.decode(body), data.count == Self.encodedSize else {
            throw PairingError.invalidFormat
        }
        let bytes = [UInt8](data)
        guard bytes[0] == Self.version else { throw PairingError.invalidFormat }

        let keyBytes = Data(bytes[1...Self.publicKeySize])
        let secretBytes = Data(bytes[(1 + Self.publicKeySize)...])
        do {
            // CryptoKit vérifie que le point est bien sur la courbe P-256.
            macIdentityKey = try P256.Signing.PublicKey(x963Representation: keyBytes)
        } catch {
            throw PairingError.invalidPublicKey
        }
        pairingSecret = SymmetricKey(data: secretBytes)
    }

    /// Texte à mettre dans le QR.
    public var qrString: String {
        var bytes = Data([Self.version])
        bytes.append(macIdentityKey.x963Representation)
        pairingSecret.withUnsafeBytes { bytes.append(contentsOf: $0) }
        return Self.prefix + Base64URL.encode(bytes)
    }

    /// [S4] À appeler par l'iPhone sur la clé qui signe le handshake d'appairage.
    public func verifyMacIdentity(_ received: P256.Signing.PublicKey) throws {
        // Clés publiques : une comparaison ordinaire suffit, rien de secret ici.
        guard received.x963Representation == macIdentityKey.x963Representation else {
            throw PairingError.macIdentityMismatch
        }
    }
}

/// Offre d'appairage côté Mac : un secret frais, valable 60 s, utilisable une fois.
public final class PairingOffer {
    public static let validity: TimeInterval = 60

    public let macIdentityKey: P256.Signing.PublicKey
    private var secret: SymmetricKey?
    private let issuedAt: TimeInterval
    private let clock: any Clock

    public init(macIdentityKey: P256.Signing.PublicKey, clock: any Clock) {
        self.macIdentityKey = macIdentityKey
        self.secret = SymmetricKey(size: .bits256) // CSPRNG système
        self.clock = clock
        self.issuedAt = clock.now()
    }

    /// Texte du QR, ou nil quand l'offre est expirée ou consommée : le Mac
    /// n'affiche alors plus rien et doit créer une nouvelle offre.
    public var qrString: String? {
        guard isFresh, let secret else { return nil }
        return PairingPayload(macIdentityKey: macIdentityKey, pairingSecret: secret).qrString
    }

    /// Rend le secret pour vérifier la confirmation de clé, une seule fois.
    /// Après un succès ou une expiration, le secret est effacé pour de bon.
    public func consume() throws -> SymmetricKey {
        guard let current = secret else { throw PairingError.alreadyUsed }
        secret = nil
        guard isFresh else { throw PairingError.expired }
        return current
    }

    /// Frais si moins de 60 s se sont écoulées. Si l'horloge semble reculer,
    /// on considère l'offre expirée : dans le doute, on refuse.
    private var isFresh: Bool {
        let elapsed = clock.now() - issuedAt
        return elapsed >= 0 && elapsed < Self.validity
    }
}

/// Base64url (RFC 4648 §5) sans remplissage, pour un QR plus court et sans « + / = ».
enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ string: String) -> Data? {
        // Refuse d'emblée tout caractère hors alphabet base64url (dont « + / = »).
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard string.allSatisfy({ allowed.contains($0) }) else { return nil }
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 { base64 += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: base64)
    }
}
