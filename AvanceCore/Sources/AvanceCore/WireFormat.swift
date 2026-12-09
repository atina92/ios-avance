import Foundation

// Format des trames échangées sur la caractéristique GATT (lot 1.1).
//
// Une trame = en-tête fixe de 20 octets + charge utile.
//
//   octet  0       version            (UInt8, = 1)
//   octet  1       type               (UInt8, voir MessageType)
//   octets 2..9    identifiant de session (8 octets, choisi par le Mac dans handshakeInit)
//   octets 10..17  compteur           (UInt64 big-endian, 0 pour les trames en clair)
//   octets 18..19  longueur charge    (UInt16 big-endian)
//   octets 20..    charge utile
//
// L'en-tête complet sert d'AAD pour AES-GCM (module canal, lot 1.4) : la version,
// le type, la session, le compteur et la longueur sont donc tous authentifiés.
//
// Le décodeur ne fait que de la validation de structure [E6] : il rejette toute
// trame dont la taille, la version, le type ou la longueur ne sont pas exactement
// ceux attendus, avant tout calcul crypto. L'anti-rejeu [T2] et l'intégrité [T1]
// sont vérifiés par le canal, pas ici.

public enum WireFormat {
    public static let version: UInt8 = 1
    public static let headerSize = 20
    /// Taille max d'un attribut ATT (Bluetooth Core, Vol 3, Part F, 3.2.9).
    public static let maxFrameSize = 512
}

/// Types de trames du protocole v1. La taille de charge est fixe pour chaque type :
/// une trame d'un type connu mais d'une autre taille est rejetée.
public enum MessageType: UInt8, CaseIterable, Sendable {
    // Handshake, en clair (signé, voir lot 1.3).
    /// Mac -> iPhone : clé éphémère P-256 (65, X9.63) + nonce nM (32).
    case handshakeInit = 0x01
    /// iPhone -> Mac : clé éphémère (65) + nonce nI (32) + signature ECDSA brute (64).
    case handshakeResponse = 0x02
    /// Mac -> iPhone : signature ECDSA brute du transcript (64).
    case handshakeFinish = 0x03
    /// iPhone -> Mac, premier appairage seulement : clé éphémère (65) + nonce nI (32)
    /// + clé d'identité de l'iPhone (65) + clé Face ID de l'iPhone (65)
    /// + signature (64) + confirmation de clé HMAC-SHA256 avec ps (32).
    case pairingResponse = 0x04

    // Présence, chiffré AES-256-GCM (16 octets de clair + 16 de tag).
    /// Mac -> iPhone : défi aléatoire de 16 octets.
    case challenge = 0x10
    /// iPhone -> Mac : écho du défi.
    case challengeResponse = 0x11

    // Opérations Face ID, chiffré.
    /// iPhone -> Mac : signature de la clé Face ID sur la demande de désappairage (64 + 16 de tag).
    case unpairRequest = 0x20

    // État du Mac, chiffré.
    /// Mac -> iPhone : session verrouillée ou non (16 octets, voir MacLockState) + 16 de tag.
    case macState = 0x30

    /// true si la charge est un chiffré AES-GCM (compteur >= 1 exigé).
    public var isEncrypted: Bool {
        switch self {
        case .handshakeInit, .handshakeResponse, .handshakeFinish, .pairingResponse: return false
        case .challenge, .challengeResponse, .unpairRequest, .macState: return true
        }
    }

    /// Taille exacte de la charge utile pour ce type.
    public var payloadSize: Int {
        switch self {
        case .handshakeInit: return 65 + 32
        case .handshakeResponse: return 65 + 32 + 64
        case .handshakeFinish: return 64
        case .pairingResponse: return 65 + 32 + 65 + 65 + 64 + 32
        case .challenge, .challengeResponse: return 16 + 16
        case .unpairRequest: return 64 + 16
        case .macState: return 16 + 16
        }
    }
}

/// Identifiant de session sur 8 octets.
public struct SessionID: Hashable, Sendable {
    public static let size = 8
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) throws {
        guard bytes.count == SessionID.size else { throw WireError.invalidSessionID }
        self.bytes = bytes
    }

    private init(unchecked bytes: [UInt8]) {
        self.bytes = bytes
    }

    /// Nouvel identifiant aléatoire (générateur système, CSPRNG).
    public static func random() -> SessionID {
        var rng = SystemRandomNumberGenerator()
        return SessionID(unchecked: (0..<size).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
    }
}

public enum WireError: Error, Equatable, Sendable {
    case tooShort
    case tooLong
    case unsupportedVersion(UInt8)
    case unknownType(UInt8)
    case lengthMismatch
    case invalidPayloadSize(type: MessageType, size: Int)
    case invalidCounter(type: MessageType, counter: UInt64)
    case invalidSessionID
}

public struct Frame: Equatable, Sendable {
    public let type: MessageType
    public let sessionID: SessionID
    public let counter: UInt64
    public let payload: Data

    /// Construit une trame en appliquant les mêmes règles que le décodeur :
    /// on ne peut pas fabriquer localement une trame que l'autre côté rejetterait.
    public init(type: MessageType, sessionID: SessionID, counter: UInt64, payload: Data) throws {
        try Frame.validate(type: type, counter: counter, payloadSize: payload.count)
        self.type = type
        self.sessionID = sessionID
        self.counter = counter
        self.payload = Data(payload) // copie : indices repartent de 0
    }

    /// En-tête de 20 octets, utilisé tel quel comme AAD.
    public var header: Data {
        Frame.header(type: type, sessionID: sessionID, counter: counter, payloadLength: payload.count)
    }

    /// En-tête calculé avant d'avoir la charge : le canal en a besoin comme AAD
    /// pour chiffrer, alors que le chiffré n'existe pas encore.
    static func header(type: MessageType, sessionID: SessionID, counter: UInt64, payloadLength: Int) -> Data {
        var out = [UInt8]()
        out.reserveCapacity(WireFormat.headerSize)
        out.append(WireFormat.version)
        out.append(type.rawValue)
        out.append(contentsOf: sessionID.bytes)
        out.append(contentsOf: bigEndianBytes(counter))
        let length = UInt16(truncatingIfNeeded: payloadLength) // <= 492, garanti par validate
        out.append(UInt8(length >> 8))
        out.append(UInt8(length & 0xFF))
        return Data(out)
    }

    public func encoded() -> Data {
        header + payload
    }

    /// Décode une trame reçue. Ne plante jamais : toute entrée invalide lève WireError [E6].
    public static func decode(_ data: Data) throws -> Frame {
        // Copie en tableau : indices 0..<count garantis, même si `data` est une tranche.
        let bytes = [UInt8](data)

        guard bytes.count <= WireFormat.maxFrameSize else { throw WireError.tooLong }
        guard bytes.count >= WireFormat.headerSize else { throw WireError.tooShort }

        let version = bytes[0]
        guard version == WireFormat.version else { throw WireError.unsupportedVersion(version) }

        guard let type = MessageType(rawValue: bytes[1]) else { throw WireError.unknownType(bytes[1]) }

        let sessionID = try SessionID(bytes: Array(bytes[2..<10]))
        let counter = bytes[10..<18].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        let declaredLength = Int(bytes[18]) << 8 | Int(bytes[19])

        guard declaredLength == bytes.count - WireFormat.headerSize else { throw WireError.lengthMismatch }

        let payload = Data(bytes[WireFormat.headerSize...])
        return try Frame(type: type, sessionID: sessionID, counter: counter, payload: payload)
    }

    // MARK: - Interne

    private static func validate(type: MessageType, counter: UInt64, payloadSize: Int) throws {
        guard WireFormat.headerSize + payloadSize <= WireFormat.maxFrameSize else { throw WireError.tooLong }
        guard payloadSize == type.payloadSize else {
            throw WireError.invalidPayloadSize(type: type, size: payloadSize)
        }
        // Trames en clair : compteur 0. Trames chiffrées : compteur >= 1
        // (le compteur 0 est réservé, il ne sert jamais de nonce).
        if type.isEncrypted {
            guard counter >= 1 else { throw WireError.invalidCounter(type: type, counter: counter) }
        } else {
            guard counter == 0 else { throw WireError.invalidCounter(type: type, counter: counter) }
        }
    }

    static func bigEndianBytes(_ value: UInt64) -> [UInt8] {
        (0..<8).map { i in UInt8(truncatingIfNeeded: value >> (56 - 8 * UInt64(i))) }
    }
}
