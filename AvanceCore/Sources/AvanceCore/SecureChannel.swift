import CryptoKit
import Foundation

// Canal chiffré (lot 1.4) : AES-256-GCM, une clé par sens.
//
// Nonce (12 octets) = préfixe fixe du sens (4) || compteur big-endian (8).
// Le compteur part de 1 et augmente de 1 à chaque message envoyé : un nonce n'est
// jamais réutilisé avec la même clé [T1]. À la réception, un compteur inférieur ou
// égal au dernier accepté est rejeté avant déchiffrement [T2].
// AAD = en-tête complet de la trame (version, type, session, compteur, longueur).
// Le compteur reçu n'avance qu'après un déchiffrement réussi : une trame forgée
// ne peut pas faire sauter le compteur et bloquer les vraies.

public enum ChannelError: Error, Equatable, Sendable {
    case closed
    case notEncryptedType
    case invalidPlaintextSize
    case sessionMismatch
    case replay
    case authenticationFailed
    case counterExhausted
}

public final class SecureChannel {
    static let tagSize = 16
    static let macToPhonePrefix: [UInt8] = Array("M2P1".utf8)
    static let phoneToMacPrefix: [UInt8] = Array("P2M1".utf8)

    public let sessionID: SessionID
    public let transcriptHash: Data
    private var sendKey: SymmetricKey?
    private var receiveKey: SymmetricKey?
    private let sendPrefix: [UInt8]
    private let receivePrefix: [UInt8]
    private var sendCounter: UInt64 = 0
    private var lastReceivedCounter: UInt64 = 0

    public init(keys: SessionKeys) {
        sessionID = keys.sessionID
        transcriptHash = keys.transcriptHash
        switch keys.role {
        case .mac:
            sendKey = keys.macToPhone; receiveKey = keys.phoneToMac
            sendPrefix = Self.macToPhonePrefix; receivePrefix = Self.phoneToMacPrefix
        case .phone:
            sendKey = keys.phoneToMac; receiveKey = keys.macToPhone
            sendPrefix = Self.phoneToMacPrefix; receivePrefix = Self.macToPhonePrefix
        }
    }

    public var isOpen: Bool { sendKey != nil }

    /// Chiffre `plaintext` dans une trame du type donné.
    public func seal(_ type: MessageType, _ plaintext: Data) throws -> Frame {
        guard let key = sendKey else { throw ChannelError.closed }
        guard type.isEncrypted else { throw ChannelError.notEncryptedType }
        guard plaintext.count == type.payloadSize - Self.tagSize else { throw ChannelError.invalidPlaintextSize }
        guard sendCounter < UInt64.max else { throw ChannelError.counterExhausted }

        let counter = sendCounter + 1
        let header = Frame.header(type: type, sessionID: sessionID, counter: counter, payloadLength: type.payloadSize)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: try nonce(sendPrefix, counter), authenticating: header)
        sendCounter = counter
        return try Frame(type: type, sessionID: sessionID, counter: counter, payload: sealed.ciphertext + sealed.tag)
    }

    /// Vérifie et déchiffre une trame reçue. Toute erreur = message ignoré (et défi manqué côté Mac).
    public func open(_ frame: Frame) throws -> Data {
        guard let key = receiveKey else { throw ChannelError.closed }
        guard frame.type.isEncrypted else { throw ChannelError.notEncryptedType }
        guard frame.sessionID == sessionID else { throw ChannelError.sessionMismatch }
        guard frame.counter > lastReceivedCounter else { throw ChannelError.replay }

        let payload = frame.payload
        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(
                nonce: try nonce(receivePrefix, frame.counter),
                ciphertext: payload.prefix(payload.count - Self.tagSize),
                tag: payload.suffix(Self.tagSize)
            )
            plaintext = try AES.GCM.open(box, using: key, authenticating: frame.header)
        } catch {
            throw ChannelError.authenticationFailed
        }
        lastReceivedCounter = frame.counter
        return plaintext
    }

    /// Oublie les clés (fin de session, déconnexion).
    public func close() {
        sendKey = nil
        receiveKey = nil
    }

    private func nonce(_ prefix: [UInt8], _ counter: UInt64) throws -> AES.GCM.Nonce {
        try AES.GCM.Nonce(data: prefix + Frame.bigEndianBytes(counter))
    }
}
