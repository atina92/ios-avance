import CryptoKit
import Foundation

// Handshake de session (lot 1.3), à chaque connexion BLE.
//
//   Mac -> iPhone  handshakeInit     ephM, nM                     (session choisie par le Mac)
//   iPhone -> Mac  handshakeResponse ephI, nI, sigI               (iPhone déjà appairé)
//               ou pairingResponse   ephI, nI, idI, bioI, sigI, confirmation   (premier appairage)
//   Mac -> iPhone  handshakeFinish   sigM
//
// Transcript T = "ios-avance v1 transcript" || session || ephM || nM || idM || ephI || nI || idI [|| bioI]
// H = SHA-256(T)
// sigI = ECDSA(idI, "ios-avance v1 sig phone" || H)   sigM = ECDSA(idM, "ios-avance v1 sig mac" || H)
// Les deux étiquettes différentes empêchent de renvoyer une signature de l'un comme si elle venait de l'autre.
// confirmation = HMAC-SHA256(ps, "ios-avance v1 confirm" || H) : prouve que l'iPhone a vu le QR [S4].
//
// Clés : HKDF-SHA256(ECDH(ephM, ephI), sel = nM || nI, info = "ios-avance v1" || H) -> 64 octets,
// 32 pour Mac -> iPhone puis 32 pour iPhone -> Mac. Les clés éphémères sont oubliées dès le calcul fait
// (confidentialité persistante, dans la limite de ce que Swift permet : pas d'effacement mémoire garanti).
//
// [S2] L'iPhone ne considère le canal comme authentifié qu'après avoir vérifié sigM avec la clé
// du Mac appairé (ou celle du QR pendant l'appairage). Avant ça, il ne répond à aucun défi.

// MARK: - Clé d'identité

/// Ce dont le protocole a besoin d'une clé d'identité : sa clé publique et signer.
/// Implémenté par une clé Secure Enclave dans les apps, par une clé logicielle dans les tests.
public protocol IdentitySigner {
    var publicKey: P256.Signing.PublicKey { get }
    func signature(for data: Data) throws -> P256.Signing.ECDSASignature
}

/// Clé logicielle : tests unitaires, et repli si l'appareil n'a pas de Secure Enclave.
public struct SoftwareSigner: IdentitySigner {
    public let privateKey: P256.Signing.PrivateKey
    public init(_ privateKey: P256.Signing.PrivateKey = .init()) { self.privateKey = privateKey }
    public var publicKey: P256.Signing.PublicKey { privateKey.publicKey }
    public func signature(for data: Data) throws -> P256.Signing.ECDSASignature {
        try privateKey.signature(for: data)
    }
}

// MARK: - Types communs

public enum HandshakeError: Error, Equatable, Sendable {
    case unexpectedMessage
    case sessionMismatch
    case invalidPublicKey
    case badSignature
    case badConfirmation
    case alreadyUsed
    case pairing(PairingError)
}

/// L'iPhone appairé, tel que le Mac le garde.
public struct PairedPhone {
    public let identityKey: P256.Signing.PublicKey
    /// Clé Face ID (biometryCurrentSet) : seule elle peut signer un désappairage.
    public let biometricKey: P256.Signing.PublicKey

    public init(identityKey: P256.Signing.PublicKey, biometricKey: P256.Signing.PublicKey) {
        self.identityKey = identityKey
        self.biometricKey = biometricKey
    }
}

public enum ChannelRole: Sendable { case mac, phone }

/// Résultat d'un handshake réussi : de quoi ouvrir un SecureChannel.
public struct SessionKeys {
    public let role: ChannelRole
    public let sessionID: SessionID
    public let macToPhone: SymmetricKey
    public let phoneToMac: SymmetricKey
    /// H, réutilisé pour lier une opération Face ID à cette session précise.
    public let transcriptHash: Data
}

enum Labels {
    static let transcript = Data("ios-avance v1 transcript".utf8)
    static let sigPhone = Data("ios-avance v1 sig phone".utf8)
    static let sigMac = Data("ios-avance v1 sig mac".utf8)
    static let confirm = Data("ios-avance v1 confirm".utf8)
    static let hkdfInfo = Data("ios-avance v1".utf8)
    static let unpair = Data("ios-avance v1 unpair".utf8)
}

enum HandshakeMath {
    static let nonceSize = 32
    static let keySize = 65
    static let signatureSize = 64
    static let confirmationSize = 32

    static func randomNonce() -> Data {
        var rng = SystemRandomNumberGenerator()
        return Data((0..<nonceSize).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
    }

    static func transcriptHash(
        sessionID: SessionID,
        ephM: Data, nM: Data, idM: P256.Signing.PublicKey,
        ephI: Data, nI: Data, idI: P256.Signing.PublicKey,
        bioI: P256.Signing.PublicKey?
    ) -> Data {
        var t = Labels.transcript
        t.append(contentsOf: sessionID.bytes)
        t.append(ephM); t.append(nM); t.append(idM.x963Representation)
        t.append(ephI); t.append(nI); t.append(idI.x963Representation)
        if let bioI { t.append(bioI.x963Representation) }
        return Data(SHA256.hash(data: t))
    }

    static func deriveKeys(
        role: ChannelRole, sessionID: SessionID,
        shared: SharedSecret, nM: Data, nI: Data, transcriptHash: Data
    ) -> SessionKeys {
        let okm = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: nM + nI,
            sharedInfo: Labels.hkdfInfo + transcriptHash,
            outputByteCount: 64
        )
        let bytes = okm.withUnsafeBytes { Data($0) }
        return SessionKeys(
            role: role,
            sessionID: sessionID,
            macToPhone: SymmetricKey(data: bytes.prefix(32)),
            phoneToMac: SymmetricKey(data: bytes.suffix(32)),
            transcriptHash: transcriptHash
        )
    }

    static func publicKey(_ data: Data) throws -> P256.Signing.PublicKey {
        do { return try P256.Signing.PublicKey(x963Representation: data) } catch { throw HandshakeError.invalidPublicKey }
    }

    static func agreementKey(_ data: Data) throws -> P256.KeyAgreement.PublicKey {
        do { return try P256.KeyAgreement.PublicKey(x963Representation: data) } catch { throw HandshakeError.invalidPublicKey }
    }

    static func verify(_ raw: Data, label: Data, hash: Data, key: P256.Signing.PublicKey) throws {
        guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: raw),
              key.isValidSignature(sig, for: label + hash) else {
            throw HandshakeError.badSignature
        }
    }

    static func confirmation(secret: SymmetricKey, hash: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Labels.confirm + hash, using: secret))
    }
}

/// Lecture séquentielle d'une charge dont la taille a déjà été validée par Frame.
struct ByteReader {
    private let bytes: [UInt8]
    private var offset = 0
    init(_ data: Data) { bytes = [UInt8](data) }
    mutating func read(_ n: Int) -> Data {
        let end = min(offset + n, bytes.count)
        defer { offset = end }
        return Data(bytes[offset..<end])
    }
}

// MARK: - Côté Mac (initiateur)

public final class MacHandshake {
    public enum Mode {
        case paired(PairedPhone)
        case pairing(PairingOffer)
    }

    public struct Result {
        public let finish: Frame
        public let keys: SessionKeys
        /// Renseigné seulement à l'issue d'un premier appairage : le Mac doit l'enregistrer.
        public let newlyPaired: PairedPhone?
    }

    public let sessionID: SessionID
    private let identity: IdentitySigner
    private let mode: Mode
    private var ephemeral: P256.KeyAgreement.PrivateKey?
    private let nM: Data

    public init(identity: IdentitySigner, mode: Mode) {
        self.identity = identity
        self.mode = mode
        self.sessionID = .random()
        self.ephemeral = P256.KeyAgreement.PrivateKey()
        self.nM = HandshakeMath.randomNonce()
    }

    public func initFrame() throws -> Frame {
        guard let ephemeral else { throw HandshakeError.alreadyUsed }
        return try Frame(type: .handshakeInit, sessionID: sessionID, counter: 0,
                         payload: ephemeral.publicKey.x963Representation + nM)
    }

    /// Traite la réponse de l'iPhone. Un seul essai : succès ou échec, la clé éphémère est oubliée.
    public func handle(_ frame: Frame) throws -> Result {
        guard let ephemeral else { throw HandshakeError.alreadyUsed }
        self.ephemeral = nil
        guard frame.sessionID == sessionID else { throw HandshakeError.sessionMismatch }

        var r = ByteReader(frame.payload)
        let ephIData = r.read(HandshakeMath.keySize)
        let nI = r.read(HandshakeMath.nonceSize)
        let hash: Data
        let newlyPaired: PairedPhone?

        switch (mode, frame.type) {
        case (.paired(let known), .handshakeResponse):
            let sigI = r.read(HandshakeMath.signatureSize)
            hash = HandshakeMath.transcriptHash(
                sessionID: sessionID, ephM: ephemeral.publicKey.x963Representation, nM: nM, idM: identity.publicKey,
                ephI: ephIData, nI: nI, idI: known.identityKey, bioI: nil)
            try HandshakeMath.verify(sigI, label: Labels.sigPhone, hash: hash, key: known.identityKey)
            newlyPaired = nil

        case (.pairing(let offer), .pairingResponse):
            // Le QR est brûlé dès la première tentative, réussie ou non [S4].
            let secret: SymmetricKey
            do { secret = try offer.consume() } catch let e as PairingError { throw HandshakeError.pairing(e) }
            let idI = try HandshakeMath.publicKey(r.read(HandshakeMath.keySize))
            let bioI = try HandshakeMath.publicKey(r.read(HandshakeMath.keySize))
            let sigI = r.read(HandshakeMath.signatureSize)
            let confirmation = r.read(HandshakeMath.confirmationSize)
            hash = HandshakeMath.transcriptHash(
                sessionID: sessionID, ephM: ephemeral.publicKey.x963Representation, nM: nM, idM: identity.publicKey,
                ephI: ephIData, nI: nI, idI: idI, bioI: bioI)
            // Comparaison en temps constant par CryptoKit.
            guard HMAC<SHA256>.isValidAuthenticationCode(confirmation, authenticating: Labels.confirm + hash, using: secret) else {
                throw HandshakeError.badConfirmation
            }
            try HandshakeMath.verify(sigI, label: Labels.sigPhone, hash: hash, key: idI)
            newlyPaired = PairedPhone(identityKey: idI, biometricKey: bioI)

        default:
            throw HandshakeError.unexpectedMessage
        }

        let ephI = try HandshakeMath.agreementKey(ephIData)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: ephI)
        let keys = HandshakeMath.deriveKeys(role: .mac, sessionID: sessionID, shared: shared,
                                            nM: nM, nI: nI, transcriptHash: hash)
        let sigM = try identity.signature(for: Labels.sigMac + hash).rawRepresentation
        let finish = try Frame(type: .handshakeFinish, sessionID: sessionID, counter: 0, payload: sigM)
        return Result(finish: finish, keys: keys, newlyPaired: newlyPaired)
    }
}

// MARK: - Côté iPhone (répondeur)

public final class PhoneHandshake {
    public enum Mode {
        /// Déjà appairé : clé du Mac enregistrée lors de l'appairage.
        case paired(macIdentity: P256.Signing.PublicKey)
        /// Premier appairage : contenu du QR scanné et clé Face ID à transmettre au Mac.
        case pairing(PairingPayload, biometricKey: P256.Signing.PublicKey)
    }

    private let identity: IdentitySigner
    private let mode: Mode
    private var pending: (sessionID: SessionID, hash: Data, keys: SessionKeys)?
    private var finished = false

    public init(identity: IdentitySigner, mode: Mode) {
        self.identity = identity
        self.mode = mode
    }

    private var macIdentity: P256.Signing.PublicKey {
        switch mode {
        case .paired(let key): return key
        case .pairing(let payload, _): return payload.macIdentityKey // clé lue dans le QR [S4]
        }
    }

    /// Répond à handshakeInit. La clé éphémère de l'iPhone ne vit que dans cette fonction.
    public func respond(to frame: Frame) throws -> Frame {
        guard frame.type == .handshakeInit, pending == nil, !finished else { throw HandshakeError.unexpectedMessage }
        var r = ByteReader(frame.payload)
        let ephMData = r.read(HandshakeMath.keySize)
        let nM = r.read(HandshakeMath.nonceSize)
        let ephM = try HandshakeMath.agreementKey(ephMData)

        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephIData = ephemeral.publicKey.x963Representation
        let nI = HandshakeMath.randomNonce()

        let bio: P256.Signing.PublicKey?
        if case .pairing(_, let key) = mode { bio = key } else { bio = nil }

        let hash = HandshakeMath.transcriptHash(
            sessionID: frame.sessionID, ephM: ephMData, nM: nM, idM: macIdentity,
            ephI: ephIData, nI: nI, idI: identity.publicKey, bioI: bio)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: ephM)
        let keys = HandshakeMath.deriveKeys(role: .phone, sessionID: frame.sessionID, shared: shared,
                                            nM: nM, nI: nI, transcriptHash: hash)
        let sigI = try identity.signature(for: Labels.sigPhone + hash).rawRepresentation
        pending = (frame.sessionID, hash, keys)

        switch mode {
        case .paired:
            return try Frame(type: .handshakeResponse, sessionID: frame.sessionID, counter: 0,
                             payload: ephIData + nI + sigI)
        case .pairing(let payload, let bioKey):
            let confirmation = HandshakeMath.confirmation(secret: payload.pairingSecret, hash: hash)
            return try Frame(type: .pairingResponse, sessionID: frame.sessionID, counter: 0,
                             payload: ephIData + nI + identity.publicKey.x963Representation
                                 + bioKey.x963Representation + sigI + confirmation)
        }
    }

    /// Vérifie handshakeFinish. Ce n'est qu'après ce succès que le canal existe [S2].
    public func finish(_ frame: Frame) throws -> SessionKeys {
        guard frame.type == .handshakeFinish, let pending, !finished else { throw HandshakeError.unexpectedMessage }
        finished = true
        self.pending = nil
        guard frame.sessionID == pending.sessionID else { throw HandshakeError.sessionMismatch }
        try HandshakeMath.verify(frame.payload, label: Labels.sigMac, hash: pending.hash, key: macIdentity)
        return pending.keys
    }
}

// MARK: - Désappairage signé par la clé Face ID

public enum UnpairRequest {
    /// Données signées par la clé Face ID : liées au transcript, donc à cette session seulement.
    public static func signedData(transcriptHash: Data) -> Data {
        Labels.unpair + transcriptHash
    }

    public static func verify(signature raw: Data, transcriptHash: Data, biometricKey: P256.Signing.PublicKey) -> Bool {
        (try? HandshakeMath.verify(raw, label: Labels.unpair, hash: transcriptHash, key: biometricKey)) != nil
    }
}
