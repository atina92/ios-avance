import CryptoKit
import XCTest
@testable import AvanceCore

/// Outils partagés par les tests du handshake et du canal.
enum TestSupport {

    /// Les trois clés d'un couple Mac / iPhone appairé, en version logicielle.
    struct Devices {
        let mac = SoftwareSigner()
        let phone = SoftwareSigner()
        let bio = SoftwareSigner()

        var pairedPhone: PairedPhone {
            PairedPhone(identityKey: phone.publicKey, biometricKey: bio.publicKey)
        }
    }

    /// Un handshake complet entre un Mac et un iPhone déjà appairés.
    struct Run {
        let macKeys: SessionKeys
        let phoneKeys: SessionKeys
        let response: Frame
        let finish: Frame
    }

    static func pairedHandshake(_ d: Devices) throws -> Run {
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        let result = try mac.handle(response)
        let phoneKeys = try phone.finish(result.finish)
        return Run(macKeys: result.keys, phoneKeys: phoneKeys, response: response, finish: result.finish)
    }

    /// Deux extrémités de canal prêtes à l'emploi.
    static func channels(_ d: Devices = Devices()) throws -> (mac: SecureChannel, phone: SecureChannel) {
        let run = try pairedHandshake(d)
        return (SecureChannel(keys: run.macKeys), SecureChannel(keys: run.phoneKeys))
    }

    /// Recompose une trame en changeant un champ : ce que ferait un attaquant sur le lien BLE.
    static func rewrap(
        _ f: Frame, type: MessageType? = nil, sessionID: SessionID? = nil,
        counter: UInt64? = nil, payload: Data? = nil
    ) throws -> Frame {
        try Frame(type: type ?? f.type, sessionID: sessionID ?? f.sessionID,
                  counter: counter ?? f.counter, payload: payload ?? f.payload)
    }

    /// Inverse un bit de la charge utile.
    static func flipBit(in data: Data, at index: Int) -> Data {
        var copy = Data(data)
        copy[copy.startIndex + index] ^= 0x01
        return copy
    }

    static func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    static func random(_ count: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
    }
}
