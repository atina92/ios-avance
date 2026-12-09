import CryptoKit
import XCTest
@testable import AvanceCore

/// Tests du canal chiffré AES-256-GCM (lot 1.4).
/// Menaces couvertes :
/// - T1 : tout message modifié (charge ou en-tête) est rejeté, un nonce n'est jamais réutilisé.
/// - T2 : un message rejoué, ou plus ancien que le dernier accepté, est rejeté.
/// - I2 : le défi ne circule pas en clair.
final class SecureChannelTests: XCTestCase {

    private typealias T = TestSupport

    private func assertChannelError(
        _ expected: ChannelError, file: StaticString = #filePath, line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(error as? ChannelError, expected, file: file, line: line)
        }
    }

    // MARK: - Cas nominal

    func testChallengeRoundTripInBothDirections() throws {
        let (mac, phone) = try T.channels()
        let challenge = T.random(16)

        let sent = try mac.seal(.challenge, challenge)
        XCTAssertEqual(try phone.open(sent), challenge)

        let echo = try phone.seal(.challengeResponse, challenge)
        XCTAssertEqual(try mac.open(echo), challenge)
    }

    func testFrameSurvivesEncodingOnTheWire() throws {
        let (mac, phone) = try T.channels()
        let challenge = T.random(16)
        let wire = try mac.seal(.challenge, challenge).encoded()
        XCTAssertEqual(try phone.open(try Frame.decode(wire)), challenge)
    }

    func testUnpairRequestFitsInTheChannel() throws {
        let (mac, phone) = try T.channels()
        let signature = T.random(64)
        XCTAssertEqual(try mac.open(try phone.seal(.unpairRequest, signature)), signature)
    }

    func testI2_challengeIsNotSentInClear() throws {
        let (mac, _) = try T.channels()
        let challenge = T.random(16)
        let wire = try mac.seal(.challenge, challenge).encoded()
        XCTAssertNil(wire.range(of: challenge))
    }

    // MARK: - T1 : intégrité et nonces

    func testT1_everyBitOfThePayloadIsProtected() throws {
        let (mac, phone) = try T.channels()
        let frame = try mac.seal(.challenge, T.random(16))
        for index in 0..<frame.payload.count {
            let tampered = try T.rewrap(frame, payload: T.flipBit(in: frame.payload, at: index))
            assertChannelError(.authenticationFailed) { _ = try phone.open(tampered) }
        }
        // Les essais ratés n'ont pas fait avancer le compteur : la vraie trame passe toujours.
        XCTAssertNoThrow(try phone.open(frame))
    }

    func testT1_headerIsAuthenticated() throws {
        let (mac, phone) = try T.channels()
        let frame = try mac.seal(.challenge, T.random(16))

        // Changer le type (même taille de charge) : rejeté grâce à l'AAD.
        let retyped = try T.rewrap(frame, type: .challengeResponse)
        assertChannelError(.authenticationFailed) { _ = try phone.open(retyped) }

        // Changer le compteur : nonce et AAD ne correspondent plus.
        let recounted = try T.rewrap(frame, counter: frame.counter + 1)
        assertChannelError(.authenticationFailed) { _ = try phone.open(recounted) }
    }

    func testT1_countersIncreaseAndCiphertextsDiffer() throws {
        let (mac, _) = try T.channels()
        let same = T.random(16)
        let frames = try (0..<5).map { _ in try mac.seal(.challenge, same) }
        XCTAssertEqual(frames.map(\.counter), [1, 2, 3, 4, 5])
        XCTAssertEqual(Set(frames.map(\.payload)).count, frames.count)
    }

    func testT1_bothDirectionsNeverShareANonce() throws {
        // Même compteur dans les deux sens : préfixes et clés différents, donc chiffrés différents.
        let (mac, phone) = try T.channels()
        let same = T.random(16)
        let a = try mac.seal(.challenge, same)
        let b = try phone.seal(.challenge, same)
        XCTAssertEqual(a.counter, b.counter)
        XCTAssertNotEqual(a.payload, b.payload)
    }

    func testT1_reflectedFrameIsRejected() throws {
        // L'attaquant renvoie au Mac sa propre trame : clé de réception différente.
        let (mac, _) = try T.channels()
        let own = try mac.seal(.challengeResponse, T.random(16))
        assertChannelError(.authenticationFailed) { _ = try mac.open(own) }
    }

    func testT1_frameFromAPreviousConnectionIsRejected() throws {
        let d = T.Devices()
        let old = try T.channels(d)
        let current = try T.channels(d)
        let oldFrame = try old.mac.seal(.challenge, T.random(16))

        assertChannelError(.sessionMismatch) { _ = try current.phone.open(oldFrame) }
        // Même recollé sur la session courante, il ne se déchiffre pas : la clé a changé.
        let moved = try T.rewrap(oldFrame, sessionID: current.phone.sessionID)
        assertChannelError(.authenticationFailed) { _ = try current.phone.open(moved) }
    }

    // MARK: - T2 : anti-rejeu

    func testT2_sameFrameTwiceIsRejected() throws {
        let (mac, phone) = try T.channels()
        let frame = try mac.seal(.challenge, T.random(16))
        XCTAssertNoThrow(try phone.open(frame))
        assertChannelError(.replay) { _ = try phone.open(frame) }
    }

    func testT2_olderFrameIsRejected() throws {
        let (mac, phone) = try T.channels()
        let first = try mac.seal(.challenge, T.random(16))
        let second = try mac.seal(.challenge, T.random(16))
        XCTAssertNoThrow(try phone.open(second))
        assertChannelError(.replay) { _ = try phone.open(first) }
    }

    func testT2_gapsAreAcceptedAsLongAsCountersIncrease() throws {
        // Une trame perdue sur le lien BLE ne bloque pas les suivantes.
        let (mac, phone) = try T.channels()
        _ = try mac.seal(.challenge, T.random(16)) // perdue
        _ = try mac.seal(.challenge, T.random(16)) // perdue
        let third = try mac.seal(.challenge, T.random(16))
        XCTAssertEqual(third.counter, 3)
        XCTAssertNoThrow(try phone.open(third))
    }

    func testT2_forgedHighCounterDoesNotBlockGenuineFrames() throws {
        let (mac, phone) = try T.channels()
        let forged = try Frame(type: .challenge, sessionID: phone.sessionID, counter: .max, payload: T.random(32))
        assertChannelError(.authenticationFailed) { _ = try phone.open(forged) }
        XCTAssertNoThrow(try phone.open(try mac.seal(.challenge, T.random(16))))
    }

    // MARK: - Validation et fermeture

    func testOnlyEncryptedTypesAreAccepted() throws {
        let (mac, phone) = try T.channels()
        assertChannelError(.notEncryptedType) { _ = try mac.seal(.handshakeFinish, T.random(48)) }
        let clear = try Frame(type: .handshakeFinish, sessionID: phone.sessionID, counter: 0, payload: T.random(64))
        assertChannelError(.notEncryptedType) { _ = try phone.open(clear) }
    }

    func testPlaintextMustHaveTheExactSize() throws {
        let (mac, _) = try T.channels()
        assertChannelError(.invalidPlaintextSize) { _ = try mac.seal(.challenge, T.random(15)) }
        assertChannelError(.invalidPlaintextSize) { _ = try mac.seal(.challenge, T.random(17)) }
        // Un échec ne consomme pas de compteur.
        XCTAssertEqual(try mac.seal(.challenge, T.random(16)).counter, 1)
    }

    func testClosedChannelRefusesEverything() throws {
        let (mac, phone) = try T.channels()
        let frame = try mac.seal(.challenge, T.random(16))
        phone.close()
        mac.close()
        XCTAssertFalse(phone.isOpen)
        assertChannelError(.closed) { _ = try phone.open(frame) }
        assertChannelError(.closed) { _ = try mac.seal(.challenge, T.random(16)) }
    }

    func testChannelExposesTheSessionTranscript() throws {
        let d = T.Devices()
        let run = try T.pairedHandshake(d)
        let channel = SecureChannel(keys: run.macKeys)
        XCTAssertEqual(channel.sessionID, run.macKeys.sessionID)
        XCTAssertEqual(channel.transcriptHash, run.macKeys.transcriptHash)
    }
}
