import CryptoKit
import XCTest
@testable import AvanceCore

/// Tests du handshake de session et du désappairage (lot 1.3).
/// Menaces couvertes :
/// - S1 : le Mac n'ouvre une session qu'avec l'iPhone appairé (signature valide sur un transcript frais).
/// - S2 : l'iPhone n'ouvre une session qu'avec le Mac appairé (il ne répondra à aucun défi sinon).
/// - S4 : appairage refusé sans le secret du QR, ou si la clé du Mac n'est pas celle du QR.
/// - T1 : chaque connexion produit de nouvelles clés.
final class HandshakeTests: XCTestCase {

    private typealias T = TestSupport

    private func assertHandshakeError(
        _ expected: HandshakeError, file: StaticString = #filePath, line: UInt = #line,
        _ body: () throws -> Void
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            XCTAssertEqual(error as? HandshakeError, expected, file: file, line: line)
        }
    }

    // MARK: - Cas nominal

    func testPairedHandshakeGivesBothSidesTheSameKeys() throws {
        let run = try T.pairedHandshake(T.Devices())
        XCTAssertEqual(run.macKeys.sessionID, run.phoneKeys.sessionID)
        XCTAssertEqual(run.macKeys.transcriptHash, run.phoneKeys.transcriptHash)
        XCTAssertEqual(T.bytes(run.macKeys.macToPhone), T.bytes(run.phoneKeys.macToPhone))
        XCTAssertEqual(T.bytes(run.macKeys.phoneToMac), T.bytes(run.phoneKeys.phoneToMac))
        XCTAssertEqual(run.macKeys.role, .mac)
        XCTAssertEqual(run.phoneKeys.role, .phone)
    }

    func testEachDirectionHasItsOwnKey() throws {
        let run = try T.pairedHandshake(T.Devices())
        XCTAssertNotEqual(T.bytes(run.macKeys.macToPhone), T.bytes(run.macKeys.phoneToMac))
    }

    func testPairingHandshakeRegistersThePhoneKeys() throws {
        let d = T.Devices()
        let offer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: ManualClock())
        let payload = try PairingPayload(qrString: try XCTUnwrap(offer.qrString))

        let mac = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let phone = PhoneHandshake(identity: d.phone, mode: .pairing(payload, biometricKey: d.bio.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        XCTAssertEqual(response.type, .pairingResponse)

        let result = try mac.handle(response)
        let phoneKeys = try phone.finish(result.finish)
        let registered = try XCTUnwrap(result.newlyPaired)
        XCTAssertEqual(registered.identityKey.x963Representation, d.phone.publicKey.x963Representation)
        XCTAssertEqual(registered.biometricKey.x963Representation, d.bio.publicKey.x963Representation)
        XCTAssertEqual(T.bytes(result.keys.phoneToMac), T.bytes(phoneKeys.phoneToMac))
    }

    // MARK: - T1 : nouvelles clés à chaque connexion

    func testT1_eachConnectionGetsFreshKeysAndSession() throws {
        let d = T.Devices()
        let a = try T.pairedHandshake(d)
        let b = try T.pairedHandshake(d)
        XCTAssertNotEqual(a.macKeys.sessionID, b.macKeys.sessionID)
        XCTAssertNotEqual(a.macKeys.transcriptHash, b.macKeys.transcriptHash)
        XCTAssertNotEqual(T.bytes(a.macKeys.macToPhone), T.bytes(b.macKeys.macToPhone))
        XCTAssertNotEqual(T.bytes(a.macKeys.phoneToMac), T.bytes(b.macKeys.phoneToMac))
    }

    // MARK: - S1 : le Mac refuse tout autre iPhone

    func testS1_macRejectsAnUnknownPhone() throws {
        let d = T.Devices()
        let intruder = SoftwareSigner()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        // L'intrus connaît la clé publique du Mac, mais pas la clé privée de l'iPhone appairé.
        let phone = PhoneHandshake(identity: intruder, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        assertHandshakeError(.badSignature) { _ = try mac.handle(response) }
    }

    func testS1_macRejectsATamperedSignature() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        // Dernier octet de la signature (offset 65 + 32 + 63).
        let tampered = try T.rewrap(response, payload: T.flipBit(in: response.payload, at: 160))
        assertHandshakeError(.badSignature) { _ = try mac.handle(tampered) }
    }

    func testS1_macRejectsATamperedEphemeralKeyOrNonce() throws {
        let d = T.Devices()
        for index in [10, 70] { // dans la clé éphémère, puis dans le nonce nI
            let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
            let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
            let response = try phone.respond(to: try mac.initFrame())
            let tampered = try T.rewrap(response, payload: T.flipBit(in: response.payload, at: index))
            XCTAssertThrowsError(try mac.handle(tampered), "octet \(index)")
        }
    }

    func testS1_responseFromAnOldSessionIsRejected() throws {
        let d = T.Devices()
        let old = try T.pairedHandshake(d)

        // L'attaquant rejoue la réponse enregistrée, recollée sur le nouvel identifiant de session.
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        _ = try mac.initFrame()
        let replayed = try T.rewrap(old.response, sessionID: mac.sessionID)
        assertHandshakeError(.badSignature) { _ = try mac.handle(replayed) }
    }

    func testS1_responseWithAnotherSessionIDIsRejected() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        let moved = try T.rewrap(response, sessionID: .random())
        assertHandshakeError(.sessionMismatch) { _ = try mac.handle(moved) }
    }

    func testS1_macHandshakeAcceptsOnlyOneAttempt() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        _ = try mac.handle(response)
        assertHandshakeError(.alreadyUsed) { _ = try mac.handle(response) }
        assertHandshakeError(.alreadyUsed) { _ = try mac.initFrame() }
    }

    func testS1_pairedMacRefusesAPairingResponse() throws {
        // Un iPhone qui tente un nouvel appairage ne peut pas remplacer l'iPhone déjà appairé.
        let d = T.Devices()
        let otherOffer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: ManualClock())
        let payload = try PairingPayload(qrString: try XCTUnwrap(otherOffer.qrString))
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: SoftwareSigner(), mode: .pairing(payload, biometricKey: SoftwareSigner().publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        assertHandshakeError(.unexpectedMessage) { _ = try mac.handle(response) }
    }

    func testS1_macRefusesAFrameOfTheWrongType() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let initFrame = try mac.initFrame()
        let finishLike = try Frame(type: .handshakeFinish, sessionID: initFrame.sessionID, counter: 0, payload: T.random(64))
        assertHandshakeError(.unexpectedMessage) { _ = try mac.handle(finishLike) }
    }

    // MARK: - S2 : l'iPhone refuse tout autre Mac

    func testS2_phoneRejectsAFinishSignedByAnotherMac() throws {
        let d = T.Devices()
        let evil = SoftwareSigner()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let initFrame = try mac.initFrame()
        _ = try phone.respond(to: initFrame)
        let forged = try Frame(type: .handshakeFinish, sessionID: initFrame.sessionID, counter: 0,
                               payload: try evil.signature(for: Labels.sigMac + T.random(32)).rawRepresentation)
        assertHandshakeError(.badSignature) { _ = try phone.finish(forged) }
    }

    func testS2_fakeMacCannotCompleteTheHandshake() throws {
        // Un faux Mac qui se fait passer pour le vrai : l'iPhone vérifie avec la clé enregistrée.
        let d = T.Devices()
        let fakeMac = MacHandshake(identity: SoftwareSigner(), mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let response = try phone.respond(to: try fakeMac.initFrame())
        // Le faux Mac ne peut même pas valider la réponse : le transcript de l'iPhone contient la vraie clé du Mac.
        assertHandshakeError(.badSignature) { _ = try fakeMac.handle(response) }
    }

    func testS2_phoneRejectsATamperedFinish() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let result = try mac.handle(try phone.respond(to: try mac.initFrame()))
        let tampered = try T.rewrap(result.finish, payload: T.flipBit(in: result.finish.payload, at: 5))
        assertHandshakeError(.badSignature) { _ = try phone.finish(tampered) }
    }

    func testS2_finishFromAnOldSessionIsRejected() throws {
        let d = T.Devices()
        let old = try T.pairedHandshake(d)

        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let initFrame = try mac.initFrame()
        _ = try phone.respond(to: initFrame)
        let replayed = try T.rewrap(old.finish, sessionID: initFrame.sessionID)
        assertHandshakeError(.badSignature) { _ = try phone.finish(replayed) }
    }

    func testS2_phoneRejectsAFinishForAnotherSession() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let result = try mac.handle(try phone.respond(to: try mac.initFrame()))
        let moved = try T.rewrap(result.finish, sessionID: .random())
        assertHandshakeError(.sessionMismatch) { _ = try phone.finish(moved) }
    }

    func testS2_phoneCannotBeTrickedIntoFinishingTwiceOrEarly() throws {
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let initFrame = try mac.initFrame()

        // finish avant respond : refusé.
        let early = try Frame(type: .handshakeFinish, sessionID: initFrame.sessionID, counter: 0, payload: T.random(64))
        assertHandshakeError(.unexpectedMessage) { _ = try phone.finish(early) }

        let result = try mac.handle(try phone.respond(to: initFrame))
        _ = try phone.finish(result.finish)
        assertHandshakeError(.unexpectedMessage) { _ = try phone.finish(result.finish) }
        assertHandshakeError(.unexpectedMessage) { _ = try phone.respond(to: initFrame) }
    }

    func testS2_failedFinishLeavesNoSession() throws {
        // Après un échec, l'iPhone ne peut pas réessayer avec la vraie signature : il faut un nouveau handshake.
        let d = T.Devices()
        let mac = MacHandshake(identity: d.mac, mode: .paired(d.pairedPhone))
        let phone = PhoneHandshake(identity: d.phone, mode: .paired(macIdentity: d.mac.publicKey))
        let result = try mac.handle(try phone.respond(to: try mac.initFrame()))
        let tampered = try T.rewrap(result.finish, payload: T.flipBit(in: result.finish.payload, at: 0))
        XCTAssertThrowsError(try phone.finish(tampered))
        assertHandshakeError(.unexpectedMessage) { _ = try phone.finish(result.finish) }
    }

    func testS2_phoneRespondsOnlyToHandshakeInit() throws {
        let phone = PhoneHandshake(identity: SoftwareSigner(), mode: .paired(macIdentity: SoftwareSigner().publicKey))
        let notInit = try Frame(type: .handshakeFinish, sessionID: .random(), counter: 0, payload: T.random(64))
        assertHandshakeError(.unexpectedMessage) { _ = try phone.respond(to: notInit) }
    }

    func testS2_phoneRejectsAnInvalidEphemeralKey() throws {
        let phone = PhoneHandshake(identity: SoftwareSigner(), mode: .paired(macIdentity: SoftwareSigner().publicKey))
        var payload = Data([0x04]) + Data(repeating: 0xFF, count: 64) // point hors courbe
        payload += T.random(32)
        let bogus = try Frame(type: .handshakeInit, sessionID: .random(), counter: 0, payload: payload)
        assertHandshakeError(.invalidPublicKey) { _ = try phone.respond(to: bogus) }
    }

    // MARK: - S4 : appairage

    func testS4_pairingWithoutTheQRSecretIsRejected() throws {
        let d = T.Devices()
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: clock)
        // L'attaquant a la clé publique du Mac mais pas le secret affiché : il invente un QR.
        let otherOffer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: clock)
        let guessed = try PairingPayload(qrString: try XCTUnwrap(otherOffer.qrString))

        let mac = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let attacker = PhoneHandshake(identity: SoftwareSigner(), mode: .pairing(guessed, biometricKey: SoftwareSigner().publicKey))
        let response = try attacker.respond(to: try mac.initFrame())
        assertHandshakeError(.badConfirmation) { _ = try mac.handle(response) }
    }

    func testS4_qrIsBurnedAfterAFailedAttempt() throws {
        let d = T.Devices()
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: clock)
        let realPayload = try PairingPayload(qrString: try XCTUnwrap(offer.qrString))
        let guessed = try PairingPayload(qrString: try XCTUnwrap(
            PairingOffer(macIdentityKey: d.mac.publicKey, clock: clock).qrString))

        let mac1 = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let attacker = PhoneHandshake(identity: SoftwareSigner(), mode: .pairing(guessed, biometricKey: SoftwareSigner().publicKey))
        XCTAssertThrowsError(try mac1.handle(try attacker.respond(to: try mac1.initFrame())))

        // Le vrai iPhone arrive ensuite avec le bon QR : refusé, il faut afficher un nouveau QR.
        let mac2 = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let phone = PhoneHandshake(identity: d.phone, mode: .pairing(realPayload, biometricKey: d.bio.publicKey))
        let response = try phone.respond(to: try mac2.initFrame())
        assertHandshakeError(.pairing(.alreadyUsed)) { _ = try mac2.handle(response) }
    }

    func testS4_expiredQRIsRejected() throws {
        let d = T.Devices()
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: clock)
        let payload = try PairingPayload(qrString: try XCTUnwrap(offer.qrString))
        let mac = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let phone = PhoneHandshake(identity: d.phone, mode: .pairing(payload, biometricKey: d.bio.publicKey))
        let response = try phone.respond(to: try mac.initFrame())
        clock.time += PairingOffer.validity
        assertHandshakeError(.pairing(.expired)) { _ = try mac.handle(response) }
    }

    func testS4_tamperedBiometricKeyIsRejected() throws {
        // Un relais qui remplace la clé Face ID de l'iPhone (pour signer lui-même un désappairage) est détecté.
        let d = T.Devices()
        let offer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: ManualClock())
        let payload = try PairingPayload(qrString: try XCTUnwrap(offer.qrString))
        let mac = MacHandshake(identity: d.mac, mode: .pairing(offer))
        let phone = PhoneHandshake(identity: d.phone, mode: .pairing(payload, biometricKey: d.bio.publicKey))
        let response = try phone.respond(to: try mac.initFrame())

        var p = response.payload
        let bioRange = (65 + 32 + 65)..<(65 + 32 + 65 + 65)
        p.replaceSubrange(bioRange, with: SoftwareSigner().publicKey.x963Representation)
        let swapped = try T.rewrap(response, payload: p)
        assertHandshakeError(.badConfirmation) { _ = try mac.handle(swapped) }
    }

    func testS4_phoneRejectsAMacThatIsNotTheOneInTheQR() throws {
        // Faux Mac en relais : il montre le QR du vrai Mac mais signe avec sa propre clé.
        let d = T.Devices()
        let realOffer = PairingOffer(macIdentityKey: d.mac.publicKey, clock: ManualClock())
        let payload = try PairingPayload(qrString: try XCTUnwrap(realOffer.qrString))
        let evil = SoftwareSigner()
        let evilOffer = PairingOffer(macIdentityKey: evil.publicKey, clock: ManualClock())

        let fakeMac = MacHandshake(identity: evil, mode: .pairing(evilOffer))
        let phone = PhoneHandshake(identity: d.phone, mode: .pairing(payload, biometricKey: d.bio.publicKey))
        let initFrame = try fakeMac.initFrame()
        _ = try phone.respond(to: initFrame)
        let forged = try Frame(type: .handshakeFinish, sessionID: initFrame.sessionID, counter: 0,
                               payload: try evil.signature(for: Labels.sigMac + T.random(32)).rawRepresentation)
        assertHandshakeError(.badSignature) { _ = try phone.finish(forged) }
    }

    // MARK: - Désappairage (clé Face ID)

    func testUnpairSignedByTheBiometricKeyIsAccepted() throws {
        let d = T.Devices()
        let run = try T.pairedHandshake(d)
        let sig = try d.bio.signature(for: UnpairRequest.signedData(transcriptHash: run.phoneKeys.transcriptHash))
        XCTAssertTrue(UnpairRequest.verify(signature: sig.rawRepresentation,
                                           transcriptHash: run.macKeys.transcriptHash,
                                           biometricKey: d.bio.publicKey))
    }

    func testUnpairSignedWithoutFaceIDIsRejected() throws {
        // La clé d'identité (utilisable iPhone verrouillé, sans biométrie) ne suffit pas [E3].
        let d = T.Devices()
        let run = try T.pairedHandshake(d)
        let sig = try d.phone.signature(for: UnpairRequest.signedData(transcriptHash: run.phoneKeys.transcriptHash))
        XCTAssertFalse(UnpairRequest.verify(signature: sig.rawRepresentation,
                                            transcriptHash: run.macKeys.transcriptHash,
                                            biometricKey: d.bio.publicKey))
    }

    func testUnpairFromAnotherSessionIsRejected() throws {
        let d = T.Devices()
        let old = try T.pairedHandshake(d)
        let current = try T.pairedHandshake(d)
        let sig = try d.bio.signature(for: UnpairRequest.signedData(transcriptHash: old.phoneKeys.transcriptHash))
        XCTAssertFalse(UnpairRequest.verify(signature: sig.rawRepresentation,
                                            transcriptHash: current.macKeys.transcriptHash,
                                            biometricKey: d.bio.publicKey))
    }

    func testUnpairRejectsGarbage() throws {
        let d = T.Devices()
        let run = try T.pairedHandshake(d)
        for candidate in [Data(), T.random(63), T.random(64), Data(repeating: 0, count: 64)] {
            XCTAssertFalse(UnpairRequest.verify(signature: candidate, transcriptHash: run.macKeys.transcriptHash,
                                                biometricKey: d.bio.publicKey))
        }
    }
}
