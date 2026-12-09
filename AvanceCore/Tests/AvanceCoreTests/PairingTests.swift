import CryptoKit
import XCTest
@testable import AvanceCore

/// Horloge de test : on avance le temps à la main, sans attendre.
final class ManualClock: Clock {
    var time: TimeInterval
    init(_ time: TimeInterval = 1_000) { self.time = time }
    func now() -> TimeInterval { time }
}

/// Tests du QR d'appairage (lot 1.2).
/// Menaces couvertes : I6 (aucun secret durable dans le QR), S4 (clé substituée, jeton réutilisé).
final class PairingTests: XCTestCase {

    private let macKey = P256.Signing.PrivateKey().publicKey

    private func bytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    // MARK: - Aller-retour

    func testQRRoundTrip() throws {
        let offer = PairingOffer(macIdentityKey: macKey, clock: ManualClock())
        let qr = try XCTUnwrap(offer.qrString)
        XCTAssertTrue(qr.hasPrefix("avance1:"))

        let payload = try PairingPayload(qrString: qr)
        XCTAssertEqual(payload.macIdentityKey.x963Representation, macKey.x963Representation)
        XCTAssertEqual(bytes(payload.pairingSecret), bytes(try offer.consume()))
    }

    func testQRUsesOnlyBase64URLCharacters() throws {
        let qr = try XCTUnwrap(PairingOffer(macIdentityKey: macKey, clock: ManualClock()).qrString)
        let body = qr.dropFirst("avance1:".count)
        XCTAssertFalse(body.contains { "+/=".contains($0) })
    }

    // MARK: - I6 : aucun secret durable

    func testI6_qrContainsOnlyVersionPublicKeyAndOneTimeSecret() throws {
        let qr = try XCTUnwrap(PairingOffer(macIdentityKey: macKey, clock: ManualClock()).qrString)
        let raw = try XCTUnwrap(Base64URL.decode(String(qr.dropFirst("avance1:".count))))
        // 1 (version) + 65 (clé publique) + 32 (secret) : aucun autre champ.
        XCTAssertEqual(raw.count, 98)
        XCTAssertEqual(raw[0], 1)
        XCTAssertEqual(Data(raw[1...65]), macKey.x963Representation)
    }

    func testI6_eachOfferHasAFreshSecret() throws {
        let a = try PairingOffer(macIdentityKey: macKey, clock: ManualClock()).consume()
        let b = try PairingOffer(macIdentityKey: macKey, clock: ManualClock()).consume()
        XCTAssertNotEqual(bytes(a), bytes(b))
    }

    func testI6_offerIsValidJustBefore60Seconds() throws {
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: macKey, clock: clock)
        clock.time += 59.9
        XCTAssertNotNil(offer.qrString)
        XCTAssertNoThrow(try offer.consume())
    }

    func testI6_offerExpiresAt60Seconds() {
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: macKey, clock: clock)
        clock.time += 60
        XCTAssertNil(offer.qrString, "le Mac ne doit plus afficher un QR expiré")
        XCTAssertThrowsError(try offer.consume()) { XCTAssertEqual($0 as? PairingError, .expired) }
    }

    func testI6_secretIsErasedAfterExpiryEvenIfClockGoesBack() {
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: macKey, clock: clock)
        clock.time += 61
        XCTAssertThrowsError(try offer.consume())
        clock.time -= 61 // retour dans la fenêtre : le secret est déjà effacé
        XCTAssertThrowsError(try offer.consume()) { XCTAssertEqual($0 as? PairingError, .alreadyUsed) }
        XCTAssertNil(offer.qrString)
    }

    func testI6_clockGoingBackwardsMeansExpired() {
        let clock = ManualClock()
        let offer = PairingOffer(macIdentityKey: macKey, clock: clock)
        clock.time -= 1
        XCTAssertNil(offer.qrString)
        XCTAssertThrowsError(try offer.consume()) { XCTAssertEqual($0 as? PairingError, .expired) }
    }

    // MARK: - S4 : jeton réutilisé, clé substituée

    func testS4_secretCanBeConsumedOnlyOnce() throws {
        let offer = PairingOffer(macIdentityKey: macKey, clock: ManualClock())
        XCTAssertNoThrow(try offer.consume())
        XCTAssertThrowsError(try offer.consume()) { XCTAssertEqual($0 as? PairingError, .alreadyUsed) }
        XCTAssertNil(offer.qrString, "un QR déjà utilisé ne doit plus être affiché")
    }

    func testS4_iPhoneAcceptsTheKeyFromTheQR() throws {
        let qr = try XCTUnwrap(PairingOffer(macIdentityKey: macKey, clock: ManualClock()).qrString)
        let payload = try PairingPayload(qrString: qr)
        XCTAssertNoThrow(try payload.verifyMacIdentity(macKey))
    }

    func testS4_iPhoneRejectsASubstitutedKey() throws {
        let qr = try XCTUnwrap(PairingOffer(macIdentityKey: macKey, clock: ManualClock()).qrString)
        let payload = try PairingPayload(qrString: qr)
        let attackerKey = P256.Signing.PrivateKey().publicKey
        XCTAssertThrowsError(try payload.verifyMacIdentity(attackerKey)) {
            XCTAssertEqual($0 as? PairingError, .macIdentityMismatch)
        }
    }

    // MARK: - Lecture d'un QR invalide (même esprit que E6)

    func testInvalidQRIsRejected() throws {
        let valid = try XCTUnwrap(PairingOffer(macIdentityKey: macKey, clock: ManualClock()).qrString)
        let body = String(valid.dropFirst("avance1:".count))
        let cases: [String] = [
            "",
            "avance1:",
            "avance2:" + body,                 // mauvais préfixe
            "avance1:" + body.dropLast(4),     // tronqué
            "avance1:" + body + "AAAA",        // trop long
            "avance1:+" + body.dropFirst(),    // alphabet base64 classique
            "avance1:" + body + "=",           // remplissage interdit
            "avance1:A",                       // longueur base64 impossible
            "https://example.com",
        ]
        for qr in cases {
            XCTAssertThrowsError(try PairingPayload(qrString: qr), qr)
        }
    }

    func testWrongVersionIsRejected() throws {
        var raw = Data([2])
        raw.append(macKey.x963Representation)
        raw.append(Data(repeating: 7, count: 32))
        XCTAssertThrowsError(try PairingPayload(qrString: "avance1:" + Base64URL.encode(raw))) {
            XCTAssertEqual($0 as? PairingError, .invalidFormat)
        }
    }

    func testPointNotOnCurveIsRejected() {
        var raw = Data([1, 0x04])
        raw.append(Data(repeating: 0, count: 64)) // (0, 0) n'est pas sur P-256
        raw.append(Data(repeating: 7, count: 32))
        XCTAssertThrowsError(try PairingPayload(qrString: "avance1:" + Base64URL.encode(raw))) {
            XCTAssertEqual($0 as? PairingError, .invalidPublicKey)
        }
    }

    func testFuzzRandomQRStrings() {
        var rng = SplitMix64(seed: 0x0012_2026)
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=:")
        for _ in 0..<5_000 {
            let length = Int.random(in: 0...160, using: &rng)
            let body = String((0..<length).map { _ in alphabet.randomElement(using: &rng)! })
            do {
                _ = try PairingPayload(qrString: "avance1:" + body)
            } catch is PairingError {
                // Rejet propre attendu.
            } catch {
                XCTFail("Erreur inattendue \(error)")
            }
        }
    }
}
