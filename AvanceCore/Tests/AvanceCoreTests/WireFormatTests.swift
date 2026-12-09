import XCTest
@testable import AvanceCore

/// Tests du format des trames (lot 1.1).
/// Menace couverte : E6, l'analyseur rejette tout message malformé sans planter.
final class WireFormatTests: XCTestCase {

    private let session = try! SessionID(bytes: [1, 2, 3, 4, 5, 6, 7, 8])

    private func validFrame(_ type: MessageType, counter: UInt64? = nil) throws -> Frame {
        try Frame(
            type: type,
            sessionID: session,
            counter: counter ?? (type.isEncrypted ? 1 : 0),
            payload: Data(repeating: 0xAB, count: type.payloadSize)
        )
    }

    // MARK: - Aller-retour

    func testRoundTripForEveryType() throws {
        for type in MessageType.allCases {
            let frame = try validFrame(type, counter: type.isEncrypted ? 0x0102_0304_0506_0708 : 0)
            let decoded = try Frame.decode(frame.encoded())
            XCTAssertEqual(decoded, frame, "\(type)")
        }
    }

    func testHeaderLayoutIsBigEndian() throws {
        let frame = try validFrame(.challenge, counter: 0x0102_0304_0506_0708)
        let header = [UInt8](frame.header)
        XCTAssertEqual(header.count, WireFormat.headerSize)
        XCTAssertEqual(header[0], WireFormat.version)
        XCTAssertEqual(header[1], MessageType.challenge.rawValue)
        XCTAssertEqual(Array(header[2..<10]), session.bytes)
        XCTAssertEqual(Array(header[10..<18]), [1, 2, 3, 4, 5, 6, 7, 8])
        XCTAssertEqual(Array(header[18..<20]), [0x00, 0x20]) // 32 octets
    }

    func testDecodeAcceptsDataSlice() throws {
        // Une tranche de Data ne commence pas à l'indice 0 : piège classique.
        let encoded = try validFrame(.challenge).encoded()
        let padded = Data([0xFF, 0xFF]) + encoded
        let slice = padded[2...]
        XCTAssertEqual(try Frame.decode(slice), try validFrame(.challenge))
    }

    // MARK: - E6 : tailles limites

    func testE6_emptyInputIsRejected() {
        XCTAssertThrowsError(try Frame.decode(Data())) { XCTAssertEqual($0 as? WireError, .tooShort) }
    }

    func testE6_truncatedHeaderIsRejected() throws {
        let encoded = try validFrame(.challenge).encoded()
        for n in 1..<WireFormat.headerSize {
            XCTAssertThrowsError(try Frame.decode(encoded.prefix(n))) {
                XCTAssertEqual($0 as? WireError, .tooShort)
            }
        }
    }

    func testE6_maxPlusOneIsRejected() {
        let tooBig = Data(repeating: 0, count: WireFormat.maxFrameSize + 1)
        XCTAssertThrowsError(try Frame.decode(tooBig)) { XCTAssertEqual($0 as? WireError, .tooLong) }
    }

    func testE6_truncatedPayloadIsRejected() throws {
        let encoded = try validFrame(.handshakeResponse).encoded()
        XCTAssertThrowsError(try Frame.decode(encoded.dropLast())) {
            XCTAssertEqual($0 as? WireError, .lengthMismatch)
        }
    }

    func testE6_extraTrailingByteIsRejected() throws {
        let encoded = try validFrame(.challenge).encoded() + Data([0])
        XCTAssertThrowsError(try Frame.decode(encoded)) { XCTAssertEqual($0 as? WireError, .lengthMismatch) }
    }

    // MARK: - E6 : champs invalides

    func testE6_unknownVersionIsRejected() throws {
        var bytes = [UInt8](try validFrame(.challenge).encoded())
        bytes[0] = 2
        XCTAssertThrowsError(try Frame.decode(Data(bytes))) {
            XCTAssertEqual($0 as? WireError, .unsupportedVersion(2))
        }
    }

    func testE6_unknownTypeIsRejected() throws {
        var bytes = [UInt8](try validFrame(.challenge).encoded())
        bytes[1] = 0x7F
        XCTAssertThrowsError(try Frame.decode(Data(bytes))) {
            XCTAssertEqual($0 as? WireError, .unknownType(0x7F))
        }
    }

    func testE6_knownTypeWithWrongSizeIsRejected() throws {
        // En-tête cohérent (longueur juste) mais taille non prévue pour ce type.
        var bytes = [UInt8](try validFrame(.challenge).encoded())
        bytes.append(0)
        bytes[19] = 33
        XCTAssertThrowsError(try Frame.decode(Data(bytes))) {
            XCTAssertEqual($0 as? WireError, .invalidPayloadSize(type: .challenge, size: 33))
        }
    }

    func testE6_encryptedFrameWithCounterZeroIsRejected() throws {
        var bytes = [UInt8](try validFrame(.challenge).encoded())
        bytes[17] = 0
        XCTAssertThrowsError(try Frame.decode(Data(bytes))) {
            XCTAssertEqual($0 as? WireError, .invalidCounter(type: .challenge, counter: 0))
        }
    }

    func testE6_plaintextFrameWithCounterIsRejected() throws {
        var bytes = [UInt8](try validFrame(.handshakeFinish).encoded())
        bytes[17] = 1
        XCTAssertThrowsError(try Frame.decode(Data(bytes))) {
            XCTAssertEqual($0 as? WireError, .invalidCounter(type: .handshakeFinish, counter: 1))
        }
    }

    func testE6_constructorRefusesWhatDecoderRefuses() {
        XCTAssertThrowsError(try Frame(type: .challenge, sessionID: session, counter: 1, payload: Data(count: 31)))
        XCTAssertThrowsError(try Frame(type: .challenge, sessionID: session, counter: 0, payload: Data(count: 32)))
        XCTAssertThrowsError(try SessionID(bytes: [1, 2, 3]))
    }

    // MARK: - E6 : fuzzing

    /// 20 000 tampons aléatoires : jamais de plantage, seulement des WireError.
    /// Si par hasard un tampon est valide, il doit se ré-encoder à l'identique.
    func testE6_fuzzRandomBuffers() {
        var rng = SplitMix64(seed: 0xA5A5_2026)
        for _ in 0..<20_000 {
            let size = Int.random(in: 0...(WireFormat.maxFrameSize + 8), using: &rng)
            let data = Data((0..<size).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
            assertDecodesCleanly(data)
        }
    }

    /// Mutations d'une trame valide (bits inversés, octets remplacés, troncature) :
    /// teste les chemins proches du format réel, que l'aléatoire pur atteint rarement.
    func testE6_fuzzMutatedValidFrames() throws {
        var rng = SplitMix64(seed: 0x5EED_E6)
        let seeds = try MessageType.allCases.map { try validFrame($0).encoded() }
        for _ in 0..<20_000 {
            var bytes = [UInt8](seeds.randomElement(using: &rng)!)
            switch Int.random(in: 0..<3, using: &rng) {
            case 0:
                let i = Int.random(in: 0..<bytes.count, using: &rng)
                bytes[i] ^= UInt8(1) << UInt8.random(in: 0..<8, using: &rng)
            case 1:
                let i = Int.random(in: 0..<min(bytes.count, WireFormat.headerSize), using: &rng)
                bytes[i] = UInt8.random(in: .min ... .max, using: &rng)
            default:
                bytes = Array(bytes.prefix(Int.random(in: 0...bytes.count, using: &rng)))
            }
            assertDecodesCleanly(Data(bytes))
        }
    }

    private func assertDecodesCleanly(_ data: Data, file: StaticString = #filePath, line: UInt = #line) {
        do {
            let frame = try Frame.decode(data)
            XCTAssertEqual(frame.encoded(), data, file: file, line: line)
        } catch is WireError {
            // Rejet propre attendu.
        } catch {
            XCTFail("Erreur inattendue \(error)", file: file, line: line)
        }
    }
}

/// Générateur déterministe pour que le fuzzing soit reproductible en CI.
/// Ne sert qu'aux tests, jamais à la crypto.
struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
