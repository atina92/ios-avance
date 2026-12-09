import XCTest
@testable import AvanceCore

final class MacStateTests: XCTestCase {
    func testRoundTrip() throws {
        for state in [MacLockState.locked, .unlocked] {
            XCTAssertEqual(state.plaintext.count, MacLockState.plaintextSize)
            XCTAssertEqual(try MacLockState(plaintext: state.plaintext), state)
        }
    }

    func testPlaintextFitsFrame() {
        XCTAssertEqual(MacLockState.plaintextSize + 16, MessageType.macState.payloadSize)
        XCTAssertTrue(MessageType.macState.isEncrypted)
    }

    // [E6] Taille, valeur et bourrage stricts.
    func testRejectsWrongSize() {
        XCTAssertThrowsError(try MacLockState(plaintext: Data([1]))) {
            XCTAssertEqual($0 as? MacStateError, .invalidSize)
        }
        XCTAssertThrowsError(try MacLockState(plaintext: Data(repeating: 0, count: 17)))
    }

    func testRejectsUnknownState() {
        var bytes = [UInt8](repeating: 0, count: 16)
        bytes[0] = 2
        XCTAssertThrowsError(try MacLockState(plaintext: Data(bytes))) {
            XCTAssertEqual($0 as? MacStateError, .unknownState(2))
        }
    }

    func testRejectsNonZeroPadding() {
        var bytes = [UInt8](MacLockState.locked.plaintext)
        bytes[15] = 1
        XCTAssertThrowsError(try MacLockState(plaintext: Data(bytes))) {
            XCTAssertEqual($0 as? MacStateError, .nonZeroPadding)
        }
    }
}
