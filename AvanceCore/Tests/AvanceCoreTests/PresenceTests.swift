import XCTest
@testable import AvanceCore

/// Tests de la machine d'états de présence et du suivi des défis (lot 1.5).
/// Menaces couvertes :
/// - E7 : départ de l'utilisateur, verrouillage en 15 s au plus (2 défis manqués + 10 s de Doute).
/// - D1 : brouillage = défis manqués = verrouillage ; pause locale bornée à 30 min.
/// - E2 : la machine ne sort jamais seule de l'état Verrouillé.
/// - S1 : un défi ne vaut que pour une réponse exacte, à temps, une seule fois.
final class PresenceTests: XCTestCase {

    private let near = -50

    /// Machine passée en Présent à l'instant `t` (3 réponses pendant la grâce de démarrage).
    private func presentMachine(at t: TimeInterval) -> PresenceMachine {
        var m = PresenceMachine(now: t)
        for _ in 0..<3 { m.handle(.challengeAnswered(rssi: near), now: t) }
        XCTAssertEqual(m.state, .present)
        return m
    }

    // MARK: - Démarrage

    func testStartsInDoubtWithAStartupGrace() {
        var m = PresenceMachine(now: 100)
        XCTAssertEqual(m.state, .doubt(lockAt: 130))
        XCTAssertFalse(m.handle(.tick, now: 129.9))
        XCTAssertTrue(m.handle(.tick, now: 130))
        XCTAssertEqual(m.state, .locked)
    }

    func testThreeGoodAnswersMakeThePhonePresent() {
        var m = PresenceMachine(now: 0)
        m.handle(.challengeAnswered(rssi: near), now: 1)
        m.handle(.challengeAnswered(rssi: nil), now: 2)
        XCTAssertEqual(m.state, .doubt(lockAt: 30))
        m.handle(.challengeAnswered(rssi: near), now: 3)
        XCTAssertEqual(m.state, .present)
    }

    // MARK: - E7 : délai de verrouillage

    func testE7_departureLocksWithin15Seconds() {
        // Dernière réponse à t = 0. Défis à t = 2, 4, 6… déclarés manqués 1 s plus tard.
        // Horloge simulée par pas de 0,5 s, comme un timer.
        var m = presentMachine(at: 0)
        var lockedAt: TimeInterval?
        for step in 1...80 {
            let t = TimeInterval(step) * 0.5
            let missed = t >= 3 && t.truncatingRemainder(dividingBy: 2) == 1
            let lockNow = m.handle(missed ? .challengeMissed : .tick, now: t)
            if lockNow {
                XCTAssertNil(lockedAt, "le verrouillage ne doit être demandé qu'une fois")
                lockedAt = t
            }
        }
        XCTAssertEqual(lockedAt, 15, "2 défis manqués (t = 3 et 5) puis 10 s de Doute")
        XCTAssertEqual(m.state, .locked)
    }

    func testE7_oneMissIsNotEnoughForDoubt() {
        var m = presentMachine(at: 0)
        m.handle(.challengeMissed, now: 3)
        XCTAssertEqual(m.state, .present)
        m.handle(.challengeAnswered(rssi: near), now: 5)
        m.handle(.challengeMissed, now: 7)
        XCTAssertEqual(m.state, .present, "les défis manqués doivent être consécutifs")
        m.handle(.challengeMissed, now: 9)
        XCTAssertEqual(m.state, .doubt(lockAt: 19))
    }

    func testE7_doubtEndsAfterThreeConsecutiveGoodAnswers() {
        var m = presentMachine(at: 0)
        m.handle(.challengeMissed, now: 1)
        m.handle(.challengeMissed, now: 2) // Doute, verrouillage à 12
        m.handle(.challengeAnswered(rssi: near), now: 3)
        m.handle(.challengeAnswered(rssi: near), now: 4)
        m.handle(.challengeMissed, now: 5) // remet le compte à zéro
        m.handle(.challengeAnswered(rssi: near), now: 6)
        m.handle(.challengeAnswered(rssi: near), now: 7)
        XCTAssertEqual(m.state, .doubt(lockAt: 12))
        m.handle(.challengeAnswered(rssi: near), now: 8)
        XCTAssertEqual(m.state, .present)
    }

    func testE7_partialReturnDoesNotCancelTheLock() {
        var m = presentMachine(at: 0)
        m.handle(.challengeMissed, now: 1)
        m.handle(.challengeMissed, now: 2)
        m.handle(.challengeAnswered(rssi: near), now: 3)
        m.handle(.challengeAnswered(rssi: near), now: 4)
        XCTAssertTrue(m.handle(.tick, now: 12))
        XCTAssertEqual(m.state, .locked)
    }

    func testE7_missesDuringDoubtDoNotPostponeTheLock() {
        var m = presentMachine(at: 0)
        m.handle(.challengeMissed, now: 1)
        m.handle(.challengeMissed, now: 2)
        for t in stride(from: 3.0, to: 12.0, by: 1.0) {
            XCTAssertFalse(m.handle(.challengeMissed, now: t))
        }
        XCTAssertEqual(m.state, .doubt(lockAt: 12))
        XCTAssertTrue(m.handle(.challengeMissed, now: 12))
    }

    func testWeakSignalCountsAsAMiss() {
        var m = presentMachine(at: 0)
        m.handle(.challengeAnswered(rssi: -80), now: 1)
        m.handle(.challengeAnswered(rssi: -80), now: 2)
        XCTAssertEqual(m.state, .present, "-80 dBm est encore accepté")
        m.handle(.challengeAnswered(rssi: -81), now: 3)
        m.handle(.challengeAnswered(rssi: -95), now: 4)
        XCTAssertEqual(m.state, .doubt(lockAt: 14))
    }

    // MARK: - E2 : jamais de déverrouillage

    func testE2_lockedStateIgnoresAnswersAndTicks() {
        var m = PresenceMachine(now: 0)
        XCTAssertTrue(m.handle(.tick, now: 30))
        for t in 31...40 {
            XCTAssertFalse(m.handle(.challengeAnswered(rssi: near), now: TimeInterval(t)))
        }
        XCTAssertFalse(m.handle(.tick, now: 100))
        XCTAssertFalse(m.handle(.challengeMissed, now: 101))
        XCTAssertEqual(m.state, .locked)
    }

    func testE2_onlyTheUserUnlockingLeavesLocked() {
        var m = PresenceMachine(now: 0)
        m.handle(.tick, now: 30)
        m.handle(.screenUnlockedByUser, now: 200)
        XCTAssertEqual(m.state, .doubt(lockAt: 230), "retour en Doute avec la grâce de reconnexion")
    }

    func testUnlockEventOutsideLockedChangesNothing() {
        var m = presentMachine(at: 0)
        XCTAssertFalse(m.handle(.screenUnlockedByUser, now: 5))
        XCTAssertEqual(m.state, .present)
    }

    // MARK: - D1 : pause locale

    func testD1_pauseIsCappedAt30Minutes() {
        var m = presentMachine(at: 0)
        m.handle(.pause(3_600), now: 10)
        XCTAssertEqual(m.state, .paused(until: 10 + 30 * 60))
    }

    func testD1_negativePauseEndsImmediately() {
        var m = presentMachine(at: 0)
        m.handle(.pause(-5), now: 10)
        XCTAssertEqual(m.state, .paused(until: 10))
        m.handle(.tick, now: 10)
        XCTAssertEqual(m.state, .doubt(lockAt: 20))
    }

    func testD1_missesDuringPauseDoNotLockButPauseEndGoesToDoubt() {
        var m = presentMachine(at: 0)
        m.handle(.pause(60), now: 0)
        for t in 1...59 {
            XCTAssertFalse(m.handle(.challengeMissed, now: TimeInterval(t)))
        }
        XCTAssertEqual(m.state, .paused(until: 60))
        XCTAssertFalse(m.handle(.tick, now: 60))
        XCTAssertEqual(m.state, .doubt(lockAt: 70), "à la fin de la pause, l'iPhone doit refaire ses preuves")
        XCTAssertTrue(m.handle(.tick, now: 70))
    }

    func testD1_pauseCannotLiftALock() {
        var m = PresenceMachine(now: 0)
        m.handle(.tick, now: 30)
        m.handle(.pause(600), now: 31)
        XCTAssertEqual(m.state, .locked)
    }

    // MARK: - S1 : suivi des défis

    func testS1_challengeIs16FreshRandomBytes() {
        var tracker = ChallengeTracker()
        let a = tracker.issue(now: 0)
        let b = tracker.issue(now: 0)
        XCTAssertEqual(a.count, ChallengeTracker.size)
        XCTAssertNotEqual(a, b)
    }

    func testS1_exactEchoInTimeIsAccepted() {
        var tracker = ChallengeTracker()
        let c = tracker.issue(now: 10)
        XCTAssertTrue(tracker.verify(c, now: 10.999))
    }

    func testS1_wrongOrTruncatedEchoIsRejected() {
        var tracker = ChallengeTracker()
        var c = tracker.issue(now: 0)
        c[c.startIndex] ^= 0x01
        XCTAssertFalse(tracker.verify(c, now: 0.1))

        let d = tracker.issue(now: 1)
        XCTAssertFalse(tracker.verify(d.prefix(15), now: 1.1))
        let e = tracker.issue(now: 2)
        XCTAssertFalse(tracker.verify(e + Data([0]), now: 2.1))
    }

    func testS1_lateEchoIsRejected() {
        var tracker = ChallengeTracker()
        let c = tracker.issue(now: 0)
        XCTAssertFalse(tracker.verify(c, now: 1.0))
    }

    func testS1_echoCanBeUsedOnlyOnce() {
        var tracker = ChallengeTracker()
        let c = tracker.issue(now: 0)
        XCTAssertTrue(tracker.verify(c, now: 0.2))
        XCTAssertFalse(tracker.verify(c, now: 0.3))
    }

    func testS1_oldChallengeIsWorthlessForTheNextOne() {
        var tracker = ChallengeTracker()
        let old = tracker.issue(now: 0)
        _ = tracker.issue(now: 2)
        XCTAssertFalse(tracker.verify(old, now: 2.1))
    }

    func testS1_failedEchoConsumesTheChallenge() {
        // Pas de deuxième essai : un attaquant ne peut pas deviner par tâtonnement.
        var tracker = ChallengeTracker()
        let c = tracker.issue(now: 0)
        XCTAssertFalse(tracker.verify(Data(repeating: 0, count: 16), now: 0.1))
        XCTAssertFalse(tracker.hasOutstanding)
        XCTAssertFalse(tracker.verify(c, now: 0.2))
    }

    func testS1_noOutstandingChallengeMeansNoAcceptance() {
        var tracker = ChallengeTracker()
        XCTAssertFalse(tracker.verify(Data(repeating: 0, count: 16), now: 0))
    }

    func testS1_clockGoingBackwardsRejectsTheEcho() {
        var tracker = ChallengeTracker()
        let c = tracker.issue(now: 10)
        XCTAssertFalse(tracker.verify(c, now: 9))
    }

    func testExpireReportsAMissOnlyOnceTheDeadlinePassed() {
        var tracker = ChallengeTracker()
        _ = tracker.issue(now: 0)
        XCTAssertFalse(tracker.expire(now: 0.5))
        XCTAssertTrue(tracker.hasOutstanding)
        XCTAssertTrue(tracker.expire(now: 1.0))
        XCTAssertFalse(tracker.hasOutstanding)
        XCTAssertFalse(tracker.expire(now: 2.0), "un défi expiré ne compte qu'une fois")
    }

    func testExpireTreatsClockGoingBackwardsAsAMiss() {
        var tracker = ChallengeTracker()
        _ = tracker.issue(now: 10)
        XCTAssertTrue(tracker.expire(now: 9))
    }

    func testCancelDropsTheOutstandingChallenge() {
        var tracker = ChallengeTracker()
        XCTAssertFalse(tracker.cancel())
        let c = tracker.issue(now: 0)
        XCTAssertTrue(tracker.cancel())
        XCTAssertFalse(tracker.verify(c, now: 0.1))
    }

    func testConstantTimeEquals() {
        XCTAssertTrue(ChallengeTracker.constantTimeEquals([1, 2, 3], [1, 2, 3]))
        XCTAssertFalse(ChallengeTracker.constantTimeEquals([1, 2, 3], [1, 2, 4]))
        XCTAssertFalse(ChallengeTracker.constantTimeEquals([1, 2], [1, 2, 3]))
    }
}
