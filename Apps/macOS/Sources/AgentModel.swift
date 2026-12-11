import AppKit
import AvanceCore
import CryptoKit
import Foundation
import LocalAuthentication
import os

/// Cœur de l'agent macOS : appairage, handshake, boucle de défi toutes les 2 s,
/// machine de présence et verrouillage. Tout s'exécute sur la file principale.
final class AgentModel: ObservableObject {
    @Published private(set) var presence: PresenceState?
    @Published private(set) var isPaired = false
    @Published private(set) var isConnected = false
    @Published private(set) var isSecured = false
    @Published private(set) var lastRSSI: Int?
    @Published private(set) var qrString: String?
    @Published private(set) var warnings: [String] = []
    @Published private(set) var hardwareBacked = IdentityKeys.hasSecureEnclave

    private enum Account {
        static let identity = "mac.identity"
        static let phoneIdentity = "mac.peer.phone.identity"
        static let phoneBiometric = "mac.peer.phone.biometric"
    }

    private let config = PresenceConfig.default
    private let clock = SystemClock()
    private let ble = CentralService()
    private var identity: IdentitySigner?
    private var phone: PairedPhone?
    private var offer: PairingOffer?
    private var handshake: MacHandshake?
    private var channel: SecureChannel?
    private var machine: PresenceMachine?
    private var tracker = ChallengeTracker()
    private var timer: Timer?
    private var qrTimer: Timer?

    init() {
        ble.onReady = { [weak self] in self?.connectionReady() }
        ble.onDisconnect = { [weak self] in self?.connectionLost() }
        ble.onFrame = { [weak self] data in self?.receive(data) }
        ble.onRSSI = { [weak self] rssi in self?.lastRSSI = rssi }

        do {
            identity = try IdentityKeys.loadOrCreate(account: Account.identity, protection: .identity)
        } catch {
            warnings.append("Clé d'identité du Mac impossible à créer : \(error.localizedDescription)")
        }
        if let id = try? PeerKeys.load(account: Account.phoneIdentity),
           let bio = try? PeerKeys.load(account: Account.phoneBiometric) {
            phone = PairedPhone(identityKey: id, biometricKey: bio)
        }
        isPaired = phone != nil
        journal("Démarrage : clé du Mac \(IdentityKeys.hasSecureEnclave ? "en Secure Enclave" : "logicielle"), \(isPaired ? "iPhone déjà appairé" : "aucun iPhone appairé")")

        observeScreenLock()
        runStartupChecks()
        if isPaired { startMonitoring() }
    }

    // MARK: - Appairage

    /// Nouvelle offre : QR valable 60 s, affiché dans la fenêtre d'appairage.
    func showPairingQR() {
        guard let identity else { return }
        let offer = PairingOffer(macIdentityKey: identity.publicKey, clock: clock)
        self.offer = offer
        qrString = offer.qrString
        journal("Appairage : nouveau QR affiché (valable 60 s)")
        qrTimer?.invalidate()
        qrTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            guard let self else { return }
            let next = self.offer?.qrString // nil dès l'expiration ou l'usage [I6]
            if self.qrString != nil, next == nil, !self.isPaired { journal("Appairage : QR expiré ou utilisé") }
            self.qrString = next
        }
        ble.start()
    }

    func cancelPairing() {
        offer = nil
        qrString = nil
        qrTimer?.invalidate()
        if !isPaired { ble.stop() }
    }

    private func savePairing(_ newPhone: PairedPhone) {
        do {
            try PeerKeys.save(newPhone.identityKey, account: Account.phoneIdentity)
            try PeerKeys.save(newPhone.biometricKey, account: Account.phoneBiometric)
        } catch {
            warnings.append("Appairage non enregistré : \(error.localizedDescription)")
        }
        phone = newPhone
        isPaired = true
        journal("Appairage : réussi, iPhone enregistré")
        cancelPairing()
        startMonitoring()
    }

    // MARK: - Connexion et handshake

    private func connectionReady() {
        isConnected = true
        guard let identity else { return }
        let mode: MacHandshake.Mode
        if let offer, offer.qrString != nil {
            mode = .pairing(offer)
        } else if let phone {
            mode = .paired(phone)
        } else {
            journal("Handshake : aucun QR actif ni iPhone appairé, déconnexion")
            ble.dropCurrent(ignoreFor: 5)
            return
        }
        let hs = MacHandshake(identity: identity, mode: mode)
        guard let initFrame = try? hs.initFrame() else { return }
        handshake = hs
        if case .pairing = mode {
            journal("Handshake : début (mode appairage)")
        } else {
            journal("Handshake : début (iPhone connu)")
        }
        ble.send(initFrame.encoded())
    }

    static func describe(_ state: PresenceState) -> String {
        switch state {
        case .present: return "Présent"
        case .doubt: return "Doute"
        case .locked: return "Verrouillé"
        case .paused: return "En pause"
        }
    }

    private func connectionLost() {
        isConnected = false
        endSession()
        if tracker.cancel() { record(.challengeMissed) }
    }

    private func endSession() {
        channel?.close()
        channel = nil
        handshake = nil
        isSecured = false
    }

    private func receive(_ data: Data) {
        let frame: Frame
        do {
            frame = try Frame.decode(data)
        } catch {
            journal("Trame reçue invalide (\(error)), ignorée") // [E6]
            return
        }
        if frame.type != .challengeResponse { journal("Trame reçue : \(frame.type)") }

        switch frame.type {
        case .handshakeResponse, .pairingResponse:
            handleResponse(frame)
        case .challengeResponse:
            handleChallengeResponse(frame)
        case .unpairRequest:
            handleUnpairRequest(frame)
        default:
            return
        }
    }

    private func handleResponse(_ frame: Frame) {
        guard let hs = handshake else {
            journal("Handshake : réponse reçue sans handshake en cours, ignorée")
            return
        }
        handshake = nil
        do {
            let result = try hs.handle(frame)
            channel = SecureChannel(keys: result.keys)
            isSecured = true
            journal("Handshake : réussi, canal chiffré ouvert")
            ble.send(result.finish.encoded())
            // L'iPhone vient de se reconnecter : il apprend tout de suite l'état réel de la session.
            sendMacState(ScreenLocker.isSessionLocked() ? .locked : .unlocked)
            if let newPhone = result.newlyPaired { savePairing(newPhone) }
        } catch {
            // Imposteur, mauvaise clé, QR expiré ou déjà utilisé : on coupe et on cherche ailleurs.
            journal("Handshake : refusé (\(error)), iPhone ignoré 30 s")
            if case .pairing(_)? = error as? HandshakeError { qrString = nil }
            ble.dropCurrent(ignoreFor: 30)
        }
    }

    private func handleChallengeResponse(_ frame: Frame) {
        guard let channel else { return }
        let now = clock.now()
        guard let echo = try? channel.open(frame) else {
            // Déchiffrement raté = défi manqué [T1].
            if tracker.cancel() { record(.challengeMissed) }
            return
        }
        if tracker.verify(echo, now: now) {
            record(.challengeAnswered(rssi: lastRSSI))
        } else {
            record(.challengeMissed) // mauvais écho ou hors délai [S1]
        }
    }

    private func handleUnpairRequest(_ frame: Frame) {
        guard let channel, let phone, let signature = try? channel.open(frame) else { return }
        guard UnpairRequest.verify(signature: signature, transcriptHash: channel.transcriptHash,
                                   biometricKey: phone.biometricKey) else {
            journal("Désappairage refusé : signature Face ID invalide")
            return
        }
        journal("Désappairage demandé par l'iPhone (Face ID vérifié)")
        forgetPhone()
    }

    // MARK: - Boucle de présence

    private func startMonitoring() {
        machine = PresenceMachine(config: config, now: clock.now())
        presence = machine?.state
        ble.start()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: config.challengeInterval, repeats: true) { [weak self] _ in
            self?.tick()
        }
        timer?.tolerance = 0.1
    }

    private func stopMonitoring() {
        timer?.invalidate()
        timer = nil
        machine = nil
        presence = nil
    }

    private func tick() {
        let now = clock.now()
        if tracker.expire(now: now) { record(.challengeMissed) }

        guard let channel, channel.isOpen else {
            _ = tracker.cancel()
            record(.challengeMissed) // pas de canal = iPhone absent ou app iOS tuée [D4]
            record(.tick)
            return
        }
        let challenge = tracker.issue(now: now)
        guard let frame = try? channel.seal(.challenge, challenge) else {
            _ = tracker.cancel()
            record(.challengeMissed)
            record(.tick)
            return
        }
        ble.send(frame.encoded())
        ble.readRSSI()
        // Délai de réponse de 1 s, vérifié sans attendre le tick suivant (E7).
        DispatchQueue.main.asyncAfter(deadline: .now() + config.responseDeadline) { [weak self] in
            guard let self else { return }
            if self.tracker.expire(now: self.clock.now()) { self.record(.challengeMissed) }
            self.record(.tick)
        }
        record(.tick)
    }

    private func record(_ event: PresenceEvent) {
        guard var machine else { return }
        let mustLock = machine.handle(event, now: clock.now())
        self.machine = machine
        if presence != machine.state {
            journal("Présence : \(Self.describe(machine.state))")
            presence = machine.state
        }
        if mustLock {
            journal("Verrouillage du Mac")
            ScreenLocker.lock()
            ScreenLocker.verifyLock { [weak self] in
                self?.warnings.append("Le verrouillage n'a pas pris effet : verrouillez à la main (⌃⌘Q) et envoyez le journal (D6).")
            }
        }
    }

    // MARK: - Session macOS

    private func observeScreenLock() {
        let center = DistributedNotificationCenter.default()
        center.addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"), object: nil, queue: .main
        ) { [weak self] _ in
            self?.record(.screenUnlockedByUser)
            self?.sendMacState(.unlocked)
        }
        // Tout verrouillage, par l'agent, par ⌃⌘Q ou par inactivité.
        center.addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
        ) { [weak self] _ in
            self?.sendMacState(.locked)
        }
    }

    /// Informe l'iPhone de l'état de la session, s'il est connecté (sinon rien : il le saura
    /// au prochain handshake). Information d'affichage seulement côté iPhone.
    private func sendMacState(_ state: MacLockState) {
        guard let channel, channel.isOpen, let frame = try? channel.seal(.macState, state.plaintext) else { return }
        ble.send(frame.encoded())
        journal("État envoyé à l'iPhone : \(state == .locked ? "verrouillé" : "déverrouillé")")
    }

    // MARK: - Pause et désappairage locaux (mot de passe macOS)

    /// [D1] Pause de 30 min au plus, après authentification de l'utilisateur du Mac.
    func pause() {
        authenticate(reason: "suspendre le verrouillage automatique pendant 30 minutes") { [weak self] in
            guard let self else { return }
            self.record(.pause(self.config.maxPause))
        }
    }

    func unpairLocally() {
        authenticate(reason: "désappairer l'iPhone") { [weak self] in self?.forgetPhone() }
    }

    private func forgetPhone() {
        endSession()
        stopMonitoring()
        ble.stop()
        try? KeychainStore.delete(account: Account.phoneIdentity)
        try? KeychainStore.delete(account: Account.phoneBiometric)
        phone = nil
        isPaired = false
    }

    private func authenticate(reason: String, then action: @escaping () -> Void) {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            guard ok else { return }
            DispatchQueue.main.async(execute: action)
        }
    }

    // MARK: - Contrôles au démarrage

    private func runStartupChecks() {
        DispatchQueue.global(qos: .utility).async {
            var found: [String] = []
            switch ScreenLocker.passwordDelay() {
            case .immediate: break
            case .delayed(let delay):
                found.append("Le mot de passe n'est exigé qu'après \(delay) : réglez-le sur « Immédiatement » (D6).")
            case .off:
                found.append("Aucun mot de passe n'est exigé après la veille : le verrouillage serait sans effet (D6).")
            case .unknown:
                found.append("Impossible de lire le réglage du mot de passe après veille (D6).")
            }
            if ScreenLocker.idleLockEnabled() == false {
                found.append("Aucun verrouillage par inactivité : activez la veille de l'écran ou l'économiseur (S5).")
            }
            DispatchQueue.main.async {
                self.warnings += found
                found.forEach { journal("Contrôle : \($0)") }
                if found.isEmpty { journal("Contrôle : réglages de verrouillage corrects") }
            }
        }
    }
}
