import AvanceCore
import CoreBluetooth
import Foundation
import os

/// Mac = central BLE. Cherche l'iPhone par l'UUID de service, s'y connecte, s'abonne
/// aux notifications, puis signale `onReady`. Reconnexion automatique après coupure.
/// Tout tourne sur la file principale.
final class CentralService: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    var onReady: (() -> Void)?
    var onDisconnect: (() -> Void)?
    var onFrame: ((Data) -> Void)?
    var onRSSI: ((Int) -> Void)?

    private let log = Logger(subsystem: "fr.m2.avance.mac", category: "ble")
    private var manager: CBCentralManager!
    private let serviceUUID = CBUUID(string: BLEConstants.serviceUUID)
    private let toPhoneUUID = CBUUID(string: BLEConstants.toPhoneCharacteristicUUID)
    private let toMacUUID = CBUUID(string: BLEConstants.toMacCharacteristicUUID)
    private var peripheral: CBPeripheral?
    private var toPhone: CBCharacteristic?
    private var reassembler = Reassembler()
    private var wantsRunning = false
    /// Périphériques qui ont échoué au handshake : ignorés un moment (un imposteur ne bloque pas la recherche).
    private var ignoredUntil: [UUID: Date] = [:]

    override init() {
        super.init()
        manager = CBCentralManager(delegate: self, queue: .main)
    }

    var isConnected: Bool { toPhone != nil }

    func start() {
        wantsRunning = true
        scanIfNeeded()
    }

    func stop() {
        wantsRunning = false
        manager.stopScan()
        if let peripheral { manager.cancelPeripheralConnection(peripheral) }
        reset()
    }

    /// Coupe la connexion en cours et ignore ce périphérique pendant `seconds`.
    func dropCurrent(ignoreFor seconds: TimeInterval) {
        guard let peripheral else { return }
        ignoredUntil[peripheral.identifier] = Date().addingTimeInterval(seconds)
        manager.cancelPeripheralConnection(peripheral)
    }

    func send(_ frame: Data) {
        guard let peripheral, let toPhone else { return }
        let max = peripheral.maximumWriteValueLength(for: .withResponse)
        guard let chunks = try? Fragmenter.split(frame, maxChunkSize: max) else { return }
        journal("BLE : envoi de \(frame.count) octets en \(chunks.count) morceau(x)")
        // CoreBluetooth met les écritures avec réponse en file, dans l'ordre.
        for chunk in chunks { peripheral.writeValue(chunk, for: toPhone, type: .withResponse) }
    }

    func readRSSI() {
        peripheral?.readRSSI()
    }

    private func reset() {
        peripheral = nil
        toPhone = nil
        reassembler.reset()
    }

    private func scanIfNeeded() {
        guard wantsRunning, manager.state == .poweredOn, peripheral == nil else { return }
        manager.scanForPeripherals(withServices: [serviceUUID], options: nil)
        journal("BLE : recherche d'un iPhone Avance…")
    }

    // MARK: - CBCentralManagerDelegate

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        journal("BLE : Bluetooth du Mac \(Self.describe(central.state))")
        if central.state == .poweredOn {
            scanIfNeeded()
        } else if peripheral != nil {
            reset()
            onDisconnect?()
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        if let until = ignoredUntil[peripheral.identifier], until > Date() { return }
        guard self.peripheral == nil else { return }
        journal("BLE : iPhone trouvé (RSSI \(RSSI.intValue) dBm), connexion…")
        central.stopScan()
        self.peripheral = peripheral
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self, self.peripheral === peripheral, self.toPhone == nil else { return }
            journal("BLE : toujours en cours après 5 s (état \(Self.describe(peripheral.state)))")
        }
        // Si rien n'aboutit en 20 s, on abandonne et on relance la recherche.
        DispatchQueue.main.asyncAfter(deadline: .now() + 20) { [weak self] in
            guard let self, self.peripheral === peripheral, self.toPhone == nil else { return }
            journal("BLE : connexion bloquée à l'état \(Self.describe(peripheral.state)), nouvel essai")
            self.manager.cancelPeripheralConnection(peripheral)
            self.reset()
            self.scanIfNeeded()
        }
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        journal("BLE : connecté, recherche du service")
        peripheral.discoverServices([serviceUUID])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard self.peripheral == nil || self.peripheral === peripheral else { return }
        journal("BLE : échec de connexion (\(error?.localizedDescription ?? "inconnu"))")
        reset()
        scanIfNeeded()
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        // Déconnexion d'un ancien périphérique déjà abandonné : rien à faire.
        guard self.peripheral == nil || self.peripheral === peripheral else { return }
        let wasReady = toPhone != nil
        journal("BLE : déconnecté (\(error?.localizedDescription ?? "normal"))")
        reset()
        if wasReady { onDisconnect?() }
        scanIfNeeded()
    }

    // MARK: - CBPeripheralDelegate

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let service = peripheral.services?.first(where: { $0.uuid == serviceUUID }) else {
            journal("BLE : service Avance absent (\(error?.localizedDescription ?? "aucun service")), déconnexion")
            manager.cancelPeripheralConnection(peripheral)
            return
        }
        peripheral.discoverCharacteristics([toPhoneUUID, toMacUUID], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        let chars = service.characteristics ?? []
        guard let toMac = chars.first(where: { $0.uuid == toMacUUID }),
              chars.contains(where: { $0.uuid == toPhoneUUID }) else {
            journal("BLE : caractéristiques absentes, déconnexion")
            manager.cancelPeripheralConnection(peripheral)
            return
        }
        peripheral.setNotifyValue(true, for: toMac)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard characteristic.uuid == toMacUUID else { return }
        guard error == nil, characteristic.isNotifying else {
            journal("BLE : abonnement refusé (\(error?.localizedDescription ?? "inconnu"))")
            manager.cancelPeripheralConnection(peripheral)
            return
        }
        toPhone = characteristic.service?.characteristics?.first(where: { $0.uuid == toPhoneUUID })
        reassembler.reset()
        journal("BLE : abonné aux notifications, prêt")
        onReady?()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard characteristic.uuid == toMacUUID, error == nil, let value = characteristic.value else { return }
        do {
            if let frame = try reassembler.append(value) { onFrame?(frame) }
        } catch {
            journal("BLE : morceau invalide ignoré (\(error))")
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        if let error { journal("BLE : écriture refusée par l'iPhone (\(error.localizedDescription))") }
    }

    static func describe(_ state: CBPeripheralState) -> String {
        switch state {
        case .disconnected: return "déconnecté"
        case .connecting: return "connexion en cours"
        case .connected: return "connecté"
        case .disconnecting: return "déconnexion en cours"
        @unknown default: return "inconnu"
        }
    }

    static func describe(_ state: CBManagerState) -> String {
        switch state {
        case .poweredOn: return "allumé"
        case .poweredOff: return "éteint"
        case .unauthorized: return "non autorisé (Réglages > Confidentialité > Bluetooth)"
        case .unsupported: return "non pris en charge"
        case .resetting: return "en réinitialisation"
        default: return "inconnu"
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didReadRSSI RSSI: NSNumber, error: Error?) {
        guard error == nil else { return }
        onRSSI?(RSSI.intValue)
    }
}
