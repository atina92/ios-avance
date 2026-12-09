import AvanceCore
import CoreBluetooth
import Foundation
import os

/// iPhone = périphérique BLE (serveur GATT). Le Mac écrit sur `toPhone` et reçoit
/// les réponses par notification sur `toMac`. Tout tourne sur la file principale.
///
/// Ce service ne connaît que des octets : découpage et réassemblage des trames.
/// Le protocole (handshake, canal, défis) est dans PhoneModel.
final class PeripheralService: NSObject, CBPeripheralManagerDelegate {
    var onFrame: ((Data) -> Void)?
    /// true quand un Mac est abonné aux notifications (= connecté), false à la déconnexion.
    var onCentralChange: ((Bool) -> Void)?

    private var manager: CBPeripheralManager!
    private let serviceUUID = CBUUID(string: BLEConstants.serviceUUID)
    private var toPhone: CBMutableCharacteristic?
    private var toMac: CBMutableCharacteristic?
    private var central: CBCentral?
    private var reassembler = Reassembler()
    private var outbox: [Data] = []
    private var wantsRunning = false

    override init() {
        super.init()
        manager = CBPeripheralManager(
            delegate: self, queue: .main,
            options: [CBPeripheralManagerOptionRestoreIdentifierKey: "fr.m2.avance.peripheral"])
    }

    func start() {
        wantsRunning = true
        setUpIfPossible()
    }

    func stop() {
        wantsRunning = false
        manager.stopAdvertising()
        manager.removeAllServices()
        toPhone = nil
        toMac = nil
        central = nil
        outbox.removeAll()
        reassembler.reset()
    }

    /// Envoie une trame encodée au Mac abonné, découpée selon son MTU.
    func send(_ frame: Data) {
        guard let central else { return }
        do {
            outbox += try Fragmenter.split(frame, maxChunkSize: central.maximumUpdateValueLength)
        } catch {
            journal("BLE : découpage impossible (\(error))")
            return
        }
        journal("BLE : envoi de \(frame.count) octets")
        flush()
    }

    private func flush() {
        guard let toMac, let central else { return }
        while let chunk = outbox.first {
            // false = file d'envoi pleine : on reprend dans peripheralManagerIsReady.
            guard manager.updateValue(chunk, for: toMac, onSubscribedCentrals: [central]) else { return }
            outbox.removeFirst()
        }
    }

    private func setUpIfPossible() {
        guard wantsRunning, manager.state == .poweredOn, toPhone == nil else { return }
        // On repart toujours d'un GATT propre : un service ou une annonce restés d'une
        // ancienne exécution (restauration iOS) bloquaient la connexion du Mac.
        manager.stopAdvertising()
        manager.removeAllServices()
        journal("BLE : ajout du service Avance")
        let toPhone = CBMutableCharacteristic(
            type: CBUUID(string: BLEConstants.toPhoneCharacteristicUUID),
            properties: [.write], value: nil, permissions: [.writeable])
        let toMac = CBMutableCharacteristic(
            type: CBUUID(string: BLEConstants.toMacCharacteristicUUID),
            properties: [.notify], value: nil, permissions: [.readable])
        let service = CBMutableService(type: serviceUUID, primary: true)
        service.characteristics = [toPhone, toMac]
        self.toPhone = toPhone
        self.toMac = toMac
        manager.add(service)
    }

    private func startAdvertising() {
        guard wantsRunning else { return }
        if manager.isAdvertising { manager.stopAdvertising() }
        // Aucun nom local dans l'annonce : seulement l'UUID de service [I1].
        manager.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [serviceUUID]])
        journal("BLE : demande d'annonce envoyée")
    }

    // MARK: - CBPeripheralManagerDelegate

    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        journal("BLE : Bluetooth de l'iPhone \(Self.describe(peripheral.state))")
        if peripheral.state == .poweredOn {
            if wantsRunning {
                setUpIfPossible()
            } else {
                // Rien à annoncer (pas d'appairage) : on nettoie ce qu'une ancienne exécution a laissé.
                peripheral.stopAdvertising()
                peripheral.removeAllServices()
            }
        } else {
            toPhone = nil
            toMac = nil
            if central != nil { central = nil; onCentralChange?(false) }
        }
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, willRestoreState dict: [String: Any]) {
        // Relance par iOS : on ne réutilise pas l'ancien service. Il sera supprimé et
        // recréé proprement quand le modèle demandera start() (ou supprimé s'il ne le demande pas).
        let count = (dict[CBPeripheralManagerRestoredStateServicesKey] as? [CBMutableService])?.count ?? 0
        journal("BLE : état restauré par iOS (\(count) service(s) ancien(s), recréation)")
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        if let error {
            journal("BLE : ajout du service impossible (\(error.localizedDescription))")
            toPhone = nil
            return
        }
        journal("BLE : service ajouté")
        startAdvertising()
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
        guard characteristic.uuid.uuidString == BLEConstants.toMacCharacteristicUUID else { return }
        // Un seul Mac à la fois : un nouvel abonné remplace l'ancien (nouvelle session).
        self.central = central
        outbox.removeAll()
        reassembler.reset()
        journal("BLE : un Mac s'est abonné (MTU utile \(central.maximumUpdateValueLength) octets)")
        onCentralChange?(true)
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didUnsubscribeFrom characteristic: CBCharacteristic) {
        guard central.identifier == self.central?.identifier else { return }
        self.central = nil
        outbox.removeAll()
        reassembler.reset()
        journal("BLE : le Mac s'est désabonné")
        onCentralChange?(false)
    }

    func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        if let error {
            journal("BLE : annonce impossible (\(error.localizedDescription))")
        } else {
            journal("BLE : annonce en cours, visible par le Mac")
        }
    }

    static func describe(_ state: CBManagerState) -> String {
        switch state {
        case .poweredOn: return "allumé"
        case .poweredOff: return "éteint"
        case .unauthorized: return "non autorisé (Réglages > Avance > Bluetooth)"
        case .unsupported: return "non pris en charge"
        case .resetting: return "en réinitialisation"
        default: return "inconnu"
        }
    }

    func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        flush()
    }

    func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        guard let first = requests.first else { return }
        for request in requests {
            guard request.characteristic.uuid.uuidString == BLEConstants.toPhoneCharacteristicUUID,
                  request.central.identifier == central?.identifier,
                  let value = request.value else {
                journal("BLE : écriture refusée (Mac non abonné ou mauvaise caractéristique)")
                peripheral.respond(to: first, withResult: .writeNotPermitted)
                return
            }
            do {
                if let frame = try reassembler.append(value) { onFrame?(frame) }
            } catch {
                journal("BLE : morceau invalide (\(error))")
                peripheral.respond(to: first, withResult: .invalidAttributeValueLength)
                return
            }
        }
        peripheral.respond(to: first, withResult: .success)
    }
}
