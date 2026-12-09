import Foundation

/// Identifiants GATT partagés par l'iPhone (périphérique) et le Mac (central).
///
/// [I1] Limite connue : l'UUID de service est fixe, il révèle « un utilisateur d'Avance »
/// à proximité, sans identifier l'appareil (l'adresse BLE de l'iPhone est aléatoire et
/// change régulièrement, et l'annonce ne contient aucun nom). Un UUID tournant dérivé
/// d'un secret partagé est reporté après J3.
public enum BLEConstants {
    public static let serviceUUID = "8E6B1F2A-6A4C-4E43-9C55-0A7A2B1D5E01"
    /// Mac -> iPhone, écriture avec réponse.
    public static let toPhoneCharacteristicUUID = "8E6B1F2A-6A4C-4E43-9C55-0A7A2B1D5E02"
    /// iPhone -> Mac, notification.
    public static let toMacCharacteristicUUID = "8E6B1F2A-6A4C-4E43-9C55-0A7A2B1D5E03"
}
