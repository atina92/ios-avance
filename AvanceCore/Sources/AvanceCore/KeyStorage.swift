import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Stockage des clés (lot 1.6), partagé par l'app iOS et l'agent macOS.
//
// [I5] Les clés privées sont créées dans la Secure Enclave : elles ne sortent jamais
// de la puce. Ce qu'on garde dans le Keychain est un « blob » chiffré par la Secure
// Enclave de cet appareil, inutilisable ailleurs, avec l'attribut
// kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : exclu des sauvegardes et
// lisible iPhone verrouillé (nécessaire en poche, limite E3 assumée).
//
// [E1] La clé Face ID est créée avec biometryCurrentSet : si l'enrôlement Face ID change,
// la Secure Enclave la rend inutilisable, et chaque signature demande Face ID.
//
// Ce fichier n'est pas testable en CI (pas de Secure Enclave sur les runners) : il est
// vérifié en revue de code et en test manuel.

public enum KeychainError: Error, Equatable {
    case unexpectedStatus(OSStatus)
}

/// Petits éléments (blobs de clés, clés publiques du pair) dans le Keychain.
public enum KeychainStore {
    public static let service = "fr.m2.avance"

    public static func save(_ data: Data, account: String) throws {
        try delete(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
    }

    public static func load(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
        return result as? Data
    }

    public static func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }
}

/// Clé de signature dans la Secure Enclave.
public struct SecureEnclaveSigner: IdentitySigner {
    let key: SecureEnclave.P256.Signing.PrivateKey
    public var publicKey: P256.Signing.PublicKey { key.publicKey }
    public func signature(for data: Data) throws -> P256.Signing.ECDSASignature {
        try key.signature(for: data)
    }
}

public enum IdentityKeys {
    public enum Protection {
        /// Clé d'identité : utilisable sans biométrie, même iPhone verrouillé.
        case identity
        /// Clé Face ID : chaque signature exige Face ID (ou Touch ID), invalidée si l'enrôlement change.
        case biometric
    }

    public static var hasSecureEnclave: Bool { SecureEnclave.isAvailable }

    /// Charge la clé enregistrée sous `account`, ou la crée.
    /// Sans Secure Enclave (simulateur, vieux Mac), repli sur une clé logicielle pour la clé
    /// d'identité seulement : l'app doit l'afficher, ce n'est pas le mode visé.
    public static func loadOrCreate(
        account: String,
        protection: Protection,
        context: LAContext? = nil
    ) throws -> IdentitySigner {
        if SecureEnclave.isAvailable {
            if let blob = try KeychainStore.load(account: account) {
                return SecureEnclaveSigner(key: try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: blob, authenticationContext: context))
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                compactRepresentable: false,
                accessControl: try accessControl(protection),
                authenticationContext: context)
            try KeychainStore.save(key.dataRepresentation, account: account)
            return SecureEnclaveSigner(key: key)
        }

        guard protection == .identity else { throw KeychainError.unexpectedStatus(errSecUnimplemented) }
        if let raw = try KeychainStore.load(account: account) {
            return SoftwareSigner(try P256.Signing.PrivateKey(rawRepresentation: raw))
        }
        let key = P256.Signing.PrivateKey()
        try KeychainStore.save(key.rawRepresentation, account: account)
        return SoftwareSigner(key)
    }

    public static func delete(account: String) throws {
        try KeychainStore.delete(account: account)
    }

    static func accessControl(_ protection: Protection) throws -> SecAccessControl {
        let flags: SecAccessControlCreateFlags
        switch protection {
        case .identity: flags = [.privateKeyUsage]
        case .biometric: flags = [.privateKeyUsage, .biometryCurrentSet]
        }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        return control
    }
}

/// Clés publiques du pair (iPhone pour le Mac, Mac pour l'iPhone), au format X9.63.
public enum PeerKeys {
    public static func save(_ key: P256.Signing.PublicKey, account: String) throws {
        try KeychainStore.save(key.x963Representation, account: account)
    }

    public static func load(account: String) throws -> P256.Signing.PublicKey? {
        guard let data = try KeychainStore.load(account: account) else { return nil }
        return try P256.Signing.PublicKey(x963Representation: data)
    }
}
