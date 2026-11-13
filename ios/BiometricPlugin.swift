import Foundation
import LocalAuthentication
import Security
import CryptoKit

/**
 * SecureAuth — iOS Secure Enclave Biometric Plugin
 *
 * Manages ECDSA P-256 keys in the Secure Enclave gated by Face ID / Touch ID.
 * The private key never leaves the Secure Enclave.
 *
 * Key flow:
 *   1. enrollKey(tag)     — creates P-256 key in Secure Enclave
 *   2. getPublicKeySpki(tag) — returns SPKI base64 to send to server
 *   3. signChallenge(tag, challenge) — prompts Face ID/Touch ID, returns ECDSA signature base64
 */
@objc class BiometricPlugin: NSObject {

    // ── Key enrollment ────────────────────────────────────────

    @objc static func enrollKey(tag: String) throws -> String {
        // Delete existing key if present
        deleteKey(tag: tag)

        guard SecureEnclave.isAvailable else {
            throw NSError(domain: "BiometricPlugin", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Secure Enclave not available"])
        }

        let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            nil
        )!

        let attributes: [String: Any] = [
            kSecAttrKeyType as String:            kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String:      256,
            kSecAttrTokenID as String:            kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String:    true,
                kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
                kSecAttrAccessControl as String:  access,
            ] as [String: Any],
        ]

        var error: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            let err = error!.takeRetainedValue()
            throw err as Error
        }

        return try getPublicKeySpki(tag: tag)
    }

    // ── Get SPKI-encoded public key ───────────────────────────

    @objc static func getPublicKeySpki(tag: String) throws -> String {
        let privateKey = try loadKey(tag: tag)

        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw NSError(domain: "BiometricPlugin", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Could not get public key"])
        }

        var error: Unmanaged<CFError>?
        guard let keyData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let err = error!.takeRetainedValue()
            throw err as Error
        }

        // keyData is uncompressed EC point (65 bytes: 04 || x || y)
        // Wrap in SPKI format: OID prefix + BIT STRING
        let spkiHeader = Data([
            0x30, 0x59,              // SEQUENCE
            0x30, 0x13,              // SEQUENCE (AlgorithmIdentifier)
            0x06, 0x07,              // OID ecPublicKey
            0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x08,              // OID prime256v1
            0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42,              // BIT STRING
            0x00,                    // no unused bits
        ])

        let spki = spkiHeader + keyData
        return spki.base64EncodedString()
    }

    // ── Sign challenge ────────────────────────────────────────

    @objc static func signChallenge(
        tag: String,
        challenge: String,
        reason: String = "Sign in to SecureAuth",
        completion: @escaping (String?, Error?) -> Void
    ) {
        let context = LAContext()
        context.localizedReason = reason

        // Evaluate biometric before signing
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
            guard success else {
                completion(nil, error); return
            }

            do {
                let privateKey = try loadKey(tag: tag)
                guard let challengeData = Data(base64Encoded: challenge) ?? challenge.data(using: .utf8) else {
                    completion(nil, NSError(domain: "BiometricPlugin", code: 3,
                                           userInfo: [NSLocalizedDescriptionKey: "Invalid challenge encoding"]))
                    return
                }

                var signError: Unmanaged<CFError>?
                guard let signature = SecKeyCreateSignature(
                    privateKey,
                    .ecdsaSignatureMessageX962SHA256,
                    challengeData as CFData,
                    &signError
                ) as Data? else {
                    let err = signError!.takeRetainedValue()
                    completion(nil, err as Error); return
                }

                completion(signature.base64EncodedString(), nil)
            } catch {
                completion(nil, error)
            }
        }
    }

    // ── Delete key ────────────────────────────────────────────

    @objc static func deleteKey(tag: String) {
        let query: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
            kSecAttrKeyType as String:        kSecAttrKeyTypeECSECPrimeRandom,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // ── Private helpers ───────────────────────────────────────

    private static func loadKey(tag: String) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
            kSecAttrKeyType as String:        kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String:          true,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let key = item as! SecKey? else {
            throw NSError(domain: "BiometricPlugin", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: "Key not found in Keychain (tag: \(tag))"])
        }
        return key
    }
}
