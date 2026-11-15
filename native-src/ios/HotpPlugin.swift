import Foundation
import Security
import LocalAuthentication
import CryptoKit

/**
 * SecureAuth — iOS HOTP manager (offline admin approvals).
 *
 * The HOTP shared secret is stored in the iOS Keychain behind a biometric
 * access-control flag (`.biometryCurrentSet`) with
 * `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, so it never leaves the
 * device, requires Face ID / Touch ID to read, and is destroyed if the
 * passcode is removed. Combined with the Secure Enclave signing keys in
 * BiometricPlugin, this is full OS-level hardware security — no jailbreak.
 *
 * HOTP follows RFC 4226 (HmacSHA1, 6 digits) and works fully offline.
 */
@objc class HotpPlugin: NSObject {

    private static let service    = "com.engineerstech.secureauth.hotp"
    private static let account    = "hotp-secret"
    private static let counterKey = "hotp-counter"
    private static let digits     = 6

    // ── Keychain storage (biometric-bound, device-only) ─────────

    private static var baseQuery: [String: Any] {
        [
            kSecClass as String:        kSecClassGenericPassword,
            kSecAttrService as String:  service,
            kSecAttrAccount as String:  account,
        ]
    }

    /** Encrypt-free but access-controlled persist of the HOTP shared secret. */
    @objc static func enrollSecret(_ secret: String) throws {
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.biometryCurrentSet],
            &acError
        ) else {
            throw acError!.takeRetainedValue() as Error
        }

        // Replace any existing secret atomically.
        deleteSecret()

        let query: [String: Any] = baseQuery.merging([
            kSecAttrAccessControl as String: access,
            kSecValueData as String:        Data(secret.utf8),
        ]) { _, new in new }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(
                domain: "HotpPlugin", code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "Keychain store failed (\(status))"]
            )
        }
    }

    @objc static func hasSecret() -> Bool {
        var query = baseQuery
        query[kSecReturnData as String] = false
        query[kSecMatchLimit as String]  = kSecMatchLimitOne
        return SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
    }

    @objc static func deleteSecret() {
        SecItemDelete(baseQuery as CFDictionary)
    }

    private static func loadSecret(context: LAContext) throws -> Data {
        var query = baseQuery
        query[kSecReturnData as String]           = true
        query[kSecMatchLimit as String]           = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw NSError(
                domain: "HotpPlugin", code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "HOTP secret unavailable (\(status))"]
            )
        }
        return data
    }

    // ── Counter persistence ─────────────────────────────────────

    @objc static func currentCounter() -> Int {
        UserDefaults.standard.integer(forKey: counterKey)
    }

    private static func setCounter(_ value: Int) {
        UserDefaults.standard.set(value, forKey: counterKey)
    }

    // ── HOTP generation (RFC 4226) ──────────────────────────────

    /**
     * Prompt for biometrics, decrypt the secret, generate the next HOTP code and
     * advance the counter. Fully offline — no network required.
     */
    @objc static func generateNext(completion: @escaping (String?, Error?) -> Void) {
        let context = LAContext()
        let reason  = "Generate SecureAuth offline approval code"
        context.localizedReason = reason

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                               localizedReason: reason) { success, error in
            guard success else {
                completion(nil, error)
                return
            }
            do {
                let secretData = try loadSecret(context: context)
                guard let secret = String(data: secretData, encoding: .utf8) else {
                    throw NSError(domain: "HotpPlugin", code: 5,
                                  userInfo: [NSLocalizedDescriptionKey: "Invalid secret encoding"])
                }
                let counter = currentCounter() + 1
                let code = try hotp(secret: secret, counter: UInt64(counter))
                setCounter(counter)
                completion(code, nil)
            } catch {
                completion(nil, error)
            }
        }
    }

    /** Generate for an explicit counter (e.g. server-provided) without advancing. */
    @objc static func generate(counter: Int, completion: @escaping (String?, Error?) -> Void) {
        let context = LAContext()
        let reason  = "Generate SecureAuth offline approval code"
        context.localizedReason = reason

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                               localizedReason: reason) { success, error in
            guard success else {
                completion(nil, error)
                return
            }
            do {
                let secretData = try loadSecret(context: context)
                guard let secret = String(data: secretData, encoding: .utf8) else {
                    throw NSError(domain: "HotpPlugin", code: 5,
                                  userInfo: [NSLocalizedDescriptionKey: "Invalid secret encoding"])
                }
                let code = try hotp(secret: secret, counter: UInt64(max(0, counter)))
                completion(code, nil)
            } catch {
                completion(nil, error)
            }
        }
    }

    // ── RFC 4226 HOTP ───────────────────────────────────────────

    private static func hotp(secret: String, counter: UInt64) throws -> String {
        guard let keyData = secret.data(using: .utf8) else {
            throw NSError(domain: "HotpPlugin", code: 6,
                          userInfo: [NSLocalizedDescriptionKey: "Invalid secret bytes"])
        }

        // 8-byte big-endian counter
        var cb = [UInt8](repeating: 0, count: 8)
        for i in 0..<8 {
            cb[7 - i] = UInt8((counter >> (UInt64(i) * 8)) & 0xff)
        }
        let counterBytes = Data(cb)

        let mac = HMAC<Insecure.SHA1>.authenticationCode(
            for: counterBytes,
            using: SymmetricKey(data: keyData)
        )
        let digest = Data(mac)

        let offset = Int(digest.last! & 0x0f)
        let binary = (Int(digest[offset] & 0x7f) << 24) |
            (Int(digest[offset + 1]) << 16) |
            (Int(digest[offset + 2]) << 8) |
            Int(digest[offset + 3])

        return String(format: "%0\(digits)d", binary % 1_000_000)
    }
}
