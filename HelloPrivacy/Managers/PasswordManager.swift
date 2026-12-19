import Foundation
import CryptoKit
import Security
import CommonCrypto

class PasswordManager {
    static let shared = PasswordManager()

    private let defaults = UserDefaults.standard
    private let failedAttemptsKey = "hp.security.failedAttempts"
    private let lockoutEndKey = "hp.security.lockoutEnd"
    private let consecutiveLockoutsKey = "hp.security.consecutiveLockouts"
    private let maxStoredFailedAttempts = 100

    private let pendingAccountName = AppConstants.keychainPendingAccountName
    private let vaultGenerationAccountName = AppConstants.keychainVaultGenerationAccountName
    private var dataProtectionUnavailable = false

    private init() {}

    private func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppConstants.keychainServiceName,
            kSecAttrAccount as String: account
        ]
    }

    private func dataProtectionBaseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: AppConstants.keychainServiceName,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    private func makeAccessControl() -> SecAccessControl? {
        var error: Unmanaged<CFError>?
        let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [],
            &error
        )
        return access
    }

    private func readData(account: String) -> Data? {
        if !dataProtectionUnavailable {
            var dpQuery = dataProtectionBaseQuery(account: account)
            dpQuery[kSecReturnData as String] = true
            dpQuery[kSecMatchLimit as String] = kSecMatchLimitOne
            var dpResult: AnyObject?
            let dpStatus = SecItemCopyMatching(dpQuery as CFDictionary, &dpResult)
            if dpStatus == errSecSuccess, let data = dpResult as? Data {
                return data
            }
            if dpStatus == errSecMissingEntitlement || dpStatus == errSecNotAvailable {
                dataProtectionUnavailable = true
            }
        }
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return data
    }

    private func writeData(_ data: Data, account: String) throws {
        if !dataProtectionUnavailable, let access = makeAccessControl() {
            if tryWriteData(data, account: account, useDataProtection: true, accessControl: access) {
                return
            }
            dataProtectionUnavailable = true
        }
        if tryWriteData(data, account: account, useDataProtection: false, accessControl: nil) {
            return
        }
        throw PasswordError.keychainStoreFailed(errSecNotAvailable)
    }

    private func tryWriteData(_ data: Data, account: String, useDataProtection: Bool, accessControl: SecAccessControl?) -> Bool {
        let query = useDataProtection ? dataProtectionBaseQuery(account: account) : baseQuery(account: account)
        let attributes: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return true }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            if let accessControl = accessControl {
                addQuery[kSecAttrAccessControl as String] = accessControl
            } else {
                addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecSuccess { return true }
            if addStatus == errSecDuplicateItem {
                let retry = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
                return retry == errSecSuccess
            }
            return false
        }
        return false
    }

    @discardableResult
    private func deleteData(account: String) -> OSStatus {
        let legacyStatus = SecItemDelete(baseQuery(account: account) as CFDictionary)
        _ = SecItemDelete(dataProtectionBaseQuery(account: account) as CFDictionary)
        return legacyStatus
    }

    func isPasswordSet() -> Bool {
        // v3 直接解信封验密码，旧库才走下面的 Keychain 校验值
        if FileManager.default.fileExists(atPath: AppConstants.vaultKeyURL.path) { return true }
        return readData(account: AppConstants.keychainAccountName) != nil
    }

    func makeVerifierData(for password: String) throws -> Data {
        guard FileManager.default.fileExists(atPath: AppConstants.saltURL.path) else {
            throw PasswordError.keychainStoreFailed(errSecNotAvailable)
        }
        let salt = try Data(contentsOf: AppConstants.saltURL)
        let verifier = try EncryptionManager.shared.deriveVerifier(from: password, salt: salt)
        guard verifier.count == 32 else { throw EncryptionError.keyDerivationFailed }
        var payload = Data([2])
        payload.append(verifier)
        return payload
    }

    func storePasswordHash(_ password: String) throws {
        let newData = try makeVerifierData(for: password)
        try writeData(newData, account: AppConstants.keychainAccountName)
        _ = deleteData(account: pendingAccountName)
    }

    func storedVerifierData() -> Data? {
        readData(account: AppConstants.keychainAccountName)
    }

    func verifyPassword(_ password: String) -> Bool {
        if FileManager.default.fileExists(atPath: AppConstants.vaultKeyURL.path) {
            guard let data = try? Data(contentsOf: AppConstants.vaultKeyURL),
                  let envelope = try? VaultKeyEnvelope.decode(data) else {
                return false
            }
            return envelope.verifyPassword(password)
        }
        guard let primary = readData(account: AppConstants.keychainAccountName) else {
            return false
        }
        let effective = readData(account: pendingAccountName) ?? primary

        if effective.count == 33, effective.first == 2 {
            guard FileManager.default.fileExists(atPath: AppConstants.saltURL.path),
                  let salt = try? Data(contentsOf: AppConstants.saltURL),
                  let computed = try? EncryptionManager.shared.deriveVerifier(from: password, salt: salt) else {
                return false
            }
            let stored = effective.subdata(in: 1..<effective.count)
            return constantTimeEquals(stored, computed)
        } else if effective.count == 32 {
            let computed = Data(SHA256.hash(data: Data(password.utf8)))
            return constantTimeEquals(effective, computed)
        }
        return false
    }

    func currentKDFVersion() -> Int {
        if FileManager.default.fileExists(atPath: AppConstants.vaultKeyURL.path) { return 3 }
        guard let primary = readData(account: AppConstants.keychainAccountName) else { return 1 }
        let effective = readData(account: pendingAccountName) ?? primary
        if effective.count == 33, effective.first == 2 { return 2 }
        return 1
    }

    private func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    func removeLegacyVerifier() {
        _ = deleteData(account: AppConstants.keychainAccountName)
        _ = deleteData(account: pendingAccountName)
    }

    func eraseAllSecurityState() {
        _ = deleteData(account: AppConstants.keychainAccountName)
        _ = deleteData(account: pendingAccountName)
        _ = deleteData(account: vaultGenerationAccountName)
    }

    func currentTransactionMarker() -> String? {
        guard let data = try? Data(contentsOf: AppConstants.transactionStateURL),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func setPendingVerifier(_ data: Data) throws {
        try writeData(data, account: pendingAccountName)
    }

    func hasPendingVerifier() -> Bool {
        readData(account: pendingAccountName) != nil
    }

    func promotePendingVerifier() throws {
        guard let pending = readData(account: pendingAccountName) else { return }
        try writeData(pending, account: AppConstants.keychainAccountName)
        _ = deleteData(account: pendingAccountName)
    }

    func discardPendingVerifier() {
        _ = deleteData(account: pendingAccountName)
    }

    func markTransactionState(_ state: String) throws {
        try Data(state.utf8).write(to: AppConstants.transactionStateURL, options: .atomic)
    }

    private func transactionMarker() -> String? {
        guard let data = try? Data(contentsOf: AppConstants.transactionStateURL),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func clearTransactionMarker() {
        try? FileManager.default.removeItem(at: AppConstants.transactionStateURL)
    }

    func reconcilePendingVerifier(recovery: SwapRecoveryOutcome) {
        guard hasPendingVerifier() else {
            if currentTransactionMarker() != "rekey-prepared" {
                clearTransactionMarker()
            }
            return
        }
        switch recovery {
        case .rolledForward:
            try? promotePendingVerifier()
            if !hasPendingVerifier() { clearTransactionMarker() }
        case .rolledBack:
            discardPendingVerifier()
            clearTransactionMarker()
        case .noTransaction:
            if transactionMarker() == "completed" {
                try? promotePendingVerifier()
                if !hasPendingVerifier() { clearTransactionMarker() }
            } else {
                discardPendingVerifier()
                clearTransactionMarker()
            }
        }
    }

    func deletePasswordHash() throws {
        let s1 = deleteData(account: AppConstants.keychainAccountName)
        _ = deleteData(account: pendingAccountName)
        _ = deleteData(account: vaultGenerationAccountName)
        guard s1 == errSecSuccess || s1 == errSecItemNotFound else {
            throw PasswordError.keychainDeleteFailed(s1)
        }
    }

    func metadataGeneration() -> UInt64? {
        guard let data = readData(account: vaultGenerationAccountName), data.count == 8 else { return nil }
        return EncryptionManager.readUInt64LE(data, at: 0)
    }

    func setMetadataGeneration(_ generation: UInt64) throws {
        try writeData(EncryptionManager.le64(generation), account: vaultGenerationAccountName)
    }

    func evaluateStrength(_ password: String) -> PasswordStrength {
        PasswordStrength.evaluate(password)
    }

    func isLockedOut() -> Bool {
        let end = defaults.double(forKey: lockoutEndKey)
        guard end > 0 else { return false }
        if Date().timeIntervalSince1970 >= end {
            defaults.removeObject(forKey: lockoutEndKey)
            defaults.removeObject(forKey: failedAttemptsKey)
            return false
        }
        return true
    }

    func remainingLockoutSeconds() -> Int {
        let end = defaults.double(forKey: lockoutEndKey)
        guard end > 0 else { return 0 }
        return max(0, Int(ceil(end - Date().timeIntervalSince1970)))
    }

    @discardableResult
    func recordFailedAttempt() -> Bool {
        var attempts = defaults.integer(forKey: failedAttemptsKey)
        attempts = min(attempts + 1, maxStoredFailedAttempts)
        if attempts >= AppConstants.maxPasswordAttempts {
            let consecutive = defaults.integer(forKey: consecutiveLockoutsKey) + 1
            defaults.set(consecutive, forKey: consecutiveLockoutsKey)
            let base = AppConstants.lockoutDurationSeconds
            let exponent = Double(max(0, consecutive - 1))
            let duration = AppConstants.progressiveLockout ? base * pow(2, min(exponent, 10)) : base
            let capped = min(duration, 24 * 60 * 60)
            defaults.set(Date().timeIntervalSince1970 + capped, forKey: lockoutEndKey)
            defaults.set(0, forKey: failedAttemptsKey)
            return true
        }
        defaults.set(attempts, forKey: failedAttemptsKey)
        return false
    }

    func remainingAttempts() -> Int {
        let attempts = defaults.integer(forKey: failedAttemptsKey)
        return max(0, AppConstants.maxPasswordAttempts - attempts)
    }

    func resetAttempts() {
        defaults.removeObject(forKey: failedAttemptsKey)
        defaults.removeObject(forKey: lockoutEndKey)
        defaults.removeObject(forKey: consecutiveLockoutsKey)
    }
}

enum PasswordError: LocalizedError {
    case keychainStoreFailed(OSStatus)
    case keychainDeleteFailed(OSStatus)
    case passwordMismatch
    case passwordTooWeak

    var errorDescription: String? {
        switch self {
        case .keychainStoreFailed(let status):
            return "Keychain 存储失败 (代码: \(status))"
        case .keychainDeleteFailed(let status):
            return "Keychain 删除失败 (代码: \(status))"
        case .passwordMismatch:
            return "两次输入的密码不一致"
        case .passwordTooWeak:
            return "密码强度不足"
        }
    }
}

private let EncryptionManagerErrorKeyDerivation = EncryptionError.keyDerivationFailed
