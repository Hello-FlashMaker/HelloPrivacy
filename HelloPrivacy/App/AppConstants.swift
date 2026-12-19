import Foundation

enum AppConstants {
    static let appName = "Hello Privacy"
    static let bundleIdentifier = "com.helloprivacy.app"

    static let vaultDirectoryName = ".HelloPrivacy"
    static let vaultSubdirEncrypted = "vault"
    static let metadataFileName = "metadata.enc"
    static let saltFileName = "salt.dat"          // 仅旧版 v1/v2 保险库使用
    static let vaultKeyFileName = "vault.key"     // v3 信封密钥文件（VMK 封装 + KDF 参数）
    static let quarantineDirectoryName = "quarantine"
    static let tempDirectoryName = "保险库"

    static var keychainServiceName: String {
        if let override = ProcessInfo.processInfo.environment["HELLO_PRIVACY_KEYCHAIN_SERVICE"], !override.isEmpty {
            return override
        }
        return "com.helloprivacy.keychain"
    }
    static let keychainAccountName = "passwordHash"
    static let keychainPendingAccountName = "passwordVerifierPending"
    static let keychainVaultGenerationAccountName = "vaultGeneration"

    static let userDefaultsAutoLockKey = "autoLockTimeout"
    static let userDefaultsOpenFinderOnUnlockKey = "openFinderOnUnlock"
    static let userDefaultsConfirmBeforeQuitKey = "confirmBeforeQuit"
    static let userDefaultsSecureDeletePassesKey = "secureDeletePasses"
    static let userDefaultsMaxPasswordAttemptsKey = "maxPasswordAttempts"
    static let userDefaultsLockoutDurationKey = "lockoutDuration"
    static let userDefaultsEncryptionChunkSizeKey = "encryptionChunkSize"
    static let userDefaultsLargeFileThresholdKey = "largeFileThreshold"
    static let userDefaultsMinPasswordLengthKey = "minPasswordLength"
    static let userDefaultsRequireSpecialCharsKey = "requireSpecialChars"
    static let userDefaultsProgressiveLockoutKey = "progressiveLockout"

    static var maxPasswordAttempts: Int {
        let stored = UserDefaults.standard.integer(forKey: userDefaultsMaxPasswordAttemptsKey)
        return stored > 0 ? stored : 5
    }
    static var lockoutDurationSeconds: TimeInterval {
        let stored = UserDefaults.standard.double(forKey: userDefaultsLockoutDurationKey)
        return stored > 0 ? stored : 60
    }
    static var secureDeletePasses: Int {
        let stored = UserDefaults.standard.integer(forKey: userDefaultsSecureDeletePassesKey)
        return stored > 0 ? stored : 1
    }
    static var autoLockTimeoutSeconds: TimeInterval {
        let stored = UserDefaults.standard.double(forKey: userDefaultsAutoLockKey)
        return stored > 0 ? stored : (UserDefaults.standard.object(forKey: userDefaultsAutoLockKey) != nil ? 0 : 600)
    }
    static var encryptionChunkSize: Int {
        let stored = UserDefaults.standard.integer(forKey: userDefaultsEncryptionChunkSizeKey)
        return stored > 0 ? stored : 1_048_576
    }
    static var largeFileThreshold: Int {
        let stored = UserDefaults.standard.integer(forKey: userDefaultsLargeFileThresholdKey)
        return stored > 0 ? stored : 10_485_760
    }
    static var minPasswordLength: Int {
        let stored = UserDefaults.standard.integer(forKey: userDefaultsMinPasswordLengthKey)
        return stored > 0 ? stored : 8
    }
    static var requireSpecialChars: Bool {
        UserDefaults.standard.bool(forKey: userDefaultsRequireSpecialCharsKey)
    }
    static var progressiveLockout: Bool {
        if UserDefaults.standard.object(forKey: userDefaultsProgressiveLockoutKey) == nil { return true }
        return UserDefaults.standard.bool(forKey: userDefaultsProgressiveLockoutKey)
    }
    static var openFinderOnUnlock: Bool {
        if UserDefaults.standard.object(forKey: userDefaultsOpenFinderOnUnlockKey) == nil { return true }
        return UserDefaults.standard.bool(forKey: userDefaultsOpenFinderOnUnlockKey)
    }
    static var confirmBeforeQuit: Bool {
        UserDefaults.standard.bool(forKey: userDefaultsConfirmBeforeQuitKey)
    }

    static let mainWindowMinWidth: CGFloat = 800
    static let mainWindowMinHeight: CGFloat = 500
    static let mainWindowDefaultWidth: CGFloat = 1100
    static let mainWindowDefaultHeight: CGFloat = 700
    static let sidebarWidth: CGFloat = 200
    static let sidebarMinWidth: CGFloat = 150
    static let previewWidth: CGFloat = 300

    static var vaultBaseURL: URL {
        if let override = ProcessInfo.processInfo.environment["HELLO_PRIVACY_VAULT_DIR"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        let home = FileManager.default.homeDirectoryForCurrentUser
        return home.appendingPathComponent(vaultDirectoryName)
    }

    static var encryptedVaultURL: URL {
        vaultBaseURL.appendingPathComponent(vaultSubdirEncrypted)
    }

    static var tempURL: URL {
        vaultBaseURL.appendingPathComponent(tempDirectoryName)
    }

    static var tempStagingURL: URL {
        vaultBaseURL.appendingPathComponent(tempDirectoryName + ".staging")
    }

    static var metadataURL: URL {
        vaultBaseURL.appendingPathComponent(metadataFileName)
    }

    static var saltURL: URL {
        vaultBaseURL.appendingPathComponent(saltFileName)
    }

    static var vaultKeyURL: URL {
        vaultBaseURL.appendingPathComponent(vaultKeyFileName)
    }

    static var vaultKeyNewURL: URL {
        vaultBaseURL.appendingPathComponent(vaultKeyFileName + ".new")
    }

    static var vaultKeyOldURL: URL {
        vaultBaseURL.appendingPathComponent(vaultKeyFileName + ".old")
    }

    static var quarantineURL: URL {
        vaultBaseURL.appendingPathComponent(quarantineDirectoryName)
    }

    static var transactionStateURL: URL {
        vaultBaseURL.appendingPathComponent("change.txn")
    }

    static var vaultNewURL: URL { vaultBaseURL.appendingPathComponent("vault_new") }
    static var vaultOldURL: URL { vaultBaseURL.appendingPathComponent("vault_old") }
    static var metadataNewURL: URL { vaultBaseURL.appendingPathComponent("metadata_new.enc") }
    static var metadataOldURL: URL { vaultBaseURL.appendingPathComponent("metadata_old.enc") }

    static let hpvaultMagic: [UInt8] = [0x48, 0x50, 0x56, 0x41, 0x55, 0x4C, 0x54, 0x00] // "HPVAULT\0"
    static let hpvaultVersion: UInt32 = 3
    static let hpvaultLegacyVersion: UInt32 = 1
    static let hpvaultLegacyVersion2: UInt32 = 2
    static let hpvaultExtension = "hpvault"
    static let archiveExtractionPrefix = "归档_"
    static let archiveExtractionMaxBytes: UInt64 = 64 * 1024 * 1024
    static let archiveSaltMaxBytes: UInt32 = 64

    static let macOSJunkFiles: Set<String> = [
        ".DS_Store", ".localized", ".Spotlight-V100",
        ".Trashes", ".fseventsd", "Icon\r"
    ]
}

enum AutoLockOption: Double, CaseIterable, Identifiable {
    case fiveMinutes = 300
    case tenMinutes = 600
    case thirtyMinutes = 1800
    case oneHour = 3600
    case never = 0

    var id: Double { rawValue }

    var displayName: String {
        switch self {
        case .fiveMinutes: return "5 分钟"
        case .tenMinutes: return "10 分钟"
        case .thirtyMinutes: return "30 分钟"
        case .oneHour: return "1 小时"
        case .never: return "永不"
        }
    }
}

enum SecureDeletePassesOption: Int, CaseIterable, Identifiable {
    case one = 1
    case three = 3
    case seven = 7

    var id: Int { rawValue }

    var displayName: String {
        switch self {
        case .one: return "1 次（快速）"
        case .three: return "3 次（推荐）"
        case .seven: return "7 次（高安全）"
        }
    }
}

enum MaxAttemptsOption: Int, CaseIterable, Identifiable {
    case three = 3
    case five = 5
    case ten = 10

    var id: Int { rawValue }

    var displayName: String {
        switch self {
        case .three: return "3 次"
        case .five: return "5 次"
        case .ten: return "10 次"
        }
    }
}

enum LockoutDurationOption: Double, CaseIterable, Identifiable {
    case thirtySeconds = 30
    case oneMinute = 60
    case fiveMinutes = 300
    case tenMinutes = 600

    var id: Double { rawValue }

    var displayName: String {
        switch self {
        case .thirtySeconds: return "30 秒"
        case .oneMinute: return "1 分钟"
        case .fiveMinutes: return "5 分钟"
        case .tenMinutes: return "10 分钟"
        }
    }
}

extension Notification.Name {
    static let lockVaultNotification = Notification.Name("HelloPrivacy.lockVaultNotification")
}
