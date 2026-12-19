import Foundation
import CryptoKit

enum VaultFormat {
    case none
    case legacyV2   // 旧版：口令直接派生唯一密钥（v1/v2 兼容读取）
    case v3         // 信封密钥 + 每文件子密钥 + 清单摘要
}

enum SwapRecoveryOutcome {
    case noTransaction
    case rolledBack
    case rolledForward
}

class VaultManager {
    static let shared = VaultManager()

    private let encryptionManager = EncryptionManager.shared
    private let fileManager = FileManager.default

    var metadata: VaultMetadata?
    var currentFolderID: UUID?
    private(set) var metadataGeneration: UInt64 = 0
    private(set) var vaultUsesLegacyKDF = false
    private(set) var vaultFormat: VaultFormat = .none
    private(set) var vaultID: String?

    private init() {}

    var vaultBaseURL: URL { AppConstants.vaultBaseURL }
    var encryptedVaultURL: URL { AppConstants.encryptedVaultURL }
    var tempURL: URL { AppConstants.tempURL }
    var metadataURL: URL { AppConstants.metadataURL }
    var saltURL: URL { AppConstants.saltURL }

    private func exists(_ url: URL) -> Bool {
        fileManager.fileExists(atPath: url.path)
    }

    private func resetSessionState() {
        metadata = nil
        currentFolderID = nil
        metadataGeneration = 0
        vaultUsesLegacyKDF = false
        vaultFormat = .none
        vaultID = nil
    }

    func initializeVault() throws {
        try prepareProtectedDirectory(vaultBaseURL)
        try prepareProtectedDirectory(encryptedVaultURL)
        try prepareProtectedDirectory(tempURL)

        var resourceValues = URLResourceValues()
        resourceValues.isHidden = true
        var baseURL = vaultBaseURL
        try? baseURL.setResourceValues(resourceValues)
        excludeFromBackup(vaultBaseURL)
    }

    private func hasExistingVaultDataForCreate() -> Bool {
        if exists(AppConstants.vaultKeyURL) || exists(saltURL) || exists(metadataURL) ||
            exists(AppConstants.metadataOldURL) || exists(AppConstants.vaultOldURL) ||
            exists(AppConstants.vaultKeyNewURL) || exists(AppConstants.vaultKeyOldURL) {
            return true
        }
        let ignored: Set<String> = [".DS_Store"]
        if let items = try? fileManager.contentsOfDirectory(atPath: encryptedVaultURL.path),
           items.contains(where: { !ignored.contains($0) }) {
            return true
        }
        if let items = try? fileManager.contentsOfDirectory(atPath: tempURL.path),
           items.contains(where: { !ignored.contains($0) }) {
            return true
        }
        return false
    }

    func createVault(with password: String) throws {
        if hasExistingVaultDataForCreate() {
            throw VaultError.vaultAlreadyExists
        }
        try initializeVault()

        let newVaultID = UUID().uuidString
        let iterations = max(VaultKeyEnvelope.minimumIterations, VaultKeyEnvelope.creationIterations)
        let envelope: VaultKeyEnvelope
        let vmk: SymmetricKey
        do {
            (envelope, vmk) = try VaultKeyEnvelope.create(password: password, vaultID: newVaultID, iterations: iterations)
        } catch {
            throw VaultError.keyEnvelopeFailed(error.localizedDescription)
        }

        do {
            try VaultKeyEnvelope.write(envelope, to: AppConstants.vaultKeyURL)
        } catch {
            throw VaultError.keyEnvelopeFailed(error.localizedDescription)
        }

        var createdKey = true
        defer {
            if createdKey {
                try? SecureDelete.deleteFile(at: AppConstants.vaultKeyURL, passes: 1)
            }
        }

        do {
            encryptionManager.setV3Session(vmk: vmk, vaultID: newVaultID)
            vaultFormat = .v3
            vaultID = newVaultID
            vaultUsesLegacyKDF = false
            metadataGeneration = 0
            var initial = VaultMetadata()
            initial.fileManifest = [:]
            metadata = initial
            try saveMetadata()
            PasswordManager.shared.removeLegacyVerifier()
            createdKey = false
        } catch {
            encryptionManager.clearSessionKey()
            resetSessionState()
            try? SecureDelete.deleteFile(at: metadataURL, passes: 1)
            throw error
        }
    }

    func destroyVault() throws {
        encryptionManager.clearSessionKey()
        cleanupStaleStaging()
        resetSessionState()
        if exists(vaultBaseURL) {
            do {
                try SecureDelete.deleteDirectory(at: vaultBaseURL, passes: AppConstants.secureDeletePasses)
            } catch {
                if exists(vaultBaseURL) {
                    try fileManager.removeItem(at: vaultBaseURL)
                }
            }
        }
        PasswordManager.shared.eraseAllSecurityState()
    }

    @discardableResult
    func recoverInterruptedSwap() -> SwapRecoveryOutcome {
        let marker = PasswordManager.shared.currentTransactionMarker()
        let hasRekeyArtifacts = exists(AppConstants.vaultKeyNewURL) || exists(AppConstants.vaultKeyOldURL)
        if marker == "rekey-prepared" || hasRekeyArtifacts {
            return recoverRekeySwap(marker: marker)
        }
        return recoverLegacySwap()
    }

    // 只认 change.txn 里的 rekey-prepared 标记；按盘上残留决定前滚还是清暂存
    private func recoverRekeySwap(marker: String?) -> SwapRecoveryOutcome {
        let vault = encryptedVaultURL
        let vaultOld = AppConstants.vaultOldURL
        let vaultNew = AppConstants.vaultNewURL
        let meta = metadataURL
        let metaOld = AppConstants.metadataOldURL
        let metaNew = AppConstants.metadataNewURL
        let key = AppConstants.vaultKeyURL
        let keyOld = AppConstants.vaultKeyOldURL
        let keyNew = AppConstants.vaultKeyNewURL

        func moveReplacing(_ from: URL, _ to: URL) -> Bool {
            guard exists(from) else { return false }
            if exists(to) { try? fileManager.removeItem(at: to) }
            do {
                try fileManager.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
                try fileManager.moveItem(at: from, to: to)
                return true
            } catch {
                return false
            }
        }

        if marker == "rekey-prepared" {
            if exists(vaultNew) {
                if !exists(vaultOld) && exists(vault) { _ = moveReplacing(vault, vaultOld) }
                _ = moveReplacing(vaultNew, vault)
            }
            if exists(metaNew) {
                if !exists(metaOld) && exists(meta) { _ = moveReplacing(meta, metaOld) }
                _ = moveReplacing(metaNew, meta)
            }
            if exists(keyNew) {
                if !exists(keyOld) && exists(key) { _ = moveReplacing(key, keyOld) }
                _ = moveReplacing(keyNew, key)
            }
            guard exists(vault) && exists(meta) && exists(key) &&
                    !exists(vaultNew) && !exists(metaNew) && !exists(keyNew) else {
                return .noTransaction   // 仍未完成：保留标记，下次启动重试
            }
            if exists(vaultOld) { _ = try? SecureDelete.deleteDirectory(at: vaultOld, passes: 1) }
            if exists(metaOld) { try? SecureDelete.deleteFile(at: metaOld, passes: 1) }
            if exists(keyOld) { try? SecureDelete.deleteFile(at: keyOld, passes: 1) }
            PasswordManager.shared.clearTransactionMarker()
            return .rolledForward
        }

        if exists(vaultNew) { _ = try? SecureDelete.deleteDirectory(at: vaultNew, passes: 1) }
        if exists(metaNew) { try? SecureDelete.deleteFile(at: metaNew, passes: 1) }
        if exists(keyNew) { try? SecureDelete.deleteFile(at: keyNew, passes: 1) }
        if exists(keyOld), exists(key) { try? SecureDelete.deleteFile(at: keyOld, passes: 1) }
        return .rolledBack
    }

    private func recoverLegacySwap() -> SwapRecoveryOutcome {
        let vault = encryptedVaultURL
        let vaultOld = AppConstants.vaultOldURL
        let vaultNew = AppConstants.vaultNewURL
        let meta = metadataURL
        let metaOld = AppConstants.metadataOldURL
        let metaNew = AppConstants.metadataNewURL

        let hasVault = exists(vault)
        let hasOldVault = exists(vaultOld)
        let hasNewVault = exists(vaultNew)
        let hasMeta = exists(meta)
        let hasOldMeta = exists(metaOld)
        let hasNewMeta = exists(metaNew)

        func moveReplacing(_ from: URL, _ to: URL) -> Bool {
            guard exists(from) else { return false }
            if exists(to) { try? fileManager.removeItem(at: to) }
            do {
                try fileManager.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
                try fileManager.moveItem(at: from, to: to)
                return true
            } catch {
                return false
            }
        }

        func markCompletedIfPending() {
            if PasswordManager.shared.hasPendingVerifier() {
                try? PasswordManager.shared.markTransactionState("completed")
            }
        }

        if !hasNewVault && !hasNewMeta && !hasOldVault && !hasOldMeta {
            return .noTransaction
        }

        if hasNewMeta {
            if hasVault && hasMeta && hasOldVault {
                if moveReplacing(meta, metaOld) && moveReplacing(metaNew, meta) {
                    markCompletedIfPending()
                    _ = try? SecureDelete.deleteDirectory(at: vaultOld, passes: 1)
                    try? SecureDelete.deleteFile(at: metaOld, passes: 1)
                    return .rolledForward
                }
            }
            if !hasVault && hasOldVault && hasMeta {
                _ = try? fileManager.removeItem(at: vaultNew)
                _ = try? fileManager.removeItem(at: metaNew)
                if moveReplacing(vaultOld, vault) { return .rolledBack }
            }
            if hasVault && !hasMeta && hasOldMeta {
                if moveReplacing(metaNew, meta) {
                    markCompletedIfPending()
                    _ = try? SecureDelete.deleteDirectory(at: vaultOld, passes: 1)
                    try? SecureDelete.deleteFile(at: metaOld, passes: 1)
                    return .rolledForward
                }
            }
            if !hasVault && hasOldVault && !hasMeta && hasOldMeta {
                _ = try? fileManager.removeItem(at: vaultNew)
                _ = try? fileManager.removeItem(at: metaNew)
                if moveReplacing(vaultOld, vault) && moveReplacing(metaOld, meta) { return .rolledBack }
            }
            if hasVault && hasMeta && !hasOldVault && !hasOldMeta {
                _ = try? fileManager.removeItem(at: vaultNew)
                _ = try? fileManager.removeItem(at: metaNew)
                return .rolledBack
            }
            if hasVault && hasMeta {
                _ = try? fileManager.removeItem(at: vaultNew)
                _ = try? fileManager.removeItem(at: metaNew)
                return .rolledBack
            }
            return .noTransaction
        }

        if hasVault && hasMeta {
            let forward = hasOldVault || hasOldMeta
            if forward {
                markCompletedIfPending()
                if hasOldVault { _ = try? SecureDelete.deleteDirectory(at: vaultOld, passes: 1) }
                if hasOldMeta { try? SecureDelete.deleteFile(at: metaOld, passes: 1) }
                return .rolledForward
            }
        }
        if hasOldVault && !hasVault && hasMeta {
            if moveReplacing(vaultOld, vault) { return .rolledBack }
        }
        if hasOldMeta && !hasMeta && hasVault {
            if moveReplacing(metaOld, meta) {
                _ = try? fileManager.removeItem(at: vaultNew)
                _ = try? fileManager.removeItem(at: metaNew)
                return .rolledBack
            }
        }
        if hasNewVault && !hasOldVault && hasVault && hasMeta {
            _ = try? fileManager.removeItem(at: vaultNew)
            return .rolledBack
        }
        if hasOldVault && hasVault && hasMeta {
            markCompletedIfPending()
            _ = try? SecureDelete.deleteDirectory(at: vaultOld, passes: 1)
            return .rolledForward
        }
        return .noTransaction
    }

    func unlockVault(with password: String) throws {
        let recovery = recoverInterruptedSwap()
        if recovery == .noTransaction {
            if PasswordManager.shared.currentTransactionMarker() == "rekey-prepared" {
                throw VaultError.integrityCheckFailed("存在未完成的密码修改事务，无法解锁")
            }
        }
        if exists(AppConstants.vaultKeyURL) {
            try unlockV3(with: password)
        } else {
            try unlockLegacy(with: password)
        }
    }

    private func unlockV3(with password: String) throws {
        let envelope: VaultKeyEnvelope
        do {
            envelope = try VaultKeyEnvelope.load(from: AppConstants.vaultKeyURL)
        } catch {
            throw VaultError.keyEnvelopeFailed(error.localizedDescription)
        }
        let vmk: SymmetricKey
        do {
            vmk = try envelope.unwrapVMK(password: password)
        } catch {
            throw VaultError.invalidPassword
        }

        encryptionManager.setV3Session(vmk: vmk, vaultID: envelope.vaultID)
        vaultFormat = .v3
        vaultID = envelope.vaultID
        vaultUsesLegacyKDF = false

        guard exists(metadataURL) else {
            encryptionManager.clearSessionKey()
            resetSessionState()
            throw VaultError.metadataCorrupted
        }
        do {
            metadata = try loadMetadataV3()
        } catch {
            encryptionManager.clearSessionKey()
            resetSessionState()
            throw error
        }

        PasswordManager.shared.removeLegacyVerifier()

        if let manifest = metadata?.fileManifest {
            quarantineUnexpectedCiphertexts(expectedNames: Set(manifest.keys))
        }

        cleanupStaleStaging()
        try prepareProtectedDirectory(tempURL)
        excludeFromBackup(tempURL)
        currentFolderID = nil
    }

    private func unlockLegacy(with password: String) throws {
        guard exists(saltURL) else {
            throw VaultError.metadataCorrupted
        }
        let salt = try Data(contentsOf: saltURL)
        let kdfVersion = PasswordManager.shared.currentKDFVersion()
        vaultUsesLegacyKDF = (kdfVersion == 1)
        let key = vaultUsesLegacyKDF
            ? encryptionManager.deriveLegacyKey(from: password, salt: salt)
            : try encryptionManager.deriveKey(from: password, salt: salt)
        encryptionManager.setSessionKey(key)
        vaultFormat = .legacyV2
        vaultID = nil

        if exists(metadataURL) {
            do {
                metadata = try loadMetadataLegacy()
            } catch {
                encryptionManager.clearSessionKey()
                resetSessionState()
                throw VaultError.metadataCorrupted
            }
        } else {
            let vaultContents = (try? fileManager.contentsOfDirectory(atPath: encryptedVaultURL.path)) ?? []
            let hasEncryptedFiles = vaultContents.contains { $0.hasSuffix(".enc") }
            if hasEncryptedFiles || exists(AppConstants.vaultOldURL) || exists(AppConstants.metadataOldURL) {
                encryptionManager.clearSessionKey()
                resetSessionState()
                throw VaultError.metadataCorrupted
            }
            metadata = VaultMetadata()
            metadataGeneration = 0
            try saveMetadata()
        }

        cleanupStaleStaging()
        try prepareProtectedDirectory(tempURL)
        excludeFromBackup(tempURL)
        currentFolderID = nil
    }

    func abortUnlock() {
        encryptionManager.clearSessionKey()
        resetSessionState()
    }

    func cleanupStaleStaging() {
        let staging = AppConstants.tempStagingURL
        if fileManager.fileExists(atPath: staging.path) {
            try? SecureDelete.deleteDirectory(at: staging, passes: AppConstants.secureDeletePasses)
            if fileManager.fileExists(atPath: staging.path) {
                try? fileManager.removeItem(at: staging)
            }
        }
    }

    private func quarantineUnexpectedCiphertexts(expectedNames: Set<String>) {
        guard let entries = try? fileManager.contentsOfDirectory(at: encryptedVaultURL, includingPropertiesForKeys: nil) else {
            return
        }
        let unexpected = entries.filter { $0.pathExtension == "enc" && !expectedNames.contains($0.lastPathComponent) }
        guard !unexpected.isEmpty else { return }
        let stamp = Int(Date().timeIntervalSince1970)
        let quarantineDir = AppConstants.quarantineURL
            .appendingPathComponent("orphan-\(stamp)-\(UUID().uuidString.prefix(8))", isDirectory: true)
        do {
            try prepareProtectedDirectory(quarantineDir)
            for url in unexpected {
                let dest = quarantineDir.appendingPathComponent(url.lastPathComponent)
                try? fileManager.moveItem(at: url, to: dest)
            }
            NSLog("[VaultManager] moved \(unexpected.count) unregistered ciphertext file(s) to quarantine")
        } catch {
            NSLog("[VaultManager] quarantine failed: \(error.localizedDescription)")
        }
    }

    func lockVault() throws {
        if metadata != nil {
            try saveMetadata()
        }
        try cleanTempDirectory()
        cleanupArchiveExtracts()
        encryptionManager.clearSessionKey()
        resetSessionState()
    }

    private func snapshotMetadata() -> Data? {
        guard let metadata = metadata else { return nil }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(metadata)
    }

    private func restoreMetadata(from data: Data) {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        metadata = try? decoder.decode(VaultMetadata.self, from: data)
    }

    private func setManifestDigest(_ digest: String, for encryptedFileName: String) {
        guard var m = metadata else { return }
        if m.fileManifest == nil { m.fileManifest = [:] }
        m.fileManifest?[encryptedFileName] = digest
        metadata = m
    }

    private func removeManifestEntries(_ names: [String]) {
        guard var m = metadata, m.fileManifest != nil else { return }
        for name in names {
            m.fileManifest?.removeValue(forKey: name)
        }
        metadata = m
    }

    func importFiles(_ urls: [URL], to parentID: UUID?,
                     progressHandler: ((Double, String) -> Void)? = nil) throws {
        guard metadata != nil else { throw VaultError.vaultNotUnlocked }

        let snapshot = snapshotMetadata()
        var createdFiles: [URL] = []
        do {
            let total = max(urls.count, 1)
            for (index, url) in urls.enumerated() {
                try importURL(url, to: parentID, createdFiles: &createdFiles, progressHandler: { fileProgress, name in
                    let overall = (Double(index) + fileProgress) / Double(total)
                    progressHandler?(overall, name)
                })
            }
            try saveMetadata()
        } catch {
            for url in createdFiles {
                try? SecureDelete.deleteFile(at: url, passes: 1)
            }
            if let snapshot = snapshot {
                restoreMetadata(from: snapshot)
            }
            throw error
        }
    }

    private func importURL(_ url: URL, to parentID: UUID?, createdFiles: inout [URL],
                           progressHandler: ((Double, String) -> Void)? = nil) throws {
        let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? false

        if isDir {
            let folder = VaultItem(name: url.lastPathComponent, isDirectory: true)
            metadata?.addItem(folder, to: parentID)
            let contents = try fileManager.contentsOfDirectory(at: url,
                                                               includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey])
            for (index, child) in contents.enumerated() {
                try importURL(child, to: folder.id, createdFiles: &createdFiles, progressHandler: { p, name in
                    let overall = (Double(index) + p) / Double(max(contents.count, 1))
                    progressHandler?(overall, name)
                })
            }
            return
        }

        let fileName = url.lastPathComponent
        let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
        let item = VaultItem(name: fileName, isDirectory: false,
                             fileSize: UInt64(fileSize), fileExtension: url.pathExtension)
        let destURL = encryptedVaultURL.appendingPathComponent(item.encryptedFileNameWithExtension)

        if vaultFormat == .v3 {
            let digest = try encryptionManager.encryptFileV3(at: url, to: destURL, fileID: item.encryptedFileName) { p in
                progressHandler?(p, fileName)
            }
            createdFiles.append(destURL)
            metadata?.addItem(item, to: parentID)
            setManifestDigest(digest, for: item.encryptedFileNameWithExtension)
        } else {
            try encryptionManager.encryptFile(at: url, to: destURL, fileID: item.encryptedFileName) { p in
                progressHandler?(p, fileName)
            }
            createdFiles.append(destURL)
            metadata?.addItem(item, to: parentID)
        }
        progressHandler?(1.0, fileName)
    }

    private func decryptItem(_ item: VaultItem, to destURL: URL,
                             progressHandler: ((Double) -> Void)? = nil) throws {
        let srcURL = encryptedVaultURL.appendingPathComponent(item.encryptedFileNameWithExtension)
        if vaultFormat == .v3 {
            guard let manifest = metadata?.fileManifest,
                  let expected = manifest[item.encryptedFileNameWithExtension] else {
                throw VaultError.integrityCheckFailed("清单缺少条目：\(item.name)")
            }
            try encryptionManager.decryptFileV3(at: srcURL, to: destURL, fileID: item.encryptedFileName,
                                                expectedSHA256: expected, progressHandler: progressHandler)
        } else {
            try encryptionManager.decryptFile(at: srcURL, to: destURL, fileID: item.encryptedFileName,
                                              progressHandler: progressHandler)
        }
    }

    func exportFiles(_ itemIDs: [UUID], to destinationURL: URL,
                     progressHandler: ((Double, String) -> Void)? = nil) throws {
        guard let metadata = metadata else { throw VaultError.vaultNotUnlocked }

        let total = itemIDs.count
        for (index, itemID) in itemIDs.enumerated() {
            guard let item = metadata.findItem(by: itemID) else { continue }

            if item.isDirectory {
                let dirURL = destinationURL.appendingPathComponent(item.name)
                try fileManager.createDirectory(at: dirURL, withIntermediateDirectories: true)
                if let children = item.children {
                    let childIDs = children.map { $0.id }
                    try exportFiles(childIDs, to: dirURL, progressHandler: { progress, name in
                        let overall = (Double(index) + progress) / Double(total)
                        progressHandler?(overall, name)
                    })
                }
            } else if item.isSymbolicLink {
                if let target = item.symlinkTarget {
                    let destURL = destinationURL.appendingPathComponent(item.name)
                    try? fileManager.removeItem(at: destURL)
                    try fileManager.createSymbolicLink(atPath: destURL.path, withDestinationPath: target)
                }
                progressHandler?((Double(index) + 1.0) / Double(total), item.name)
            } else {
                let destURL = destinationURL.appendingPathComponent(item.name)
                progressHandler?((Double(index) + 0.1) / Double(total), item.name)
                try decryptItem(item, to: destURL) { fileProgress in
                    let overall = (Double(index) + fileProgress * 0.8) / Double(total)
                    progressHandler?(overall, item.name)
                }
                progressHandler?((Double(index) + 1.0) / Double(total), item.name)
            }
        }
    }

    func createFolder(name: String, in parentID: UUID?) throws -> VaultItem {
        guard metadata != nil else { throw VaultError.vaultNotUnlocked }

        let folder = VaultItem(name: name, isDirectory: true)
        metadata?.addItem(folder, to: parentID)
        try saveMetadata()
        return folder
    }

    func deleteItems(_ itemIDs: [UUID]) throws {
        guard metadata != nil else { throw VaultError.vaultNotUnlocked }

        var removedNames: [String] = []
        for itemID in itemIDs {
            if let item = metadata?.findItem(by: itemID) {
                let fileNames = item.allEncryptedFileNames()
                for name in fileNames {
                    let fileURL = encryptedVaultURL.appendingPathComponent(name)
                    try? SecureDelete.deleteFile(at: fileURL, passes: AppConstants.secureDeletePasses)
                    removedNames.append(name)
                }
                metadata?.removeItem(by: itemID)
            }
        }
        if !removedNames.isEmpty { removeManifestEntries(removedNames) }

        try saveMetadata()
    }

    func renameItem(_ itemID: UUID, to newName: String) throws {
        guard let item = metadata?.findItem(by: itemID) else {
            throw VaultError.itemNotFound
        }
        item.name = newName
        item.modifiedDate = Date()
        if !item.isDirectory {
            item.fileExtension = (newName as NSString).pathExtension
        }
        try saveMetadata()
    }

    func getDecryptedFileURL(for itemID: UUID) throws -> URL {
        guard let item = metadata?.findItem(by: itemID), !item.isDirectory, !item.isSymbolicLink else {
            throw VaultError.itemNotFound
        }

        try prepareProtectedDirectory(tempURL)
        let tempSubDir = tempURL.appendingPathComponent(item.id.uuidString)
        try fileManager.createDirectory(at: tempSubDir, withIntermediateDirectories: true)
        try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempSubDir.path)
        let tempFileURL = tempSubDir.appendingPathComponent(item.name)

        if fileManager.fileExists(atPath: tempFileURL.path) {
            return tempFileURL
        }

        try decryptItem(item, to: tempFileURL)
        return tempFileURL
    }

    func moveItems(_ itemIDs: [UUID], to targetFolderID: UUID?) throws {
        guard metadata != nil else { throw VaultError.vaultNotUnlocked }

        if let targetID = targetFolderID {
            guard let target = metadata?.findItem(by: targetID), target.isDirectory else {
                throw VaultError.invalidTarget
            }
        }

        var moved = false
        for itemID in itemIDs {
            if metadata?.moveItem(itemID: itemID, to: targetFolderID) == true {
                moved = true
            }
        }

        if moved {
            try saveMetadata()
        }
    }

    func currentItems() -> [VaultItem] {
        metadata?.items(in: currentFolderID) ?? []
    }

    func allFolders() -> [VaultItem] {
        metadata?.allFolders() ?? []
    }

    func saveMetadata() throws {
        guard let metadata = metadata else { return }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let jsonData = try encoder.encode(metadata)
        let nextGeneration = metadataGeneration + 1
        let encryptedData: Data
        if vaultFormat == .v3 {
            guard metadata.fileManifest != nil else {
                throw VaultError.integrityCheckFailed("v3 元数据缺少密文清单")
            }
            encryptedData = try encryptionManager.encryptMetadataV3(jsonData, generation: nextGeneration)
        } else {
            encryptedData = try encryptionManager.encryptMetadata(jsonData, generation: nextGeneration)
        }
        try encryptedData.write(to: metadataURL, options: .atomic)
        try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metadataURL.path)
        metadataGeneration = nextGeneration
        try? PasswordManager.shared.setMetadataGeneration(nextGeneration)
    }

    private func loadMetadataV3() throws -> VaultMetadata {
        let encryptedData = try Data(contentsOf: metadataURL)
        let result: (jsonData: Data, generation: UInt64)
        do {
            result = try encryptionManager.decryptMetadataV3(encryptedData)
        } catch {
            throw VaultError.integrityCheckFailed("元数据解密失败（密文被篡改、密钥不匹配或回滚重放）")
        }
        if let stored = PasswordManager.shared.metadataGeneration(), result.generation < stored {
            throw VaultError.integrityCheckFailed("元数据代次回退（疑似回滚攻击）")
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded: VaultMetadata
        do {
            decoded = try decoder.decode(VaultMetadata.self, from: result.jsonData)
        } catch {
            throw VaultError.integrityCheckFailed("元数据 JSON 解析失败")
        }
        guard let manifest = decoded.fileManifest else {
            throw VaultError.integrityCheckFailed("v3 元数据缺少密文清单")
        }
        let metadataNames = Set(decoded.allEncryptedFileNames())
        guard Set(manifest.keys) == metadataNames else {
            throw VaultError.integrityCheckFailed("密文清单与元数据不一致")
        }
        metadataGeneration = result.generation
        if let stored = PasswordManager.shared.metadataGeneration() {
            if result.generation > stored {
                try? PasswordManager.shared.setMetadataGeneration(result.generation)
            }
        } else {
            try? PasswordManager.shared.setMetadataGeneration(result.generation)
        }
        return decoded
    }

    private func loadMetadataLegacy() throws -> VaultMetadata {
        let encryptedData = try Data(contentsOf: metadataURL)
        let envelope = try encryptionManager.decryptMetadata(encryptedData)
        if let stored = PasswordManager.shared.metadataGeneration() {
            if envelope.isVersion2Format {
                guard envelope.generation >= stored else {
                    throw VaultError.metadataCorrupted
                }
            } else if stored > 0 {
                throw VaultError.metadataCorrupted
            }
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(VaultMetadata.self, from: envelope.jsonData)
        metadataGeneration = envelope.generation
        if let stored = PasswordManager.shared.metadataGeneration(), envelope.generation > stored {
            try? PasswordManager.shared.setMetadataGeneration(envelope.generation)
        } else if PasswordManager.shared.metadataGeneration() == nil, envelope.generation > 0 {
            try? PasswordManager.shared.setMetadataGeneration(envelope.generation)
        }
        return decoded
    }

    func adoptMetadataAfterReencrypt(_ newMetadata: VaultMetadata, generation: UInt64) {
        metadata = newMetadata
        metadataGeneration = generation
        try? PasswordManager.shared.setMetadataGeneration(generation)
    }

    func cleanTempDirectory() throws {
        cleanupStaleStaging()
        guard exists(tempURL) else { return }
        try SecureDelete.deleteDirectory(at: tempURL, passes: AppConstants.secureDeletePasses)
        if exists(tempURL) {
            try fileManager.removeItem(at: tempURL)
        }
    }

    func cleanupArchiveExtracts() {
        guard let entries = try? fileManager.contentsOfDirectory(at: vaultBaseURL, includingPropertiesForKeys: nil) else { return }
        for url in entries where url.lastPathComponent.hasPrefix(AppConstants.archiveExtractionPrefix) {
            try? SecureDelete.deleteDirectory(at: url, passes: AppConstants.secureDeletePasses)
        }
    }

    func changePassword(from oldPassword: String, to newPassword: String,
                        progressHandler: ((Double, String) -> Void)?) throws {
        guard metadata != nil else { throw VaultError.vaultNotUnlocked }
        switch vaultFormat {
        case .v3:
            try changePasswordV3(from: oldPassword, to: newPassword, progressHandler: progressHandler)
        case .legacyV2:
            try migrateLegacyVaultToV3(from: oldPassword, to: newPassword, progressHandler: progressHandler)
        case .none:
            throw VaultError.vaultNotUnlocked
        }
    }

    private func cleanupRekeyStaging() {
        let fm = fileManager
        if exists(AppConstants.vaultNewURL) {
            try? SecureDelete.deleteDirectory(at: AppConstants.vaultNewURL, passes: 1)
            if exists(AppConstants.vaultNewURL) { try? fm.removeItem(at: AppConstants.vaultNewURL) }
        }
        if exists(AppConstants.metadataNewURL) { try? SecureDelete.deleteFile(at: AppConstants.metadataNewURL, passes: 1) }
        if exists(AppConstants.vaultKeyNewURL) { try? SecureDelete.deleteFile(at: AppConstants.vaultKeyNewURL, passes: 1) }
    }

    private func changePasswordV3(from oldPassword: String, to newPassword: String,
                                  progressHandler: ((Double, String) -> Void)?) throws {
        guard let currentMetadata = metadata, let oldManifest = currentMetadata.fileManifest,
              let oldVMK = try? encryptionManager.currentV3VMK(),
              let oldVaultID = try? encryptionManager.currentV3VaultID() else {
            throw VaultError.vaultNotUnlocked
        }
        if PasswordManager.shared.currentTransactionMarker() == "rekey-prepared" ||
            exists(AppConstants.vaultKeyNewURL) || exists(AppConstants.vaultKeyOldURL) {
            throw VaultError.changePasswordFailed("存在未完成的改密事务，请先重启应用完成恢复")
        }

        let oldEnvelope: VaultKeyEnvelope
        do {
            oldEnvelope = try VaultKeyEnvelope.load(from: AppConstants.vaultKeyURL)
            _ = try oldEnvelope.unwrapVMK(password: oldPassword)
        } catch {
            throw VaultError.changePasswordFailed("当前密码验证失败")
        }

        let fileItems = currentMetadata.allItems().filter { !$0.isDirectory && !$0.isSymbolicLink }
        let expectedNames = Set(fileItems.map { $0.encryptedFileNameWithExtension })
        guard expectedNames == Set(oldManifest.keys) else {
            throw VaultError.integrityCheckFailed("清单与元数据不一致，拒绝改密")
        }

        progressHandler?(0.01, "正在生成新密钥与检查磁盘空间...")
        let vaultSize = directorySize(at: encryptedVaultURL)
        let freeSpace = diskFreeSpace(at: vaultBaseURL)
        guard freeSpace > vaultSize + 50 * 1024 * 1024 else {
            throw VaultError.diskSpaceInsufficient
        }

        let newVaultID = UUID().uuidString
        let iterations = max(oldEnvelope.iterations, VaultKeyEnvelope.creationIterations)
        let newEnvelope: VaultKeyEnvelope
        let newVMK: SymmetricKey
        do {
            (newEnvelope, newVMK) = try VaultKeyEnvelope.create(password: newPassword, vaultID: newVaultID,
                                                                 iterations: iterations)
        } catch {
            throw VaultError.changePasswordFailed("生成新密钥失败：\(error.localizedDescription)")
        }

        cleanupRekeyStaging()
        let vaultNewURL = AppConstants.vaultNewURL
        let metadataNewURL = AppConstants.metadataNewURL
        do {
            try fileManager.createDirectory(at: vaultNewURL, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
            try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vaultNewURL.path)
        } catch {
            throw VaultError.changePasswordFailed("无法创建临时目录")
        }

        var newManifest: [String: String] = [:]
        let totalFiles = fileItems.count
        progressHandler?(0.05, "正在轮换密钥并转码文件...")

        for (index, item) in fileItems.enumerated() {
            let encName = item.encryptedFileNameWithExtension
            guard let oldDigest = oldManifest[encName] else {
                cleanupRekeyStaging()
                throw VaultError.integrityCheckFailed("旧清单缺少条目：\(encName)")
            }
            let srcURL = encryptedVaultURL.appendingPathComponent(encName)
            guard exists(srcURL) else {
                cleanupRekeyStaging()
                throw VaultError.changePasswordFailed("缺少密文文件：\(encName)")
            }
            let dstURL = vaultNewURL.appendingPathComponent(encName)
            do {
                let srcHandle = try FileHandle(forReadingFrom: srcURL)
                defer { try? srcHandle.close() }
                let attrs = try fileManager.attributesOfItem(atPath: srcURL.path)
                let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
                let digest = try EncryptionManager.transcodeV3Stream(
                    from: srcHandle, offset: 0, length: size,
                    sourceVMK: oldVMK, sourceVaultID: oldVaultID, sourceFileID: item.encryptedFileName,
                    expectedSourceSHA256: oldDigest,
                    to: dstURL, destVMK: newVMK, destVaultID: newVaultID, destFileID: item.encryptedFileName
                )
                newManifest[encName] = digest
            } catch {
                cleanupRekeyStaging()
                throw VaultError.changePasswordFailed("文件转码失败：\(item.name) — \(error.localizedDescription)")
            }
            let progress = 0.05 + Double(index + 1) / Double(max(totalFiles, 1)) * 0.84
            progressHandler?(progress, "正在转码 (\(index + 1)/\(totalFiles))：\(item.name)")
        }

        progressHandler?(0.90, "正在生成新元数据与密钥信封...")
        var newMetadata = currentMetadata
        newMetadata.fileManifest = newManifest
        newMetadata.lastModifiedDate = Date()
        let nextGeneration = metadataGeneration + 1
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let jsonData = try encoder.encode(newMetadata)
            let encryptedMeta = try EncryptionManager.encryptMetadataV3(
                jsonData, vmk: newVMK, vaultID: newVaultID, generation: nextGeneration)
            try encryptedMeta.write(to: metadataNewURL, options: .atomic)
            try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metadataNewURL.path)
            try VaultKeyEnvelope.write(newEnvelope, to: AppConstants.vaultKeyNewURL)
        } catch {
            cleanupRekeyStaging()
            throw VaultError.changePasswordFailed("写入新元数据/密钥信封失败：\(error.localizedDescription)")
        }

        do {
            try PasswordManager.shared.markTransactionState("rekey-prepared")
        } catch {
            cleanupRekeyStaging()
            throw VaultError.changePasswordFailed("无法写入事务标记")
        }

        progressHandler?(0.94, "正在原子交换密钥、元数据与密文...")
        do {
            try fileManager.moveItem(at: encryptedVaultURL, to: AppConstants.vaultOldURL)
            try fileManager.moveItem(at: vaultNewURL, to: encryptedVaultURL)
            try fileManager.moveItem(at: metadataURL, to: AppConstants.metadataOldURL)
            try fileManager.moveItem(at: metadataNewURL, to: metadataURL)
            try fileManager.moveItem(at: AppConstants.vaultKeyURL, to: AppConstants.vaultKeyOldURL)
            try fileManager.moveItem(at: AppConstants.vaultKeyNewURL, to: AppConstants.vaultKeyURL)
        } catch {
            let outcome = recoverInterruptedSwap()
            if outcome == .rolledForward {
                adoptRekeyedState(vmk: newVMK, vaultID: newVaultID, newMetadata: newMetadata, generation: nextGeneration)
                progressHandler?(1.0, "密码修改完成")
                return
            }
            throw VaultError.changePasswordFailed("密钥交换中断：\(error.localizedDescription)，数据仍可恢复")
        }

        progressHandler?(0.97, "正在清理旧密钥材料...")
        try? SecureDelete.deleteDirectory(at: AppConstants.vaultOldURL, passes: 1)
        try? SecureDelete.deleteFile(at: AppConstants.metadataOldURL, passes: 1)
        try? SecureDelete.deleteFile(at: AppConstants.vaultKeyOldURL, passes: 1)
        PasswordManager.shared.clearTransactionMarker()

        adoptRekeyedState(vmk: newVMK, vaultID: newVaultID, newMetadata: newMetadata, generation: nextGeneration)
        progressHandler?(1.0, "密码修改完成")
    }

    private func adoptRekeyedState(vmk: SymmetricKey, vaultID: String, newMetadata: VaultMetadata, generation: UInt64) {
        encryptionManager.setV3Session(vmk: vmk, vaultID: vaultID)
        self.vaultID = vaultID
        vaultFormat = .v3
        vaultUsesLegacyKDF = false
        metadata = newMetadata
        metadataGeneration = generation
        try? PasswordManager.shared.setMetadataGeneration(generation)
        PasswordManager.shared.removeLegacyVerifier()
    }

    // 老库改密时顺手迁到 v3，旧 salt.dat 和 Keychain 校验值一并清理
    private func migrateLegacyVaultToV3(from oldPassword: String, to newPassword: String,
                                        progressHandler: ((Double, String) -> Void)?) throws {
        guard let currentMetadata = metadata else { throw VaultError.vaultNotUnlocked }
        guard PasswordManager.shared.verifyPassword(oldPassword) else {
            throw VaultError.changePasswordFailed("当前密码验证失败")
        }
        guard exists(saltURL) else { throw VaultError.changePasswordFailed("旧版盐值文件缺失") }

        let legacySalt = try Data(contentsOf: saltURL)
        let oldKey = vaultUsesLegacyKDF
            ? encryptionManager.deriveLegacyKey(from: oldPassword, salt: legacySalt)
            : try encryptionManager.deriveKey(from: oldPassword, salt: legacySalt)

        do {
            let encryptedMeta = try Data(contentsOf: metadataURL)
            _ = try encryptionManager.decryptMetadata(encryptedMeta, using: oldKey)
        } catch {
            throw VaultError.changePasswordFailed("当前密码与旧版元数据不匹配")
        }

        progressHandler?(0.01, "正在生成新 v3 密钥与检查磁盘空间...")
        let vaultSize = directorySize(at: encryptedVaultURL)
        let freeSpace = diskFreeSpace(at: vaultBaseURL)
        guard freeSpace > vaultSize + 50 * 1024 * 1024 else {
            throw VaultError.diskSpaceInsufficient
        }

        let newVaultID = UUID().uuidString
        let iterations = max(VaultKeyEnvelope.creationIterations, VaultKeyEnvelope.minimumIterations)
        let newEnvelope: VaultKeyEnvelope
        let newVMK: SymmetricKey
        do {
            (newEnvelope, newVMK) = try VaultKeyEnvelope.create(password: newPassword, vaultID: newVaultID,
                                                                 iterations: iterations)
        } catch {
            throw VaultError.changePasswordFailed("生成新密钥失败：\(error.localizedDescription)")
        }

        cleanupRekeyStaging()
        let vaultNewURL = AppConstants.vaultNewURL
        let metadataNewURL = AppConstants.metadataNewURL
        let stagingDir = AppConstants.tempStagingURL
        if exists(stagingDir) {
            try? SecureDelete.deleteDirectory(at: stagingDir, passes: AppConstants.secureDeletePasses)
            if exists(stagingDir) { try? fileManager.removeItem(at: stagingDir) }
        }
        do {
            try prepareProtectedDirectory(stagingDir)
            excludeFromBackup(stagingDir)
            try fileManager.createDirectory(at: vaultNewURL, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
            try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vaultNewURL.path)
        } catch {
            cleanupRekeyStaging()
            throw VaultError.changePasswordFailed("无法创建迁移临时目录")
        }
        defer {
            try? SecureDelete.deleteDirectory(at: stagingDir, passes: AppConstants.secureDeletePasses)
            if exists(stagingDir) { try? fileManager.removeItem(at: stagingDir) }
        }

        var newManifest: [String: String] = [:]
        let fileItems = currentMetadata.allItems().filter { !$0.isDirectory && !$0.isSymbolicLink }
        let totalFiles = fileItems.count
        progressHandler?(0.05, "正在将旧版密文迁移为 v3 格式...")

        for (index, item) in fileItems.enumerated() {
            let encName = item.encryptedFileNameWithExtension
            let srcURL = encryptedVaultURL.appendingPathComponent(encName)
            guard exists(srcURL) else {
                cleanupRekeyStaging()
                throw VaultError.changePasswordFailed("缺少旧版密文：\(encName)")
            }
            let dstURL = vaultNewURL.appendingPathComponent(encName)
            let plainURL = stagingDir.appendingPathComponent("mig-\(UUID().uuidString).tmp")
            do {
                try encryptionManager.decryptFile(at: srcURL, to: plainURL,
                                                  fileID: item.encryptedFileName, key: oldKey, progressHandler: nil)
                let digest = try EncryptionManager.encryptV3File(
                    at: plainURL, to: dstURL, vmk: newVMK, vaultID: newVaultID,
                    fileID: item.encryptedFileName)
                try? SecureDelete.deleteFile(at: plainURL, passes: AppConstants.secureDeletePasses)
                newManifest[encName] = digest
            } catch {
                try? SecureDelete.deleteFile(at: plainURL, passes: AppConstants.secureDeletePasses)
                cleanupRekeyStaging()
                throw VaultError.changePasswordFailed("旧文件迁移失败：\(item.name) — \(error.localizedDescription)")
            }
            let progress = 0.05 + Double(index + 1) / Double(max(totalFiles, 1)) * 0.84
            progressHandler?(progress, "正在迁移 (\(index + 1)/\(totalFiles))：\(item.name)")
        }

        progressHandler?(0.90, "正在生成新元数据与密钥信封...")
        var newMetadata = currentMetadata
        newMetadata.fileManifest = newManifest
        newMetadata.lastModifiedDate = Date()
        let nextGeneration = metadataGeneration + 1
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let jsonData = try encoder.encode(newMetadata)
            let encryptedMeta = try EncryptionManager.encryptMetadataV3(
                jsonData, vmk: newVMK, vaultID: newVaultID, generation: nextGeneration)
            try encryptedMeta.write(to: metadataNewURL, options: .atomic)
            try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metadataNewURL.path)
            try VaultKeyEnvelope.write(newEnvelope, to: AppConstants.vaultKeyNewURL)
        } catch {
            cleanupRekeyStaging()
            throw VaultError.changePasswordFailed("写入新元数据/密钥信封失败：\(error.localizedDescription)")
        }

        do {
            try PasswordManager.shared.markTransactionState("rekey-prepared")
        } catch {
            cleanupRekeyStaging()
            throw VaultError.changePasswordFailed("无法写入事务标记")
        }

        progressHandler?(0.94, "正在原子交换新格式文件...")
        do {
            try fileManager.moveItem(at: encryptedVaultURL, to: AppConstants.vaultOldURL)
            try fileManager.moveItem(at: vaultNewURL, to: encryptedVaultURL)
            try fileManager.moveItem(at: metadataURL, to: AppConstants.metadataOldURL)
            try fileManager.moveItem(at: metadataNewURL, to: metadataURL)
            try fileManager.moveItem(at: AppConstants.vaultKeyNewURL, to: AppConstants.vaultKeyURL)
        } catch {
            let outcome = recoverInterruptedSwap()
            if outcome == .rolledForward {
                finishLegacyMigration(vmk: newVMK, vaultID: newVaultID,
                                      newMetadata: newMetadata, generation: nextGeneration)
                progressHandler?(1.0, "密码修改并升级到 v3 完成")
                return
            }
            throw VaultError.changePasswordFailed("迁移交换中断：\(error.localizedDescription)，数据仍可恢复")
        }

        progressHandler?(0.97, "正在清理旧格式产物...")
        try? SecureDelete.deleteDirectory(at: AppConstants.vaultOldURL, passes: 1)
        try? SecureDelete.deleteFile(at: AppConstants.metadataOldURL, passes: 1)
        PasswordManager.shared.clearTransactionMarker()
        finishLegacyMigration(vmk: newVMK, vaultID: newVaultID,
                              newMetadata: newMetadata, generation: nextGeneration)
        progressHandler?(1.0, "密码修改并升级到 v3 完成")
    }

    private func finishLegacyMigration(vmk: SymmetricKey, vaultID: String,
                                       newMetadata: VaultMetadata, generation: UInt64) {
        adoptRekeyedState(vmk: vmk, vaultID: vaultID, newMetadata: newMetadata, generation: generation)
        try? SecureDelete.deleteFile(at: saltURL, passes: 1)
        PasswordManager.shared.removeLegacyVerifier()
    }

    func directorySize(at url: URL) -> UInt64 {
        guard let enumerator = fileManager.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
        var total: UInt64 = 0
        for case let fileURL as URL in enumerator {
            let size = (try? fileURL.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0
            total += UInt64(size)
        }
        return total
    }

    func diskFreeSpace(at url: URL) -> UInt64 {
        let values = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        return UInt64(values?.volumeAvailableCapacityForImportantUsage ?? 0)
    }

    private func prepareProtectedDirectory(_ url: URL) throws {
        try fileManager.createDirectory(at: url, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
    }

    private func excludeFromBackup(_ url: URL) {
        var target = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? target.setResourceValues(values)
    }
}

enum VaultError: LocalizedError {
    case vaultNotUnlocked
    case vaultAlreadyExists
    case metadataCorrupted
    case invalidPassword
    case integrityCheckFailed(String)
    case keyEnvelopeFailed(String)
    case itemNotFound
    case importFailed(String)
    case exportFailed(String)
    case diskSpaceInsufficient
    case moveIntoSelf
    case invalidTarget
    case changePasswordFailed(String)

    var errorDescription: String? {
        switch self {
        case .vaultNotUnlocked: return "文件空间未解锁"
        case .vaultAlreadyExists: return "目录中已存在文件空间数据，无法覆盖创建"
        case .metadataCorrupted: return "文件空间数据已损坏或校验失败，密码可能错误"
        case .invalidPassword: return "密码错误（密钥信封无法解封）"
        case .integrityCheckFailed(let detail): return "完整性校验失败：\(detail)"
        case .keyEnvelopeFailed(let detail): return "密钥信封错误：\(detail)"
        case .itemNotFound: return "找不到指定的文件或文件夹"
        case .importFailed(let detail): return "导入失败：\(detail)"
        case .exportFailed(let detail): return "导出失败：\(detail)"
        case .diskSpaceInsufficient: return "磁盘空间不足，需要与文件空间同等大小的额外空间"
        case .moveIntoSelf: return "不能将文件夹移入自身或其子文件夹"
        case .invalidTarget: return "目标不是有效的文件夹"
        case .changePasswordFailed(let detail): return "修改密码失败：\(detail)"
        }
    }
}
