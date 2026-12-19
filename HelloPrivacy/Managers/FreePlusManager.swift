import Foundation
import AppKit

class FreePlusManager {
    static let shared = FreePlusManager()

    private let vaultManager = VaultManager.shared
    private let encryptionManager = EncryptionManager.shared
    private let fileManager = FileManager.default

    func decryptAllToTemp(progressHandler: ((Double, String) -> Void)?) throws {
        guard let metadata = vaultManager.metadata else {
            throw VaultError.vaultNotUnlocked
        }

        let tempURL = AppConstants.tempURL
        let stagingURL = AppConstants.tempStagingURL

        try? SecureDelete.deleteDirectory(at: stagingURL, passes: AppConstants.secureDeletePasses)
        if fileManager.fileExists(atPath: stagingURL.path) {
            try fileManager.removeItem(at: stagingURL)
        }
        if fileManager.fileExists(atPath: tempURL.path) {
            try SecureDelete.deleteDirectory(at: tempURL, passes: AppConstants.secureDeletePasses)
            if fileManager.fileExists(atPath: tempURL.path) {
                try fileManager.removeItem(at: tempURL)
            }
        }
        try prepareTempDirectory(stagingURL)

        var completed = false
        defer {
            if !completed {
                // 半成品不能留在工作目录里
                try? SecureDelete.deleteDirectory(at: stagingURL, passes: AppConstants.secureDeletePasses)
                if fileManager.fileExists(atPath: stagingURL.path) {
                    try? fileManager.removeItem(at: stagingURL)
                }
            }
        }

        let isV3 = vaultManager.vaultFormat == .v3
        var manifest: [String: String]?
        if isV3 {
            guard let m = metadata.fileManifest else {
                throw VaultError.integrityCheckFailed("v3 元数据缺少密文清单")
            }
            let metadataNames = Set(metadata.allEncryptedFileNames())
            guard Set(m.keys) == metadataNames else {
                throw VaultError.integrityCheckFailed("密文清单与元数据不一致")
            }
            manifest = m
        }

        let pathMap = buildPathMap(from: metadata)
        let directories = pathMap.filter { $0.0.isDirectory }
        let files = pathMap.filter { !$0.0.isDirectory && !$0.0.isSymbolicLink }
        let symlinks = pathMap.filter { $0.0.isSymbolicLink }

        for (_, relativePath) in directories {
            let dirURL = stagingURL.appendingPathComponent(relativePath)
            try fileManager.createDirectory(at: dirURL, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
        }

        for (item, relativePath) in symlinks {
            guard let target = item.symlinkTarget else { continue }
            let linkURL = stagingURL.appendingPathComponent(relativePath)
            let parentDir = linkURL.deletingLastPathComponent()
            if !fileManager.fileExists(atPath: parentDir.path) {
                try fileManager.createDirectory(at: parentDir, withIntermediateDirectories: true)
            }
            if fileManager.fileExists(atPath: linkURL.path) {
                try? fileManager.removeItem(at: linkURL)
            }
            try fileManager.createSymbolicLink(atPath: linkURL.path, withDestinationPath: target)
        }

        let totalFiles = files.count
        if totalFiles > 0 {
            for (index, (item, relativePath)) in files.enumerated() {
                let srcURL = AppConstants.encryptedVaultURL.appendingPathComponent(item.encryptedFileNameWithExtension)
                let dstURL = stagingURL.appendingPathComponent(relativePath)

                let parentDir = dstURL.deletingLastPathComponent()
                if !fileManager.fileExists(atPath: parentDir.path) {
                    try fileManager.createDirectory(at: parentDir, withIntermediateDirectories: true)
                }

                guard fileManager.fileExists(atPath: srcURL.path) else {
                    throw VaultError.metadataCorrupted
                }

                if isV3 {
                    guard let expected = manifest?[item.encryptedFileNameWithExtension] else {
                        throw VaultError.integrityCheckFailed("清单缺少条目：\(item.name)")
                    }
                    try encryptionManager.decryptFileV3(at: srcURL, to: dstURL, fileID: item.encryptedFileName,
                                                        expectedSHA256: expected, progressHandler: nil)
                } else {
                    try encryptionManager.decryptFile(at: srcURL, to: dstURL, fileID: item.encryptedFileName, progressHandler: nil)
                }
                try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dstURL.path)

                let progress = Double(index + 1) / Double(totalFiles)
                progressHandler?(progress, item.name)
            }
        }

        try fileManager.moveItem(at: stagingURL, to: tempURL)
        try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempURL.path)
        excludeFromBackup(tempURL)
        completed = true
        progressHandler?(1.0, "完成")
    }

    func reencryptFromTemp(progressHandler: ((Double, String) -> Void)?) throws {
        let tempURL = AppConstants.tempURL
        let vaultNewURL = AppConstants.vaultNewURL
        let vaultOldURL = AppConstants.vaultOldURL
        let metadataNewURL = AppConstants.metadataNewURL
        let metadataOldURL = AppConstants.metadataOldURL

        guard fileManager.fileExists(atPath: tempURL.path) else {
            return
        }

        progressHandler?(0.01, "正在扫描文件...")

        let isV3 = vaultManager.vaultFormat == .v3
        var newMetadata = buildMetadataFromDirectory(at: tempURL)
        if isV3 { newMetadata.fileManifest = [:] }
        let allFiles = newMetadata.allItems().filter { !$0.isDirectory && !$0.isSymbolicLink }
        let totalFiles = allFiles.count
        let nextGeneration = vaultManager.metadataGeneration + 1

        progressHandler?(0.03, "正在检查磁盘空间...")
        let tempSize = vaultManager.directorySize(at: tempURL)
        let freeSpace = vaultManager.diskFreeSpace(at: AppConstants.vaultBaseURL)
        guard freeSpace > tempSize + 50 * 1024 * 1024 else {
            throw VaultError.diskSpaceInsufficient
        }

        try? fileManager.removeItem(at: vaultNewURL)
        try? fileManager.removeItem(at: vaultOldURL)
        try? fileManager.removeItem(at: metadataNewURL)
        try? fileManager.removeItem(at: metadataOldURL)
        vaultManager.cleanupArchiveExtracts()

        try fileManager.createDirectory(at: vaultNewURL, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        progressHandler?(0.05, "正在加密文件...")

        let filePathMap = buildPathMap(from: newMetadata).filter { !$0.0.isDirectory && !$0.0.isSymbolicLink }

        for (index, (item, relativePath)) in filePathMap.enumerated() {
            let srcURL = tempURL.appendingPathComponent(relativePath)
            let dstURL = vaultNewURL.appendingPathComponent(item.encryptedFileNameWithExtension)

            guard fileManager.fileExists(atPath: srcURL.path) else { continue }

            if isV3 {
                let digest = try encryptionManager.encryptFileV3(at: srcURL, to: dstURL,
                                                                 fileID: item.encryptedFileName, progressHandler: nil)
                newMetadata.fileManifest?[item.encryptedFileNameWithExtension] = digest
            } else {
                try encryptionManager.encryptFile(at: srcURL, to: dstURL, fileID: item.encryptedFileName, progressHandler: nil)
            }

            let progress = 0.05 + Double(index + 1) / Double(max(totalFiles, 1)) * 0.80
            progressHandler?(progress, "\(item.name) (\(index + 1)/\(totalFiles))")
        }

        progressHandler?(0.87, "正在保存元数据...")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let jsonData = try encoder.encode(newMetadata)
        let encryptedMeta: Data
        if isV3 {
            encryptedMeta = try encryptionManager.encryptMetadataV3(jsonData, generation: nextGeneration)
        } else {
            encryptedMeta = try encryptionManager.encryptMetadata(jsonData, generation: nextGeneration)
        }
        try encryptedMeta.write(to: metadataNewURL, options: .atomic)

        progressHandler?(0.90, "正在替换文件空间文件...")
        do {
            try fileManager.moveItem(at: AppConstants.encryptedVaultURL, to: vaultOldURL)
            try fileManager.moveItem(at: vaultNewURL, to: AppConstants.encryptedVaultURL)
            try fileManager.moveItem(at: AppConstants.metadataURL, to: metadataOldURL)
            try fileManager.moveItem(at: metadataNewURL, to: AppConstants.metadataURL)
        } catch {
            let outcome = vaultManager.recoverInterruptedSwap()
            guard outcome == .rolledForward else {
                try? fileManager.removeItem(at: vaultNewURL)
                try? fileManager.removeItem(at: metadataNewURL)
                throw VaultError.changePasswordFailed("文件替换失败，已回滚；明文目录已保留")
            }
        }

        progressHandler?(0.94, "正在清理...")
        try? SecureDelete.deleteDirectory(at: vaultOldURL, passes: 1)
        try? SecureDelete.deleteFile(at: metadataOldURL, passes: 1)

        progressHandler?(0.96, "正在安全删除临时文件...")
        try SecureDelete.deleteDirectory(at: tempURL, passes: AppConstants.secureDeletePasses)
        if fileManager.fileExists(atPath: tempURL.path) {
            try fileManager.removeItem(at: tempURL)
        }

        vaultManager.adoptMetadataAfterReencrypt(newMetadata, generation: nextGeneration)

        progressHandler?(1.0, "完成")
    }

    func openTempInFinder() {
        let tempURL = AppConstants.tempURL
        try? prepareTempDirectory(tempURL)
        NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: tempURL.path)
    }

    func cleanupIncompleteTemp() {
        let stagingURL = AppConstants.tempStagingURL
        if fileManager.fileExists(atPath: stagingURL.path) {
            try? SecureDelete.deleteDirectory(at: stagingURL, passes: AppConstants.secureDeletePasses)
            if fileManager.fileExists(atPath: stagingURL.path) {
                try? fileManager.removeItem(at: stagingURL)
            }
        }
        let tempURL = AppConstants.tempURL
        if fileManager.fileExists(atPath: tempURL.path) {
            try? SecureDelete.deleteDirectory(at: tempURL, passes: AppConstants.secureDeletePasses)
            if fileManager.fileExists(atPath: tempURL.path) {
                try? fileManager.removeItem(at: tempURL)
            }
        }
    }

    func isTempPopulated() -> Bool {
        let tempURL = AppConstants.tempURL
        guard fileManager.fileExists(atPath: tempURL.path) else { return false }
        guard let contents = try? fileManager.contentsOfDirectory(at: tempURL,
                                                                  includingPropertiesForKeys: nil,
                                                                  options: []) else {
            return false
        }
        return !contents.isEmpty
    }

    private func prepareTempDirectory(_ url: URL) throws {
        try fileManager.createDirectory(at: url, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        try? fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: url.path)
        excludeFromBackup(url)
    }

    private func excludeFromBackup(_ url: URL) {
        var target = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? target.setResourceValues(values)
    }

    func buildPathMap(from metadata: VaultMetadata) -> [(VaultItem, String)] {
        var result: [(VaultItem, String)] = []
        collectPaths(from: metadata.rootItems, parentPath: "", into: &result)
        return result
    }

    private func collectPaths(from items: [VaultItem], parentPath: String,
                              into result: inout [(VaultItem, String)]) {
        for item in items {
            let currentPath = parentPath.isEmpty ? item.name : "\(parentPath)/\(item.name)"
            result.append((item, currentPath))
            if item.isDirectory, let children = item.children {
                collectPaths(from: children, parentPath: currentPath, into: &result)
            }
        }
    }

    func buildMetadataFromDirectory(at url: URL) -> VaultMetadata {
        var metadata = VaultMetadata()
        metadata.rootItems = scanDirectory(at: url)
        return metadata
    }

    private func scanDirectory(at url: URL) -> [VaultItem] {
        var items: [VaultItem] = []

        guard let contents = try? fileManager.contentsOfDirectory(
            at: url, includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey,
                                                   .creationDateKey, .contentModificationDateKey,
                                                   .isSymbolicLinkKey],
            options: []
        ) else { return items }

        for fileURL in contents {
            let name = fileURL.lastPathComponent

            if shouldSkipFile(name: name) { continue }

            let resourceValues = try? fileURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey,
                                                                        .fileSizeKey, .creationDateKey,
                                                                        .contentModificationDateKey])

            if resourceValues?.isSymbolicLink == true {
                guard let target = try? fileManager.destinationOfSymbolicLink(atPath: fileURL.path) else { continue }
                let link = VaultItem(name: name, isDirectory: false, fileSize: 0,
                                     fileExtension: "", symlinkTarget: target)
                link.createdDate = resourceValues?.creationDate ?? Date()
                link.modifiedDate = resourceValues?.contentModificationDate ?? Date()
                items.append(link)
                continue
            }

            let isDir = resourceValues?.isDirectory ?? false

            if isDir {
                let children = scanDirectory(at: fileURL)
                let folder = VaultItem(name: name, isDirectory: true, children: children)
                folder.createdDate = resourceValues?.creationDate ?? Date()
                folder.modifiedDate = resourceValues?.contentModificationDate ?? Date()
                items.append(folder)
            } else {
                let fileSize = UInt64(resourceValues?.fileSize ?? 0)
                let fileExt = fileURL.pathExtension
                let file = VaultItem(name: name, isDirectory: false,
                                     fileSize: fileSize, fileExtension: fileExt)
                file.createdDate = resourceValues?.creationDate ?? Date()
                file.modifiedDate = resourceValues?.contentModificationDate ?? Date()
                items.append(file)
            }
        }

        items.sort { a, b in
            if a.isDirectory != b.isDirectory { return a.isDirectory }
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }

        return items
    }

    private func shouldSkipFile(name: String) -> Bool {
        if AppConstants.macOSJunkFiles.contains(name) { return true }
        if name.hasPrefix("._") { return true }
        return false
    }
}
