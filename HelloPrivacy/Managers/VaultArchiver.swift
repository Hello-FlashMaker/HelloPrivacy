import Foundation
import CryptoKit

enum VaultArchiveError: LocalizedError {
    case invalidFormat
    case unsupportedVersion
    case passwordIncorrect
    case fileCorrupted
    case exportFailed(String)
    case importFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidFormat: return "无效的归档文件格式"
        case .unsupportedVersion: return "不支持的归档版本"
        case .passwordIncorrect: return "密码错误或归档密钥解封失败"
        case .fileCorrupted: return "归档文件数据损坏或完整性校验失败"
        case .exportFailed(let d): return "导出失败：\(d)"
        case .importFailed(let d): return "导入失败：\(d)"
        }
    }
}

struct MergeResult {
    let importedCount: Int
    let skippedCount: Int
}

struct ArchiveFileEntry {
    let name: String
    let offset: UInt64
    let length: UInt64
}

struct ArchiveOpenResult {
    let version: UInt32
    let metadata: VaultMetadata
    let key: SymmetricKey
    let vaultID: String?
    let fileHandle: FileHandle
    let fileIndex: [ArchiveFileEntry]
}

private struct ArchiveHeader {
    let version: UInt32
    let salt: Data?             // v1/v2：KDF 盐；v3：nil
    let keyBlob: Data?          // v3：vault.key 信封内容；v1/v2：nil
    let encryptedMetadata: Data
    let fileCount: UInt32
    let headerEndOffset: UInt64
}

enum ArchivePathSafety {
    private static let idAllowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

    static func isSafeComponent(_ name: String) -> Bool {
        guard !name.isEmpty, name != ".", name != ".." else { return false }
        guard name.utf8.count <= 255 else { return false }
        guard !name.contains("/"), !name.contains("\\"), !name.contains("\0") else { return false }
        return true
    }

    static func isSafeEncryptedID(_ id: String) -> Bool {
        guard !id.isEmpty, id.utf8.count <= 64 else { return false }
        return id.unicodeScalars.allSatisfy { idAllowed.contains($0) }
    }

    static func isSafeArchiveEntryName(_ name: String) -> Bool {
        guard isSafeComponent(name), name.hasSuffix(".enc") else { return false }
        let base = String(name.dropLast(4))
        return isSafeEncryptedID(base)
    }

    static func validate(metadata: VaultMetadata) throws {
        var total = 0
        let maxItems = 200_000
        let maxDepth = 100

        func visit(_ items: [VaultItem], depth: Int) throws {
            guard depth <= maxDepth else { throw VaultArchiveError.fileCorrupted }
            var siblingNames = Set<String>()
            for item in items {
                total += 1
                guard total <= maxItems else { throw VaultArchiveError.fileCorrupted }
                guard isSafeComponent(item.name), siblingNames.insert(item.name).inserted else {
                    throw VaultArchiveError.fileCorrupted
                }
                if item.isDirectory {
                    guard item.symlinkTarget == nil else { throw VaultArchiveError.fileCorrupted }
                    if let children = item.children {
                        try visit(children, depth: depth + 1)
                    }
                } else if let target = item.symlinkTarget {
                    guard !target.isEmpty, target.utf8.count <= 1024, !target.contains("\0") else {
                        throw VaultArchiveError.fileCorrupted
                    }
                } else {
                    guard isSafeEncryptedID(item.encryptedFileName) else {
                        throw VaultArchiveError.fileCorrupted
                    }
                }
            }
        }

        try visit(metadata.rootItems, depth: 0)
    }
}

enum VaultArchiver {

    static func exportVault(to destinationURL: URL,
                            progressHandler: ((Double, String) -> Void)?) throws {
        if EncryptionManager.shared.isV3Session && VaultManager.shared.vaultFormat == .v3 {
            try exportVaultV3(to: destinationURL, progressHandler: progressHandler)
            return
        }
        try exportVaultLegacy(to: destinationURL, progressHandler: progressHandler)
    }

    private static func enumerateEncryptedFiles() throws -> [(name: String, url: URL)] {
        let fm = FileManager.default
        let vaultDir = AppConstants.encryptedVaultURL
        guard let enumerator = fm.enumerator(at: vaultDir, includingPropertiesForKeys: [.fileSizeKey],
                                             options: [.skipsHiddenFiles, .skipsSubdirectoryDescendants]) else {
            throw VaultArchiveError.exportFailed("无法读取文件空间目录")
        }
        var encFiles: [(name: String, url: URL)] = []
        for case let fileURL as URL in enumerator {
            if fileURL.pathExtension == "enc" {
                encFiles.append((name: fileURL.lastPathComponent, url: fileURL))
            }
        }
        return encFiles
    }

    private static func exportVaultV3(to destinationURL: URL,
                                      progressHandler: ((Double, String) -> Void)?) throws {
        let fm = FileManager.default
        let keyBlob = try Data(contentsOf: AppConstants.vaultKeyURL)
        guard keyBlob.count >= VaultKeyEnvelope.saltByteCount, keyBlob.count <= 4096 else {
            throw VaultArchiveError.exportFailed("密钥信封无效")
        }
        let metadataData = try Data(contentsOf: AppConstants.metadataURL)
        guard metadataData.count > 0, UInt64(metadataData.count) <= AppConstants.archiveExtractionMaxBytes else {
            throw VaultArchiveError.exportFailed("元数据大小无效")
        }
        let encFiles = try enumerateEncryptedFiles()
        let totalFiles = encFiles.count

        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw VaultArchiveError.exportFailed("无法创建归档文件")
        }
        let handle = try FileHandle(forWritingTo: destinationURL)
        defer { try? handle.close() }
        var success = false
        defer {
            if !success { try? fm.removeItem(at: destinationURL) }
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
        }

        progressHandler?(0.0, "正在准备导出...")
        try handle.write(contentsOf: Data(AppConstants.hpvaultMagic))
        try handle.write(contentsOf: EncryptionManager.le32(AppConstants.hpvaultVersion))
        try handle.write(contentsOf: EncryptionManager.le32(UInt32(keyBlob.count)))
        try handle.write(contentsOf: keyBlob)
        try handle.write(contentsOf: EncryptionManager.le64(UInt64(metadataData.count)))
        try handle.write(contentsOf: metadataData)
        try handle.write(contentsOf: EncryptionManager.le32(UInt32(totalFiles)))

        for (index, file) in encFiles.enumerated() {
            let nameData = Data(file.name.utf8)
            guard ArchivePathSafety.isSafeArchiveEntryName(file.name) else {
                throw VaultArchiveError.exportFailed("归档条目名无效")
            }
            try handle.write(contentsOf: EncryptionManager.le32(UInt32(nameData.count)))
            try handle.write(contentsOf: nameData)

            let fileAttrs = try fm.attributesOfItem(atPath: file.url.path)
            let fileSize = (fileAttrs[.size] as? NSNumber)?.uint64Value ?? 0
            try handle.write(contentsOf: EncryptionManager.le64(fileSize))

            let sourceHandle = try FileHandle(forReadingFrom: file.url)
            defer { try? sourceHandle.close() }
            var remaining = fileSize
            while remaining > 0 {
                let reach = Int(min(UInt64(1024 * 1024), remaining))
                let chunk = sourceHandle.readData(ofLength: reach)
                if chunk.isEmpty { break }
                try handle.write(contentsOf: chunk)
                remaining -= UInt64(chunk.count)
            }
            guard remaining == 0 else {
                throw VaultArchiveError.exportFailed("读取密文失败：\(file.name)")
            }
            let progress = totalFiles == 0 ? 1.0 : Double(index + 1) / Double(totalFiles)
            progressHandler?(progress, "正在导出文件 (\(index + 1)/\(totalFiles))...")
        }
        try handle.synchronize()
        success = true
        progressHandler?(1.0, "导出完成")
    }

    private static func exportVaultLegacy(to destinationURL: URL,
                                          progressHandler: ((Double, String) -> Void)?) throws {
        let fm = FileManager.default
        let saltData = try Data(contentsOf: AppConstants.saltURL)
        let metadataData = try Data(contentsOf: AppConstants.metadataURL)
        let archiveVersion: UInt32 = PasswordManager.shared.currentKDFVersion() == 2
            ? AppConstants.hpvaultLegacyVersion2
            : AppConstants.hpvaultLegacyVersion
        let encFiles = try enumerateEncryptedFiles()
        let totalFiles = encFiles.count

        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw VaultArchiveError.exportFailed("无法创建归档文件")
        }
        let handle = try FileHandle(forWritingTo: destinationURL)
        defer { try? handle.close() }
        var success = false
        defer {
            if !success { try? fm.removeItem(at: destinationURL) }
        }

        progressHandler?(0.0, "正在准备导出...")
        try handle.write(contentsOf: Data(AppConstants.hpvaultMagic))
        try handle.write(contentsOf: EncryptionManager.le32(archiveVersion))
        try handle.write(contentsOf: EncryptionManager.le32(UInt32(saltData.count)))
        try handle.write(contentsOf: saltData)
        try handle.write(contentsOf: EncryptionManager.le64(UInt64(metadataData.count)))
        try handle.write(contentsOf: metadataData)
        try handle.write(contentsOf: EncryptionManager.le32(UInt32(totalFiles)))

        for (index, file) in encFiles.enumerated() {
            let nameData = Data(file.name.utf8)
            guard nameData.count > 0, nameData.count <= 255 else {
                throw VaultArchiveError.exportFailed("归档条目名无效")
            }
            try handle.write(contentsOf: EncryptionManager.le32(UInt32(nameData.count)))
            try handle.write(contentsOf: nameData)

            let fileAttrs = try fm.attributesOfItem(atPath: file.url.path)
            let fileSize = (fileAttrs[.size] as? NSNumber)?.uint64Value ?? 0
            try handle.write(contentsOf: EncryptionManager.le64(fileSize))

            let sourceHandle = try FileHandle(forReadingFrom: file.url)
            defer { try? sourceHandle.close() }
            var remaining = fileSize
            while remaining > 0 {
                let reach = Int(min(UInt64(1024 * 1024), remaining))
                let chunk = sourceHandle.readData(ofLength: reach)
                if chunk.isEmpty { break }
                try handle.write(contentsOf: chunk)
                remaining -= UInt64(chunk.count)
            }
            guard remaining == 0 else {
                throw VaultArchiveError.exportFailed("读取密文失败：\(file.name)")
            }
            let progress = totalFiles == 0 ? 1.0 : Double(index + 1) / Double(totalFiles)
            progressHandler?(progress, "正在导出文件 (\(index + 1)/\(totalFiles))...")
        }
        try handle.synchronize()
        success = true
        progressHandler?(1.0, "导出完成")
    }

    private static func parseHeader(at url: URL) throws -> ArchiveHeader {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize >= 8 + 4 + 4 + 8 + 4 else { throw VaultArchiveError.fileCorrupted }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        let magic = handle.readData(ofLength: 8)
        guard magic.count == 8, [UInt8](magic) == AppConstants.hpvaultMagic else {
            throw VaultArchiveError.invalidFormat
        }

        let versionData = handle.readData(ofLength: 4)
        guard versionData.count == 4 else { throw VaultArchiveError.fileCorrupted }
        let version = EncryptionManager.readUInt32LE(versionData, at: 0)
        guard version == AppConstants.hpvaultLegacyVersion ||
                version == AppConstants.hpvaultLegacyVersion2 ||
                version == AppConstants.hpvaultVersion else {
            throw VaultArchiveError.unsupportedVersion
        }

        if version == AppConstants.hpvaultVersion {
            let keyLenData = handle.readData(ofLength: 4)
            guard keyLenData.count == 4 else { throw VaultArchiveError.fileCorrupted }
            let keyLen = EncryptionManager.readUInt32LE(keyLenData, at: 0)
            guard keyLen > 0, keyLen <= 4096 else { throw VaultArchiveError.fileCorrupted }
            var offset = handle.offsetInFile
            guard UInt64(keyLen) <= fileSize - offset else { throw VaultArchiveError.fileCorrupted }
            let keyBlob = handle.readData(ofLength: Int(keyLen))
            guard keyBlob.count == Int(keyLen) else { throw VaultArchiveError.fileCorrupted }

            let metaLenData = handle.readData(ofLength: 8)
            guard metaLenData.count == 8 else { throw VaultArchiveError.fileCorrupted }
            let metaLen = EncryptionManager.readUInt64LE(metaLenData, at: 0)
            guard metaLen > 0, metaLen <= AppConstants.archiveExtractionMaxBytes else {
                throw VaultArchiveError.fileCorrupted
            }
            offset = handle.offsetInFile
            guard offset <= fileSize, metaLen <= fileSize - offset else { throw VaultArchiveError.fileCorrupted }
            let metadata = handle.readData(ofLength: Int(metaLen))
            guard metadata.count == Int(metaLen) else { throw VaultArchiveError.fileCorrupted }

            let fileCountData = handle.readData(ofLength: 4)
            guard fileCountData.count == 4 else { throw VaultArchiveError.fileCorrupted }
            let fileCount = EncryptionManager.readUInt32LE(fileCountData, at: 0)
            let headerEnd = handle.offsetInFile
            let remaining = headerEnd <= fileSize ? fileSize - headerEnd : 0
            guard UInt64(fileCount) <= remaining / 12, fileCount <= 1_000_000 else {
                throw VaultArchiveError.fileCorrupted
            }
            return ArchiveHeader(version: version, salt: nil, keyBlob: keyBlob,
                                 encryptedMetadata: metadata, fileCount: fileCount, headerEndOffset: headerEnd)
        }

        let saltLenData = handle.readData(ofLength: 4)
        guard saltLenData.count == 4 else { throw VaultArchiveError.fileCorrupted }
        let saltLen = EncryptionManager.readUInt32LE(saltLenData, at: 0)
        guard saltLen >= 16, saltLen <= AppConstants.archiveSaltMaxBytes else {
            throw VaultArchiveError.fileCorrupted
        }
        var offset = handle.offsetInFile
        guard UInt64(saltLen) <= fileSize - offset else { throw VaultArchiveError.fileCorrupted }
        let salt = handle.readData(ofLength: Int(saltLen))
        guard salt.count == Int(saltLen) else { throw VaultArchiveError.fileCorrupted }

        let metaLenData = handle.readData(ofLength: 8)
        guard metaLenData.count == 8 else { throw VaultArchiveError.fileCorrupted }
        let metaLen = EncryptionManager.readUInt64LE(metaLenData, at: 0)
        guard metaLen > 0, metaLen <= AppConstants.archiveExtractionMaxBytes else {
            throw VaultArchiveError.fileCorrupted
        }
        offset = handle.offsetInFile
        guard offset <= fileSize, metaLen <= fileSize - offset else { throw VaultArchiveError.fileCorrupted }
        let metadata = handle.readData(ofLength: Int(metaLen))
        guard metadata.count == Int(metaLen) else { throw VaultArchiveError.fileCorrupted }

        let fileCountData = handle.readData(ofLength: 4)
        guard fileCountData.count == 4 else { throw VaultArchiveError.fileCorrupted }
        let fileCount = EncryptionManager.readUInt32LE(fileCountData, at: 0)
        let headerEnd = handle.offsetInFile
        let remaining = headerEnd <= fileSize ? fileSize - headerEnd : 0
        guard UInt64(fileCount) <= remaining / 12, fileCount <= 1_000_000 else {
            throw VaultArchiveError.fileCorrupted
        }
        return ArchiveHeader(version: version, salt: salt, keyBlob: nil,
                             encryptedMetadata: metadata, fileCount: fileCount, headerEndOffset: headerEnd)
    }

    private static func buildFileIndex(handle: FileHandle, fileSize: UInt64,
                                       header: ArchiveHeader) throws -> [ArchiveFileEntry] {
        handle.seek(toFileOffset: header.headerEndOffset)
        var fileIndex: [ArchiveFileEntry] = []
        var seenNames = Set<String>()
        for _ in 0..<header.fileCount {
            let nameLenData = handle.readData(ofLength: 4)
            guard nameLenData.count == 4 else { throw VaultArchiveError.fileCorrupted }
            let nameLen = EncryptionManager.readUInt32LE(nameLenData, at: 0)
            guard nameLen > 0, nameLen <= 255 else { throw VaultArchiveError.fileCorrupted }
            let nameData = handle.readData(ofLength: Int(nameLen))
            guard nameData.count == Int(nameLen),
                  let name = String(data: nameData, encoding: .utf8),
                  ArchivePathSafety.isSafeArchiveEntryName(name) else {
                throw VaultArchiveError.fileCorrupted
            }
            guard seenNames.insert(name).inserted else { throw VaultArchiveError.fileCorrupted }

            let dataLenData = handle.readData(ofLength: 8)
            guard dataLenData.count == 8 else { throw VaultArchiveError.fileCorrupted }
            let dataLen = EncryptionManager.readUInt64LE(dataLenData, at: 0)
            let dataOffset = handle.offsetInFile
            guard dataOffset <= fileSize, dataLen <= fileSize - dataOffset else {
                throw VaultArchiveError.fileCorrupted
            }
            fileIndex.append(ArchiveFileEntry(name: name, offset: dataOffset, length: dataLen))
            handle.seek(toFileOffset: dataOffset + dataLen)
        }
        return fileIndex
    }

    static func openReadOnly(at url: URL, password: String) throws -> ArchiveOpenResult {
        let header = try parseHeader(at: url)
        let encManager = EncryptionManager.shared

        let key: SymmetricKey
        let vaultID: String?
        let metadataJSON: Data

        if header.version == AppConstants.hpvaultVersion {
            guard let keyBlob = header.keyBlob else { throw VaultArchiveError.fileCorrupted }
            let envelope: VaultKeyEnvelope
            do {
                envelope = try VaultKeyEnvelope.decode(keyBlob)
            } catch {
                throw VaultArchiveError.fileCorrupted
            }
            do {
                key = try envelope.unwrapVMK(password: password)
            } catch {
                throw VaultArchiveError.passwordIncorrect
            }
            vaultID = envelope.vaultID
            do {
                let result = try EncryptionManager.decryptMetadataV3(header.encryptedMetadata,
                                                                      vmk: key, vaultID: envelope.vaultID)
                metadataJSON = result.jsonData
            } catch {
                throw VaultArchiveError.passwordIncorrect
            }
        } else {
            guard let salt = header.salt else { throw VaultArchiveError.fileCorrupted }
            let legacyKey: SymmetricKey
            if header.version == AppConstants.hpvaultLegacyVersion2 {
                do { legacyKey = try encManager.deriveKey(from: password, salt: salt) } catch {
                    throw VaultArchiveError.fileCorrupted
                }
            } else {
                legacyKey = encManager.deriveLegacyKey(from: password, salt: salt)
            }
            key = legacyKey
            vaultID = nil
            do {
                let envelope = try encManager.decryptMetadata(header.encryptedMetadata, using: legacyKey)
                metadataJSON = envelope.jsonData
            } catch {
                throw VaultArchiveError.passwordIncorrect
            }
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let metadata: VaultMetadata
        do {
            metadata = try decoder.decode(VaultMetadata.self, from: metadataJSON)
            try ArchivePathSafety.validate(metadata: metadata)
            if vaultID != nil {
                guard let manifest = metadata.fileManifest else {
                    throw VaultArchiveError.fileCorrupted
                }
                guard Set(manifest.keys) == Set(metadata.allEncryptedFileNames()) else {
                    throw VaultArchiveError.fileCorrupted
                }
            }
        } catch let error as VaultArchiveError {
            throw error
        } catch {
            throw VaultArchiveError.fileCorrupted
        }

        let handle = try FileHandle(forReadingFrom: url)
        do {
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
            let fileIndex = try buildFileIndex(handle: handle, fileSize: fileSize, header: header)
            return ArchiveOpenResult(version: header.version, metadata: metadata, key: key,
                                     vaultID: vaultID, fileHandle: handle, fileIndex: fileIndex)
        } catch {
            try? handle.close()
            throw error
        }
    }

    private static func extractFile(from handle: FileHandle, entry: ArchiveFileEntry,
                                    key: SymmetricKey, vaultID: String?,
                                    expectedSHA256: String?, to destinationURL: URL) throws {
        let fileID = entry.name.hasSuffix(".enc") ? String(entry.name.dropLast(4)) : entry.name
        guard ArchivePathSafety.isSafeEncryptedID(fileID) else {
            throw VaultArchiveError.fileCorrupted
        }
        if let vaultID = vaultID {
            guard let expected = expectedSHA256 else {
                throw VaultArchiveError.fileCorrupted
            }
            try EncryptionManager.decryptV3Stream(
                from: handle, offset: entry.offset, length: entry.length, to: destinationURL,
                vmk: key, vaultID: vaultID, fileID: fileID, expectedSHA256: expected)
        } else {
            try EncryptionManager.shared.decryptStream(
                from: handle, offset: entry.offset, length: entry.length,
                to: destinationURL, key: key, fileID: fileID)
        }
    }

    static func extractItems(_ items: [VaultItem], from handle: FileHandle,
                             fileIndex: [ArchiveFileEntry], key: SymmetricKey,
                             vaultID: String? = nil,
                             fileManifest: [String: String]? = nil,
                             to destinationDir: URL,
                             progressHandler: ((Double, String) -> Void)?) throws {
        let base = destinationDir.standardizedFileURL
        let allFiles = collectFiles(from: items)
        let symlinks = collectSymlinks(from: items)
        let total = allFiles.count + symlinks.count
        guard total > 0 else {
            progressHandler?(1.0, "没有可导出的文件")
            return
        }
        var completed = 0
        var extracted = 0
        var skippedNames: [String] = []

        func makeSafeTarget(parentPath: String, name: String, createParent: Bool) throws -> URL {
            guard ArchivePathSafety.isSafeComponent(name) else { throw VaultArchiveError.fileCorrupted }
            var dir = base
            if !parentPath.isEmpty {
                for component in parentPath.split(separator: "/", omittingEmptySubsequences: false) {
                    let part = String(component)
                    guard ArchivePathSafety.isSafeComponent(part) else {
                        throw VaultArchiveError.fileCorrupted
                    }
                    dir.appendPathComponent(part, isDirectory: true)
                }
            }
            let target = dir.appendingPathComponent(name).standardizedFileURL
            let basePrefix = base.path.hasSuffix("/") ? base.path : base.path + "/"
            guard target.path.hasPrefix(basePrefix) else {
                throw VaultArchiveError.fileCorrupted
            }
            if createParent {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            }
            return target
        }

        for (item, parentPath) in allFiles {
            let encName = item.encryptedFileNameWithExtension
            let destFile = try makeSafeTarget(parentPath: parentPath, name: item.name, createParent: true)
            if let entry = fileIndex.first(where: { $0.name == encName }) {
                if FileManager.default.fileExists(atPath: destFile.path) {
                    try? FileManager.default.removeItem(at: destFile)
                }
                try extractFile(from: handle, entry: entry, key: key, vaultID: vaultID,
                                expectedSHA256: fileManifest?[encName], to: destFile)
                extracted += 1
            } else {
                skippedNames.append(item.name)
            }
            completed += 1
            progressHandler?(Double(completed) / Double(total), "正在导出 (\(completed)/\(total))...")
        }

        for (item, parentPath) in symlinks {
            guard let targetPath = item.symlinkTarget else { continue }
            let linkURL = try makeSafeTarget(parentPath: parentPath, name: item.name, createParent: true)
            if FileManager.default.fileExists(atPath: linkURL.path) {
                try? FileManager.default.removeItem(at: linkURL)
            }
            try FileManager.default.createSymbolicLink(atPath: linkURL.path, withDestinationPath: targetPath)
            extracted += 1
            completed += 1
            progressHandler?(Double(completed) / Double(total), "正在恢复链接 (\(completed)/\(total))...")
        }

        if !skippedNames.isEmpty {
            let names = skippedNames.joined(separator: ", ")
            throw VaultArchiveError.exportFailed("以下文件在归档中未找到：\(names)")
        }
    }

    private static func collectFiles(from items: [VaultItem], parentPath: String = "") -> [(item: VaultItem, path: String)] {
        var result: [(VaultItem, String)] = []
        for item in items {
            if item.isDirectory {
                let dirPath = parentPath.isEmpty ? item.name : "\(parentPath)/\(item.name)"
                if let children = item.children {
                    result.append(contentsOf: collectFiles(from: children, parentPath: dirPath))
                }
            } else if item.symlinkTarget == nil {
                result.append((item, parentPath))
            }
        }
        return result
    }

    private static func collectSymlinks(from items: [VaultItem], parentPath: String = "") -> [(item: VaultItem, path: String)] {
        var result: [(VaultItem, String)] = []
        for item in items {
            if item.isDirectory {
                let dirPath = parentPath.isEmpty ? item.name : "\(parentPath)/\(item.name)"
                if let children = item.children {
                    result.append(contentsOf: collectSymlinks(from: children, parentPath: dirPath))
                }
            } else if item.symlinkTarget != nil {
                result.append((item, parentPath))
            }
        }
        return result
    }

    static func mergeArchive(at url: URL, archivePassword: String,
                             progressHandler: ((Double, String) -> Void)?) throws -> MergeResult {
        let vm = VaultManager.shared
        let em = EncryptionManager.shared

        let sessionIsV3 = vm.vaultFormat == .v3 && em.isV3Session
        let archive = try openReadOnly(at: url, password: archivePassword)
        defer { try? archive.fileHandle.close() }
        let archiveIsV3 = archive.vaultID != nil
        guard archiveIsV3 == sessionIsV3 else {
            throw VaultArchiveError.importFailed("不支持跨格式合并（v3 与旧版归档请先解出文件后再导入）")
        }

        guard var currentMetadata = vm.metadata else {
            throw VaultArchiveError.importFailed("当前文件空间元数据不可用")
        }
        if sessionIsV3 {
            guard currentMetadata.fileManifest != nil else {
                throw VaultArchiveError.importFailed("当前文件空间缺少密文清单")
            }
        }

        let sessionVMK: SymmetricKey? = sessionIsV3 ? try em.currentV3VMK() : nil
        let sessionVaultID: String? = sessionIsV3 ? try em.currentV3VaultID() : nil
        let sessionLegacyKey: SymmetricKey? = sessionIsV3 ? nil : try em.currentSessionKey()

        let allEntries = collectAllEntries(from: archive.metadata.rootItems)
        let total = allEntries.count
        var imported = 0
        var skipped = 0

        progressHandler?(0.0, "正在准备合并...")
        recreateDirectories(from: archive.metadata.rootItems, into: &currentMetadata, parentID: nil)

        for (index, (item, parentPath)) in allEntries.enumerated() {
            defer {
                progressHandler?(Double(index + 1) / Double(max(total, 1)), "正在合并 (\(index + 1)/\(total))...")
            }

            if let target = item.symlinkTarget {
                let targetParentID = resolveParentID(parentPath: parentPath, in: currentMetadata)
                let link = VaultItem(name: uniqueName(item.name, in: currentMetadata, parentID: targetParentID),
                                     isDirectory: false, fileSize: 0, fileExtension: "", symlinkTarget: target)
                currentMetadata.addItem(link, to: targetParentID)
                imported += 1
                continue
            }

            let encName = item.encryptedFileNameWithExtension
            guard ArchivePathSafety.isSafeArchiveEntryName(encName),
                  let entry = archive.fileIndex.first(where: { $0.name == encName }) else {
                skipped += 1
                continue
            }

            let newEncName = UUID().uuidString
            let destURL = AppConstants.encryptedVaultURL.appendingPathComponent("\(newEncName).enc")
            let targetParentID = resolveParentID(parentPath: parentPath, in: currentMetadata)
            let finalName = uniqueName(item.name, in: currentMetadata, parentID: targetParentID)
            let newItem = VaultItem(name: finalName, isDirectory: false,
                                    fileSize: item.fileSize, fileExtension: item.fileExtension)
            newItem.encryptedFileName = newEncName
            let sourceFileID = String(encName.dropLast(4))

            if sessionIsV3 {
                guard let sourceVMK = archive.key as SymmetricKey?,
                      let sourceVaultID = archive.vaultID,
                      let destVMK = sessionVMK,
                      let destVaultID = sessionVaultID,
                      let archiveManifest = archive.metadata.fileManifest,
                      let expectedArchiveDigest = archiveManifest[encName] else {
                    skipped += 1
                    continue
                }
                do {
                    let digest = try EncryptionManager.transcodeV3Stream(
                        from: archive.fileHandle, offset: entry.offset, length: entry.length,
                        sourceVMK: sourceVMK, sourceVaultID: sourceVaultID, sourceFileID: sourceFileID,
                        expectedSourceSHA256: expectedArchiveDigest,
                        to: destURL, destVMK: destVMK, destVaultID: destVaultID, destFileID: newEncName)
                    currentMetadata.addItem(newItem, to: targetParentID)
                    if currentMetadata.fileManifest == nil { currentMetadata.fileManifest = [:] }
                    currentMetadata.fileManifest?["\(newEncName).enc"] = digest
                    imported += 1
                } catch {
                    try? FileManager.default.removeItem(at: destURL)
                    skipped += 1
                }
            } else {
                guard let legacyDestKey = sessionLegacyKey else { skipped += 1; continue }
                do {
                    try em.reencryptStream(from: archive.fileHandle, offset: entry.offset, length: entry.length,
                                           to: destURL, decryptKey: archive.key, encryptKey: legacyDestKey,
                                           sourceFileID: sourceFileID, destinationFileID: newEncName)
                    currentMetadata.addItem(newItem, to: targetParentID)
                    imported += 1
                } catch {
                    try? FileManager.default.removeItem(at: destURL)
                    skipped += 1
                }
            }
        }

        vm.metadata = currentMetadata
        try vm.saveMetadata()
        progressHandler?(1.0, "合并完成")
        return MergeResult(importedCount: imported, skippedCount: skipped)
    }

    private static func collectAllEntries(from items: [VaultItem], parentPath: String = "") -> [(item: VaultItem, path: String)] {
        var result: [(VaultItem, String)] = []
        for item in items {
            if item.isDirectory {
                let dirPath = parentPath.isEmpty ? item.name : "\(parentPath)/\(item.name)"
                if let children = item.children {
                    result.append(contentsOf: collectAllEntries(from: children, parentPath: dirPath))
                }
            } else {
                result.append((item, parentPath))
            }
        }
        return result
    }

    private static func recreateDirectories(from items: [VaultItem],
                                            into metadata: inout VaultMetadata,
                                            parentID: UUID?) {
        for item in items where item.isDirectory {
            let existingItems = metadata.items(in: parentID)
            if let existing = existingItems.first(where: { $0.isDirectory && $0.name == item.name }) {
                if let children = item.children {
                    recreateDirectories(from: children, into: &metadata, parentID: existing.id)
                }
            } else {
                let newFolder = VaultItem(name: item.name, isDirectory: true, fileSize: 0, fileExtension: "")
                metadata.addItem(newFolder, to: parentID)
                if let children = item.children {
                    recreateDirectories(from: children, into: &metadata, parentID: newFolder.id)
                }
            }
        }
    }

    private static func resolveParentID(parentPath: String, in metadata: VaultMetadata) -> UUID? {
        guard !parentPath.isEmpty else { return nil }
        let components = parentPath.split(separator: "/").map(String.init)
        var currentParentID: UUID? = nil
        for component in components {
            let items = metadata.items(in: currentParentID)
            if let folder = items.first(where: { $0.isDirectory && $0.name == component }) {
                currentParentID = folder.id
            } else {
                return currentParentID
            }
        }
        return currentParentID
    }

    private static func uniqueName(_ name: String, in metadata: VaultMetadata, parentID: UUID?) -> String {
        let siblings = metadata.items(in: parentID)
        let existingNames = Set(siblings.map { $0.name })
        if !existingNames.contains(name) { return name }

        let nsName = (name as NSString)
        let ext = nsName.pathExtension
        let baseName = nsName.deletingPathExtension

        var counter = 1
        while true {
            let candidate = ext.isEmpty ? "\(baseName)(\(counter))" : "\(baseName)(\(counter)).\(ext)"
            if !existingNames.contains(candidate) { return candidate }
            counter += 1
        }
    }
}
