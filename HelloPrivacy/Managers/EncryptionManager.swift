import Foundation
import CryptoKit
import CommonCrypto

struct MetadataEnvelope {
    let jsonData: Data
    let generation: UInt64
    let isVersion2Format: Bool
}

final class EncryptionManager {
    static let shared = EncryptionManager()

    static let fileMagic = Data([0x48, 0x50, 0x46, 0x32])       // "HPF2"
    static let metadataMagic = Data([0x48, 0x50, 0x4D, 0x32])   // "HPM2"
    static let pbkdf2Iterations: UInt32 = 600_000
    static let legacyInfo = "HelloPrivacy-AES256"
    static let maxChunkBytes = 64 * 1024 * 1024
    static let maxCombinedChunkBytes = maxChunkBytes + 28

    private var symmetricKey: SymmetricKey?

    private var v3VMK: SymmetricKey?
    private var v3VaultID: String?

    private init() {}

    static func pbkdf2SHA256(password: String, salt: Data, iterations: UInt32 = pbkdf2Iterations, keyByteCount: Int = 32) -> Data? {
        guard iterations > 0, keyByteCount > 0, !salt.isEmpty else { return nil }
        var pwBytes = Array(password.utf8)
        var derived = [UInt8](repeating: 0, count: keyByteCount)
        let status: Int32 = derived.withUnsafeMutableBytes { derivedPtr in
            salt.withUnsafeBytes { saltPtr in
                pwBytes.withUnsafeBytes { pwPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.bindMemory(to: Int8.self).baseAddress,
                        pwBytes.count,
                        saltPtr.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        derivedPtr.bindMemory(to: UInt8.self).baseAddress,
                        keyByteCount
                    )
                }
            }
        }
        SecureBytes.wipe(&pwBytes)
        guard status == Int32(kCCSuccess) else {
            SecureBytes.wipe(&derived)
            return nil
        }
        let result = Data(derived)
        SecureBytes.wipe(&derived)
        return result
    }

    static func deriveMasterKey(from password: String, salt: Data) -> SymmetricKey? {
        guard let derived = pbkdf2SHA256(password: password, salt: salt, iterations: pbkdf2Iterations, keyByteCount: 32) else {
            return nil
        }
        return SymmetricKey(data: derived)
    }

    func deriveKey(from password: String, salt: Data) throws -> SymmetricKey {
        guard let master = Self.deriveMasterKey(from: password, salt: salt) else {
            throw EncryptionError.keyDerivationFailed
        }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            salt: salt,
            info: Data("HelloPrivacy-Encryption-v2".utf8),
            outputByteCount: 32
        )
    }

    func deriveVerifier(from password: String, salt: Data) throws -> Data {
        guard let master = Self.deriveMasterKey(from: password, salt: salt) else {
            throw EncryptionError.keyDerivationFailed
        }
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            salt: salt,
            info: Data("HelloPrivacy-Verifier-v2".utf8),
            outputByteCount: 32
        )
        return key.withUnsafeBytes { Data($0) }
    }

    func deriveLegacyKey(from password: String, salt: Data) -> SymmetricKey {
        let inputKey = SymmetricKey(data: SHA256.hash(data: Data(password.utf8)))
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            salt: salt,
            info: Data(Self.legacyInfo.utf8),
            outputByteCount: 32
        )
    }

    func setSessionKey(_ key: SymmetricKey) {
        symmetricKey = key
        v3VMK = nil
        v3VaultID = nil
    }

    func setV3Session(vmk: SymmetricKey, vaultID: String) {
        symmetricKey = nil
        v3VMK = vmk
        v3VaultID = vaultID
    }

    func clearSessionKey() {
        symmetricKey = nil
        v3VMK = nil
        v3VaultID = nil
    }

    func hasActiveKey() -> Bool {
        symmetricKey != nil || v3VMK != nil
    }

    var isV3Session: Bool { v3VMK != nil && v3VaultID != nil }

    func currentV3VMK() throws -> SymmetricKey {
        guard let key = v3VMK else { throw EncryptionError.noActiveKey }
        return key
    }

    func currentV3VaultID() throws -> String {
        guard let id = v3VaultID else { throw EncryptionError.noActiveKey }
        return id
    }

    private func requireSessionKey() throws -> SymmetricKey {
        guard let key = symmetricKey else { throw EncryptionError.noActiveKey }
        return key
    }

    func currentSessionKey() throws -> SymmetricKey {
        try requireSessionKey()
    }

    func encryptData(_ data: Data, using key: SymmetricKey, aad: Data? = nil) throws -> Data {
        let sealedBox = try AES.GCM.seal(data, using: key, authenticating: aad ?? Data())
        guard let combined = sealedBox.combined else {
            throw EncryptionError.encryptionFailed("无法组装加密数据")
        }
        return combined
    }

    func decryptData(_ encryptedData: Data, using key: SymmetricKey, aad: Data? = nil) throws -> Data {
        let sealedBox = try AES.GCM.SealedBox(combined: encryptedData)
        return try AES.GCM.open(sealedBox, using: key, authenticating: aad ?? Data())
    }

    func encryptData(_ data: Data) throws -> Data {
        let key = try requireSessionKey()
        return try encryptData(data, using: key)
    }

    func decryptData(_ encryptedData: Data) throws -> Data {
        let key = try requireSessionKey()
        return try decryptData(encryptedData, using: key)
    }

    static func metadataAAD(generation: UInt64) -> Data {
        Data("HelloPrivacy-Metadata-v2|\(generation)".utf8)
    }

    func encryptMetadata(_ jsonData: Data, generation: UInt64, using key: SymmetricKey? = nil) throws -> Data {
        let encryptionKey = try key ?? requireSessionKey()
        let sealed = try AES.GCM.seal(jsonData, using: encryptionKey, authenticating: Self.metadataAAD(generation: generation))
        guard let combined = sealed.combined else {
            throw EncryptionError.encryptionFailed("无法组装元数据密文")
        }
        var output = Data()
        output.append(Self.metadataMagic)
        output.append(Self.le64(generation))
        output.append(combined)
        return output
    }

    func encryptMetadata(_ jsonData: Data, generation: UInt64) throws -> Data {
        try encryptMetadata(jsonData, generation: generation, using: symmetricKey)
    }

    func decryptMetadata(_ encryptedData: Data, using key: SymmetricKey) throws -> MetadataEnvelope {
        if encryptedData.count >= 12, encryptedData.prefix(4) == Self.metadataMagic {
            let generation = Self.readUInt64LE(encryptedData, at: 4)
            let sealedData = encryptedData.subdata(in: 12..<encryptedData.count)
            let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
            let json = try AES.GCM.open(sealedBox, using: key, authenticating: Self.metadataAAD(generation: generation))
            return MetadataEnvelope(jsonData: json, generation: generation, isVersion2Format: true)
        }
        let sealedBox = try AES.GCM.SealedBox(combined: encryptedData)
        let json = try AES.GCM.open(sealedBox, using: key)
        return MetadataEnvelope(jsonData: json, generation: 0, isVersion2Format: false)
    }

    func decryptMetadata(_ encryptedData: Data) throws -> MetadataEnvelope {
        let key = try requireSessionKey()
        return try decryptMetadata(encryptedData, using: key)
    }

    static func fileAAD(fileID: String, chunkIndex: Int, chunkCount: Int) -> Data {
        Data("HPF2|\(fileID)|\(chunkIndex)|\(chunkCount)".utf8)
    }

    static func le32(_ value: UInt32) -> Data {
        var v = value.littleEndian
        return Data(bytes: &v, count: 4)
    }

    static func le64(_ value: UInt64) -> Data {
        var v = value.littleEndian
        return Data(bytes: &v, count: 8)
    }

    static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { return 0 }
        let b0 = UInt32(data[offset])
        let b1 = UInt32(data[offset + 1]) << 8
        let b2 = UInt32(data[offset + 2]) << 16
        let b3 = UInt32(data[offset + 3]) << 24
        return b0 | b1 | b2 | b3
    }

    static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { return 0 }
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(data[offset + i]) << UInt64(8 * i)
        }
        return value
    }

    private final class BoundedReader {
        private let handle: FileHandle
        private var remaining: UInt64
        let totalLength: UInt64
        private var hasher: SHA256?

        init(handle: FileHandle, offset: UInt64, length: UInt64, hashing: Bool = false) throws {
            guard offset <= UInt64(Int64.max), length <= UInt64(Int64.max) - offset else {
                throw EncryptionError.decryptionFailed("偏移或长度无效")
            }
            self.handle = handle
            self.remaining = length
            self.totalLength = length
            self.hasher = hashing ? SHA256() : nil
            handle.seek(toFileOffset: offset)
        }

        var remainingBytes: UInt64 { remaining }

        func readExact(_ count: Int) throws -> Data {
            guard count >= 0, UInt64(count) <= remaining else {
                throw EncryptionError.decryptionFailed("加密数据不完整")
            }
            if count == 0 { return Data() }
            let data = handle.readData(ofLength: count)
            guard data.count == count else {
                throw EncryptionError.decryptionFailed("读取加密数据失败")
            }
            hasher?.update(data: data)
            remaining -= UInt64(count)
            return data
        }

        func finalizeHashHex() -> String? {
            guard let h = hasher else { return nil }
            hasher = nil
            let digest = h.finalize()
            return digest.map { String(format: "%02x", $0) }.joined()
        }

        func readAll() throws -> Data {
            guard remaining <= UInt64(Int.max) else {
                throw EncryptionError.decryptionFailed("数据块过大")
            }
            let count = Int(remaining)
            return try readExact(count)
        }
    }

    private static func readFileHeader(reader: BoundedReader) throws -> (chunkCount: UInt32, isV2: Bool) {
        let first = try reader.readExact(4)
        if first == fileMagic {
            let countData = try reader.readExact(4)
            let count = readUInt32LE(countData, at: 0)
            guard count >= 1 else { throw EncryptionError.decryptionFailed("分块数量无效") }
            return (count, true)
        } else {
            let count = readUInt32LE(first, at: 0)
            guard count >= 1 else { throw EncryptionError.decryptionFailed("分块数量无效") }
            return (count, false)
        }
    }

    private static func validateChunkLayout(chunkCount: UInt32, isV2: Bool, remainingBytes: UInt64) throws -> Bool {
        let minEntry = UInt64(4 + 28)
        if chunkCount == 1 {
            guard remainingBytes <= UInt64(maxCombinedChunkBytes) else {
                throw EncryptionError.decryptionFailed("单块密文超过允许大小")
            }
            return true
        }
        guard UInt64(chunkCount) <= remainingBytes / minEntry + 1 else {
            throw EncryptionError.decryptionFailed("分块数量与文件大小不符")
        }
        guard chunkCount <= 10_000_000 else {
            throw EncryptionError.decryptionFailed("分块数量超过上限")
        }
        _ = isV2
        return false
    }

    func encryptFile(at sourceURL: URL, to destinationURL: URL, fileID: String,
                     progressHandler: ((Double) -> Void)? = nil) throws {
        let key = try requireSessionKey()
        let chunkSize = min(max(1, AppConstants.encryptionChunkSize), Self.maxChunkBytes)
        let threshold = min(max(chunkSize, AppConstants.largeFileThreshold), Self.maxChunkBytes)

        let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let singleChunk = fileSize <= UInt64(threshold)
        let chunkCountU64: UInt64 = singleChunk ? 1 : (fileSize + UInt64(chunkSize) - 1) / UInt64(chunkSize)
        guard chunkCountU64 >= 1, chunkCountU64 <= UInt64(UInt32.max) else {
            throw EncryptionError.encryptionFailed("文件过大，超过分块上限")
        }
        let chunkCount = Int(chunkCountU64)

        let fm = FileManager.default
        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw EncryptionError.encryptionFailed("无法创建目标文件")
        }

        guard let inputHandle = try? FileHandle(forReadingFrom: sourceURL),
              let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.encryptionFailed("无法打开文件进行加密")
        }

        var succeeded = false
        defer {
            try? inputHandle.close()
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        try outputHandle.write(contentsOf: Self.fileMagic)
        try outputHandle.write(contentsOf: Self.le32(UInt32(chunkCount)))

        for index in 0..<chunkCount {
            try autoreleasepool {
                let expected: Int
                if singleChunk {
                    expected = Int(min(UInt64(Int.max), fileSize))
                } else if index == chunkCount - 1 {
                    let processed = UInt64(index) * UInt64(chunkSize)
                    expected = Int(min(UInt64(chunkSize), max(0, fileSize > processed ? fileSize - processed : 0)))
                } else {
                    expected = chunkSize
                }
                let chunk: Data
                if expected == 0 {
                    chunk = Data()
                } else {
                    let data = inputHandle.readData(ofLength: expected)
                    guard data.count == expected else {
                        throw EncryptionError.encryptionFailed("读取源文件失败")
                    }
                    chunk = data
                }
                let aad = Self.fileAAD(fileID: fileID, chunkIndex: index, chunkCount: chunkCount)
                let sealed = try AES.GCM.seal(chunk, using: key, authenticating: aad)
                guard let combined = sealed.combined else {
                    throw EncryptionError.encryptionFailed("分块加密失败")
                }
                if singleChunk {
                    try outputHandle.write(contentsOf: combined)
                } else {
                    try outputHandle.write(contentsOf: Self.le32(UInt32(combined.count)))
                    try outputHandle.write(contentsOf: combined)
                }
                progressHandler?(Double(index + 1) / Double(chunkCount))
            }
        }

        try outputHandle.synchronize()
        succeeded = true
    }

    func decryptFile(at sourceURL: URL, to destinationURL: URL, fileID: String,
                     progressHandler: ((Double) -> Void)? = nil) throws {
        let key = try requireSessionKey()
        try decryptFile(at: sourceURL, to: destinationURL, fileID: fileID, key: key, progressHandler: progressHandler)
    }

    func decryptFile(at sourceURL: URL, to destinationURL: URL, fileID: String, key: SymmetricKey,
                     progressHandler: ((Double) -> Void)? = nil) throws {
        let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize >= 4 else { throw EncryptionError.decryptionFailed("加密文件格式错误") }

        let fm = FileManager.default
        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        let parent = destinationURL.deletingLastPathComponent()
        try? fm.createDirectory(at: parent, withIntermediateDirectories: true)

        guard let inputHandle = try? FileHandle(forReadingFrom: sourceURL) else {
            throw EncryptionError.decryptionFailed("无法打开加密文件")
        }
        try writeDecryptedStream(reader: try BoundedReader(handle: inputHandle, offset: 0, length: fileSize),
                                 key: key, fileID: fileID, destinationURL: destinationURL,
                                 progressHandler: progressHandler)
        try? inputHandle.close()
    }

    func decryptStream(from handle: FileHandle, offset: UInt64, length: UInt64,
                       to destinationURL: URL, key: SymmetricKey, fileID: String,
                       progressHandler: ((Double) -> Void)? = nil) throws {
        let reader = try BoundedReader(handle: handle, offset: offset, length: length)
        try writeDecryptedStream(reader: reader, key: key, fileID: fileID,
                                 destinationURL: destinationURL, progressHandler: progressHandler)
    }

    private func writeDecryptedStream(reader: BoundedReader, key: SymmetricKey, fileID: String,
                                      destinationURL: URL, progressHandler: ((Double) -> Void)?) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: destinationURL.path) {
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw EncryptionError.decryptionFailed("无法创建输出文件")
        }
        guard let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.decryptionFailed("无法写入输出文件")
        }
        var succeeded = false
        defer {
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        let header = try Self.readFileHeader(reader: reader)
        let singleChunk = try Self.validateChunkLayout(
            chunkCount: header.chunkCount, isV2: header.isV2,
            remainingBytes: reader.remainingBytes
        )

        if singleChunk {
            let sealedData = try reader.readAll()
            let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
            let aad = header.isV2 ? Self.fileAAD(fileID: fileID, chunkIndex: 0, chunkCount: 1) : Data()
            let plain = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
            try outputHandle.write(contentsOf: plain)
            progressHandler?(1.0)
        } else {
            let maxChunkLen = UInt32(Self.maxCombinedChunkBytes)
            for index in 0..<Int(header.chunkCount) {
                try autoreleasepool {
                    let lenData = try reader.readExact(4)
                    let chunkLen = Self.readUInt32LE(lenData, at: 0)
                    guard chunkLen >= 28, chunkLen <= maxChunkLen else {
                        throw EncryptionError.decryptionFailed("分块长度无效")
                    }
                    let sealedData = try reader.readExact(Int(chunkLen))
                    let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
                    let aad = header.isV2
                        ? Self.fileAAD(fileID: fileID, chunkIndex: index, chunkCount: Int(header.chunkCount))
                        : Data()
                    let plain = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
                    try outputHandle.write(contentsOf: plain)
                    progressHandler?(Double(index + 1) / Double(header.chunkCount))
                }
            }
            guard reader.remainingBytes == 0 else {
                throw EncryptionError.decryptionFailed("加密文件尾部存在未识别数据")
            }
        }

        try outputHandle.synchronize()
        succeeded = true
    }

    func reencryptFile(at sourceURL: URL, to destinationURL: URL, fileID: String,
                       decryptKey: SymmetricKey, encryptKey: SymmetricKey) throws {
        let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize >= 4 else { throw EncryptionError.decryptionFailed("加密文件格式错误") }
        guard let inputHandle = try? FileHandle(forReadingFrom: sourceURL) else {
            throw EncryptionError.decryptionFailed("无法打开源文件")
        }
        defer { try? inputHandle.close() }
        let reader = try BoundedReader(handle: inputHandle, offset: 0, length: fileSize)
        try reencryptStream(reader: reader, to: destinationURL,
                            decryptKey: decryptKey, encryptKey: encryptKey,
                            sourceFileID: fileID, destinationFileID: fileID)
    }

    func reencryptStream(from handle: FileHandle, offset: UInt64, length: UInt64,
                         to destinationURL: URL, decryptKey: SymmetricKey, encryptKey: SymmetricKey,
                         sourceFileID: String, destinationFileID: String) throws {
        let reader = try BoundedReader(handle: handle, offset: offset, length: length)
        try reencryptStream(reader: reader, to: destinationURL,
                            decryptKey: decryptKey, encryptKey: encryptKey,
                            sourceFileID: sourceFileID, destinationFileID: destinationFileID)
    }

    private func reencryptStream(reader: BoundedReader, to destinationURL: URL,
                                 decryptKey: SymmetricKey, encryptKey: SymmetricKey,
                                 sourceFileID: String, destinationFileID: String) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        let parent = destinationURL.deletingLastPathComponent()
        try? fm.createDirectory(at: parent, withIntermediateDirectories: true)
        guard fm.createFile(atPath: destinationURL.path, contents: nil),
              let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.encryptionFailed("无法创建重加密目标文件")
        }
        var succeeded = false
        defer {
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        let header = try Self.readFileHeader(reader: reader)
        let singleChunk = try Self.validateChunkLayout(
            chunkCount: header.chunkCount, isV2: header.isV2,
            remainingBytes: reader.remainingBytes
        )

        try outputHandle.write(contentsOf: Self.fileMagic)
        try outputHandle.write(contentsOf: Self.le32(header.chunkCount))

        if singleChunk {
            let sealedData = try reader.readAll()
            let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
            let srcAAD = header.isV2 ? Self.fileAAD(fileID: sourceFileID, chunkIndex: 0, chunkCount: 1) : Data()
            let plain = try AES.GCM.open(sealedBox, using: decryptKey, authenticating: srcAAD)
            let dstAAD = Self.fileAAD(fileID: destinationFileID, chunkIndex: 0, chunkCount: 1)
            let newSealed = try AES.GCM.seal(plain, using: encryptKey, authenticating: dstAAD)
            guard let combined = newSealed.combined else {
                throw EncryptionError.encryptionFailed("重加密失败")
            }
            try outputHandle.write(contentsOf: combined)
        } else {
            let maxChunkLen = UInt32(Self.maxCombinedChunkBytes)
            for index in 0..<Int(header.chunkCount) {
                try autoreleasepool {
                    let lenData = try reader.readExact(4)
                    let chunkLen = Self.readUInt32LE(lenData, at: 0)
                    guard chunkLen >= 28, chunkLen <= maxChunkLen else {
                        throw EncryptionError.decryptionFailed("分块长度无效")
                    }
                    let sealedData = try reader.readExact(Int(chunkLen))
                    let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
                    let srcAAD = header.isV2
                        ? Self.fileAAD(fileID: sourceFileID, chunkIndex: index, chunkCount: Int(header.chunkCount))
                        : Data()
                    let plain = try AES.GCM.open(sealedBox, using: decryptKey, authenticating: srcAAD)
                    let dstAAD = Self.fileAAD(fileID: destinationFileID, chunkIndex: index, chunkCount: Int(header.chunkCount))
                    let newSealed = try AES.GCM.seal(plain, using: encryptKey, authenticating: dstAAD)
                    guard let combined = newSealed.combined else {
                        throw EncryptionError.encryptionFailed("分块重加密失败")
                    }
                    try outputHandle.write(contentsOf: Self.le32(UInt32(combined.count)))
                    try outputHandle.write(contentsOf: combined)
                }
            }
            guard reader.remainingBytes == 0 else {
                throw EncryptionError.decryptionFailed("加密文件尾部存在未识别数据")
            }
        }

        try outputHandle.synchronize()
        succeeded = true
    }

    func generateSalt() throws -> Data {
        var salt = Data(count: 32)
        let status: Int32 = salt.withUnsafeMutableBytes { ptr -> Int32 in
            guard let baseAddress = ptr.baseAddress else { return -1 }
            return SecRandomCopyBytes(kSecRandomDefault, 32, baseAddress)
        }
        guard status == errSecSuccess else {
            throw EncryptionError.encryptionFailed("随机数生成失败")
        }
        return salt
    }
}

// HPF3 文件：magic(4) | fileSalt(16) | chunkCount(4) | (len(4) + sealed) * N
// 每个块 AAD 绑定 vaultID/fileID/fileSalt/index/count，换位或截断过不了认证
extension EncryptionManager {
    static let v3FileMagic = Data([0x48, 0x50, 0x46, 0x33])       // "HPF3"
    static let v3MetadataMagic = Data([0x48, 0x50, 0x4D, 0x33])   // "HPM3"
    static let v3FileSaltLength = 16
    static let v3SealedOverhead = 28
    static let v3MaxChunkCount: UInt32 = 10_000_000

    private static func hexDigest(_ digest: SHA256.Digest) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }

    static func v3MetadataAAD(vaultID: String, generation: UInt64) -> Data {
        Data("HelloPrivacy-Metadata-v3|vault=\(vaultID)|generation=\(generation)".utf8)
    }

    static func deriveMetadataKeyV3(vmk: SymmetricKey, vaultID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vmk,
            salt: Data(vaultID.utf8),
            info: Data("HelloPrivacy-MetadataKey-v3".utf8),
            outputByteCount: 32
        )
    }

    static func deriveFileKeyV3(vmk: SymmetricKey, vaultID: String, fileID: String, salt: Data) -> SymmetricKey {
        let info = Data("HelloPrivacy-FileKey-v3|\(vaultID)|\(fileID)".utf8)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vmk,
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }

    static func v3ChunkAAD(vaultID: String, fileID: String, salt: Data, chunkIndex: Int, chunkCount: Int) -> Data {
        Data("HPF3|\(vaultID)|\(fileID)|\(salt.base64EncodedString())|\(chunkIndex)|\(chunkCount)".utf8)
    }

    static func encryptMetadataV3(_ jsonData: Data, vmk: SymmetricKey, vaultID: String, generation: UInt64) throws -> Data {
        let metaKey = deriveMetadataKeyV3(vmk: vmk, vaultID: vaultID)
        let sealed = try AES.GCM.seal(jsonData, using: metaKey,
                                      authenticating: v3MetadataAAD(vaultID: vaultID, generation: generation))
        guard let combined = sealed.combined else {
            throw EncryptionError.encryptionFailed("无法组装元数据密文")
        }
        var output = Data()
        output.append(v3MetadataMagic)
        output.append(le64(generation))
        output.append(combined)
        return output
    }

    static func decryptMetadataV3(_ encryptedData: Data, vmk: SymmetricKey, vaultID: String) throws -> (jsonData: Data, generation: UInt64) {
        guard encryptedData.count >= 4 + 8 + v3SealedOverhead,
              encryptedData.prefix(4) == v3MetadataMagic else {
            throw EncryptionError.integrityCheckFailed("元数据格式无效（需要 v3 HPM3）")
        }
        let generation = readUInt64LE(encryptedData, at: 4)
        let sealedData = encryptedData.subdata(in: 12..<encryptedData.count)
        let metaKey = deriveMetadataKeyV3(vmk: vmk, vaultID: vaultID)
        let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
        do {
            let json = try AES.GCM.open(sealedBox, using: metaKey,
                                        authenticating: v3MetadataAAD(vaultID: vaultID, generation: generation))
            return (json, generation)
        } catch {
            throw EncryptionError.integrityCheckFailed("元数据认证失败（密文、密钥或代次不匹配）")
        }
    }

    func encryptMetadataV3(_ jsonData: Data, generation: UInt64) throws -> Data {
        let vmk = try currentV3VMK()
        let vaultID = try currentV3VaultID()
        return try Self.encryptMetadataV3(jsonData, vmk: vmk, vaultID: vaultID, generation: generation)
    }

    func decryptMetadataV3(_ encryptedData: Data) throws -> (jsonData: Data, generation: UInt64) {
        let vmk = try currentV3VMK()
        let vaultID = try currentV3VaultID()
        return try Self.decryptMetadataV3(encryptedData, vmk: vmk, vaultID: vaultID)
    }

    @discardableResult
    static func encryptV3File(at sourceURL: URL, to destinationURL: URL, vmk: SymmetricKey,
                              vaultID: String, fileID: String,
                              progressHandler: ((Double) -> Void)? = nil) throws -> String {
        let fm = FileManager.default
        let chunkSize = min(max(1, AppConstants.encryptionChunkSize), maxChunkBytes)
        let threshold = min(max(chunkSize, AppConstants.largeFileThreshold), maxChunkBytes)

        let attrs = try fm.attributesOfItem(atPath: sourceURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let singleChunk = fileSize <= UInt64(threshold)
        let chunkCountU64: UInt64 = singleChunk ? 1 : (fileSize + UInt64(chunkSize) - 1) / UInt64(chunkSize)
        guard chunkCountU64 >= 1, chunkCountU64 <= UInt64(v3MaxChunkCount) else {
            throw EncryptionError.encryptionFailed("文件过大，超过分块上限")
        }
        let chunkCount = Int(chunkCountU64)

        let fileSalt = try SecureBytes.random(v3FileSaltLength)
        let fileKey = deriveFileKeyV3(vmk: vmk, vaultID: vaultID, fileID: fileID, salt: fileSalt)

        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw EncryptionError.encryptionFailed("无法创建目标文件")
        }
        guard let inputHandle = try? FileHandle(forReadingFrom: sourceURL),
              let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.encryptionFailed("无法打开文件进行加密")
        }

        var succeeded = false
        defer {
            try? inputHandle.close()
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        var hasher = SHA256()
        func writeCipher(_ data: Data) throws {
            try outputHandle.write(contentsOf: data)
            hasher.update(data: data)
        }

        try writeCipher(v3FileMagic)
        try writeCipher(fileSalt)
        try writeCipher(le32(UInt32(chunkCount)))

        for index in 0..<chunkCount {
            try autoreleasepool {
                let expected: Int
                if singleChunk {
                    expected = Int(min(UInt64(Int.max), fileSize))
                } else if index == chunkCount - 1 {
                    let processed = UInt64(index) * UInt64(chunkSize)
                    expected = Int(min(UInt64(chunkSize), max(0, fileSize > processed ? fileSize - processed : 0)))
                } else {
                    expected = chunkSize
                }
                let chunk: Data
                if expected == 0 {
                    chunk = Data()
                } else {
                    let data = inputHandle.readData(ofLength: expected)
                    guard data.count == expected else {
                        throw EncryptionError.encryptionFailed("读取源文件失败")
                    }
                    chunk = data
                }
                let aad = v3ChunkAAD(vaultID: vaultID, fileID: fileID, salt: fileSalt,
                                     chunkIndex: index, chunkCount: chunkCount)
                let sealed = try AES.GCM.seal(chunk, using: fileKey, authenticating: aad)
                guard let combined = sealed.combined else {
                    throw EncryptionError.encryptionFailed("分块加密失败")
                }
                try writeCipher(le32(UInt32(combined.count)))
                try writeCipher(combined)
                progressHandler?(Double(index + 1) / Double(chunkCount))
            }
        }

        try outputHandle.synchronize()
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
        succeeded = true
        return hexDigest(hasher.finalize())
    }

    func encryptFileV3(at sourceURL: URL, to destinationURL: URL, fileID: String,
                       progressHandler: ((Double) -> Void)? = nil) throws -> String {
        let vmk = try currentV3VMK()
        let vaultID = try currentV3VaultID()
        return try Self.encryptV3File(at: sourceURL, to: destinationURL, vmk: vmk, vaultID: vaultID,
                                      fileID: fileID, progressHandler: progressHandler)
    }

    static func decryptV3Stream(from handle: FileHandle, offset: UInt64, length: UInt64,
                                to destinationURL: URL, vmk: SymmetricKey, vaultID: String,
                                fileID: String, expectedSHA256: String?,
                                progressHandler: ((Double) -> Void)? = nil) throws {
        let fm = FileManager.default
        let reader = try BoundedReader(handle: handle, offset: offset, length: length, hashing: true)
        guard length >= 4 + v3FileSaltLength + 4 else {
            throw EncryptionError.decryptionFailed("加密文件格式错误")
        }

        let magic = try reader.readExact(4)
        guard magic == v3FileMagic else {
            throw EncryptionError.decryptionFailed("不支持的密文格式（需要 v3 HPF3）")
        }
        let fileSalt = try reader.readExact(v3FileSaltLength)
        let countData = try reader.readExact(4)
        let chunkCount = readUInt32LE(countData, at: 0)
        guard chunkCount >= 1, chunkCount <= v3MaxChunkCount else {
            throw EncryptionError.decryptionFailed("分块数量无效")
        }
        let minEntry = UInt64(4 + v3SealedOverhead)
        guard UInt64(chunkCount) <= reader.remainingBytes / minEntry else {
            throw EncryptionError.decryptionFailed("分块数量与文件大小不符")
        }

        let fileKey = deriveFileKeyV3(vmk: vmk, vaultID: vaultID, fileID: fileID, salt: fileSalt)

        if fm.fileExists(atPath: destinationURL.path) {
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw EncryptionError.decryptionFailed("无法创建输出文件")
        }
        guard let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.decryptionFailed("无法写入输出文件")
        }
        var succeeded = false
        defer {
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        let maxChunk = UInt32(maxCombinedChunkBytes)
        for index in 0..<Int(chunkCount) {
            try autoreleasepool {
                let lenData = try reader.readExact(4)
                let chunkLen = readUInt32LE(lenData, at: 0)
                guard chunkLen >= UInt32(v3SealedOverhead), chunkLen <= maxChunk else {
                    throw EncryptionError.decryptionFailed("分块长度无效")
                }
                let sealedData = try reader.readExact(Int(chunkLen))
                let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
                let aad = v3ChunkAAD(vaultID: vaultID, fileID: fileID, salt: fileSalt,
                                     chunkIndex: index, chunkCount: Int(chunkCount))
                let plain: Data
                do {
                    plain = try AES.GCM.open(sealedBox, using: fileKey, authenticating: aad)
                } catch {
                    throw EncryptionError.integrityCheckFailed("分块认证失败（密文被篡改或上下文不匹配）")
                }
                try outputHandle.write(contentsOf: plain)
                progressHandler?(Double(index + 1) / Double(chunkCount))
            }
        }

        guard reader.remainingBytes == 0 else {
            throw EncryptionError.decryptionFailed("加密文件尾部存在未识别数据")
        }
        let actualDigest = reader.finalizeHashHex() ?? ""
        if let expected = expectedSHA256?.lowercased(), actualDigest != expected {
            throw EncryptionError.integrityCheckFailed("密文摘要与清单不一致（文件被篡改、替换或截断）")
        }

        try outputHandle.synchronize()
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
        succeeded = true
    }

    func decryptFileV3(at sourceURL: URL, to destinationURL: URL, fileID: String,
                       expectedSHA256: String?, progressHandler: ((Double) -> Void)? = nil) throws {
        let vmk = try currentV3VMK()
        let vaultID = try currentV3VaultID()
        let attrs = try FileManager.default.attributesOfItem(atPath: sourceURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize >= UInt64(4 + Self.v3FileSaltLength + 4) else {
            throw EncryptionError.decryptionFailed("加密文件格式错误")
        }
        guard let inputHandle = try? FileHandle(forReadingFrom: sourceURL) else {
            throw EncryptionError.decryptionFailed("无法打开加密文件")
        }
        defer { try? inputHandle.close() }
        try Self.decryptV3Stream(from: inputHandle, offset: 0, length: fileSize, to: destinationURL,
                                 vmk: vmk, vaultID: vaultID, fileID: fileID,
                                 expectedSHA256: expectedSHA256, progressHandler: progressHandler)
    }

    static func transcodeV3Stream(from handle: FileHandle, offset: UInt64, length: UInt64,
                                  sourceVMK: SymmetricKey, sourceVaultID: String, sourceFileID: String,
                                  expectedSourceSHA256: String?,
                                  to destinationURL: URL, destVMK: SymmetricKey, destVaultID: String,
                                  destFileID: String) throws -> String {
        let fm = FileManager.default
        let reader = try BoundedReader(handle: handle, offset: offset, length: length, hashing: true)
        guard length >= 4 + v3FileSaltLength + 4 else {
            throw EncryptionError.decryptionFailed("归档密文格式错误")
        }
        let magic = try reader.readExact(4)
        guard magic == v3FileMagic else { throw EncryptionError.decryptionFailed("不支持的归档密文格式") }
        let sourceSalt = try reader.readExact(v3FileSaltLength)
        let countData = try reader.readExact(4)
        let chunkCount = readUInt32LE(countData, at: 0)
        guard chunkCount >= 1, chunkCount <= v3MaxChunkCount else {
            throw EncryptionError.decryptionFailed("分块数量无效")
        }
        let minEntry = UInt64(4 + v3SealedOverhead)
        guard UInt64(chunkCount) <= reader.remainingBytes / minEntry else {
            throw EncryptionError.decryptionFailed("分块数量与文件大小不符")
        }
        let sourceKey = deriveFileKeyV3(vmk: sourceVMK, vaultID: sourceVaultID, fileID: sourceFileID, salt: sourceSalt)

        let destSalt = try SecureBytes.random(v3FileSaltLength)
        let destKey = deriveFileKeyV3(vmk: destVMK, vaultID: destVaultID, fileID: destFileID, salt: destSalt)

        if fm.fileExists(atPath: destinationURL.path) {
            try fm.removeItem(at: destinationURL)
        }
        guard fm.createFile(atPath: destinationURL.path, contents: nil) else {
            throw EncryptionError.encryptionFailed("无法创建重加密目标文件")
        }
        guard let outputHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EncryptionError.encryptionFailed("无法打开重加密目标文件")
        }
        var succeeded = false
        defer {
            try? outputHandle.close()
            if !succeeded { try? fm.removeItem(at: destinationURL) }
        }

        var destHasher = SHA256()
        func writeDest(_ data: Data) throws {
            try outputHandle.write(contentsOf: data)
            destHasher.update(data: data)
        }
        try writeDest(v3FileMagic)
        try writeDest(destSalt)
        try writeDest(le32(chunkCount))

        let maxChunk = UInt32(maxCombinedChunkBytes)
        for index in 0..<Int(chunkCount) {
            try autoreleasepool {
                let lenData = try reader.readExact(4)
                let chunkLen = readUInt32LE(lenData, at: 0)
                guard chunkLen >= UInt32(v3SealedOverhead), chunkLen <= maxChunk else {
                    throw EncryptionError.decryptionFailed("分块长度无效")
                }
                let sealedData = try reader.readExact(Int(chunkLen))
                let sealedBox = try AES.GCM.SealedBox(combined: sealedData)
                let srcAAD = v3ChunkAAD(vaultID: sourceVaultID, fileID: sourceFileID, salt: sourceSalt,
                                        chunkIndex: index, chunkCount: Int(chunkCount))
                let plain: Data
                do {
                    plain = try AES.GCM.open(sealedBox, using: sourceKey, authenticating: srcAAD)
                } catch {
                    throw EncryptionError.integrityCheckFailed("归档分块认证失败")
                }
                let dstAAD = v3ChunkAAD(vaultID: destVaultID, fileID: destFileID, salt: destSalt,
                                        chunkIndex: index, chunkCount: Int(chunkCount))
                let newSealed = try AES.GCM.seal(plain, using: destKey, authenticating: dstAAD)
                guard let combined = newSealed.combined else {
                    throw EncryptionError.encryptionFailed("分块重加密失败")
                }
                try writeDest(le32(UInt32(combined.count)))
                try writeDest(combined)
            }
        }

        guard reader.remainingBytes == 0 else {
            throw EncryptionError.decryptionFailed("归档密文尾部存在未识别数据")
        }
        let sourceDigest = reader.finalizeHashHex() ?? ""
        if let expected = expectedSourceSHA256?.lowercased(), sourceDigest != expected {
            throw EncryptionError.integrityCheckFailed("归档密文摘要与清单不一致")
        }
        try outputHandle.synchronize()
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
        succeeded = true
        return hexDigest(destHasher.finalize())
    }
}

enum EncryptionError: LocalizedError {
    case noActiveKey
    case keyDerivationFailed
    case encryptionFailed(String)
    case decryptionFailed(String)
    case integrityCheckFailed(String)

    var errorDescription: String? {
        switch self {
        case .noActiveKey:
            return "没有活动的加密密钥"
        case .keyDerivationFailed:
            return "密钥派生失败"
        case .encryptionFailed(let detail):
            return "加密失败：\(detail)"
        case .decryptionFailed(let detail):
            return "解密失败：\(detail)"
        case .integrityCheckFailed(let detail):
            return "完整性校验失败：\(detail)"
        }
    }
}
