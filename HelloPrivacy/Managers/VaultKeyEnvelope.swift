import Foundation
import Security
import Darwin
import CryptoKit

enum SecureBytes {
    static func random(_ count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var data = Data(count: count)
        let status: Int32 = data.withUnsafeMutableBytes { ptr -> Int32 in
            guard let base = ptr.baseAddress else { return -1 }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw VaultKeyEnvelopeError.randomFailed }
        return data
    }

    static func wipe(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress, ptr.count > 0 {
                _ = memset_s(base, ptr.count, 0, ptr.count)
            }
        }
        bytes.removeAll(keepingCapacity: false)
    }

    static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress, ptr.count > 0 {
                _ = memset_s(base, ptr.count, 0, ptr.count)
            }
        }
        data = Data()
    }
}

enum VaultKeyEnvelopeError: LocalizedError {
    case randomFailed
    case malformed(String)
    case incorrectPassword
    case cryptoFailed
    case writeFailed(String)

    var errorDescription: String? {
        switch self {
        case .randomFailed:
            return "安全随机数生成失败"
        case .malformed(let detail):
            return "密钥信封格式无效：\(detail)"
        case .incorrectPassword:
            return "密码错误或密钥信封完整性校验失败"
        case .cryptoFailed:
            return "密钥封装/解封失败"
        case .writeFailed(let detail):
            return "密钥信封写入失败：\(detail)"
        }
    }
}

// vault.key：口令只用来包/解 VMK，文件密钥再从 VMK 派生
struct VaultKeyEnvelope: Codable, Equatable {
    static let currentVersion = 3
    static let kdfName = "PBKDF2-HMAC-SHA256"
    static let saltByteCount = 32
    static let vmkByteCount = 32
    static let recommendedIterations: UInt32 = 1_200_000
    static let minimumIterations: UInt32 = 10_000

    static var creationIterations: UInt32 {
        if let raw = ProcessInfo.processInfo.environment["HELLO_PRIVACY_KDF_ITERATIONS"],
           let value = UInt32(raw), value >= 1 {
            return value
        }
        return recommendedIterations
    }

    let version: Int
    let vaultID: String
    let kdf: String
    let iterations: UInt32
    let salt: Data
    let wrappedKey: Data

    static func wrapAAD(version: Int, vaultID: String, kdf: String, iterations: UInt32, salt: Data) -> Data {
        let text = "HelloPrivacy-VaultKey-v3|version=\(version)|vault=\(vaultID)|kdf=\(kdf)|iterations=\(iterations)|salt=\(salt.base64EncodedString())"
        return Data(text.utf8)
    }

    func wrapAAD() -> Data {
        Self.wrapAAD(version: version, vaultID: vaultID, kdf: kdf, iterations: iterations, salt: salt)
    }

    static func validateStructure(_ envelope: VaultKeyEnvelope) throws {
        guard envelope.version == currentVersion else {
            throw VaultKeyEnvelopeError.malformed("不支持的版本 \(envelope.version)")
        }
        guard UUID(uuidString: envelope.vaultID) != nil else {
            throw VaultKeyEnvelopeError.malformed("vaultID 无效")
        }
        guard envelope.kdf == kdfName else {
            throw VaultKeyEnvelopeError.malformed("不支持的 KDF \(envelope.kdf)")
        }
        guard envelope.iterations >= minimumIterations, envelope.iterations <= 100_000_000 else {
            throw VaultKeyEnvelopeError.malformed("KDF 迭代次数超出允许范围")
        }
        guard envelope.salt.count == saltByteCount else {
            throw VaultKeyEnvelopeError.malformed("盐值长度无效")
        }
        guard envelope.wrappedKey.count == 12 + vmkByteCount + 16 else {
            throw VaultKeyEnvelopeError.malformed("密文长度无效")
        }
    }

    static func decode(_ data: Data) throws -> VaultKeyEnvelope {
        do {
            let envelope = try JSONDecoder().decode(VaultKeyEnvelope.self, from: data)
            try validateStructure(envelope)
            return envelope
        } catch let error as VaultKeyEnvelopeError {
            throw error
        } catch {
            throw VaultKeyEnvelopeError.malformed("JSON 无法解析")
        }
    }

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    static func load(from url: URL) throws -> VaultKeyEnvelope {
        let data: Data
        do { data = try Data(contentsOf: url) } catch {
            throw VaultKeyEnvelopeError.malformed("无法读取密钥信封")
        }
        return try decode(data)
    }

    static func write(_ envelope: VaultKeyEnvelope, to url: URL) throws {
        do {
            let data = try envelope.encoded()
            try data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw VaultKeyEnvelopeError.writeFailed(error.localizedDescription)
        }
    }

    static func deriveKEK(password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        guard iterations >= minimumIterations, iterations <= 100_000_000, salt.count == saltByteCount else {
            throw VaultKeyEnvelopeError.malformed("KDF 参数无效")
        }
        guard var derived = EncryptionManager.pbkdf2SHA256(password: password, salt: salt,
                                                           iterations: iterations, keyByteCount: vmkByteCount) else {
            throw VaultKeyEnvelopeError.cryptoFailed
        }
        let kek = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: derived),
            salt: salt,
            info: Data("HelloPrivacy-KeyWrap-v3".utf8),
            outputByteCount: 32
        )
        SecureBytes.wipe(&derived)
        return kek
    }

    static func wrapVMK(_ vmk: SymmetricKey, password: String, salt: Data, iterations: UInt32,
                        vaultID: String) throws -> Data {
        let kek = try deriveKEK(password: password, salt: salt, iterations: iterations)
        let aad = wrapAAD(version: currentVersion, vaultID: vaultID, kdf: kdfName,
                          iterations: iterations, salt: salt)
        var vmkBytes = vmk.withUnsafeBytes { Data($0) }
        defer { SecureBytes.wipe(&vmkBytes) }
        do {
            let sealed = try AES.GCM.seal(vmkBytes, using: kek, authenticating: aad)
            guard let combined = sealed.combined else { throw VaultKeyEnvelopeError.cryptoFailed }
            return combined
        } catch let error as VaultKeyEnvelopeError {
            throw error
        } catch {
            throw VaultKeyEnvelopeError.cryptoFailed
        }
    }

    static func create(password: String, vaultID: String, iterations: UInt32) throws -> (envelope: VaultKeyEnvelope, vmk: SymmetricKey) {
        guard UUID(uuidString: vaultID) != nil else {
            throw VaultKeyEnvelopeError.malformed("vaultID 无效")
        }
        let salt = try SecureBytes.random(saltByteCount)
        var vmkBytes = try SecureBytes.random(vmkByteCount)
        defer { SecureBytes.wipe(&vmkBytes) }
        let vmk = SymmetricKey(data: vmkBytes)
        let wrapped = try wrapVMK(vmk, password: password, salt: salt, iterations: iterations, vaultID: vaultID)
        let envelope = VaultKeyEnvelope(version: currentVersion, vaultID: vaultID, kdf: kdfName,
                                        iterations: iterations, salt: salt, wrappedKey: wrapped)
        return (envelope, vmk)
    }

    func unwrapVMK(password: String) throws -> SymmetricKey {
        try Self.validateStructure(self)
        let kek = try Self.deriveKEK(password: password, salt: salt, iterations: iterations)
        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.SealedBox(combined: wrappedKey)
        } catch {
            throw VaultKeyEnvelopeError.malformed("密文块无效")
        }
        var plain: Data
        do {
            plain = try AES.GCM.open(sealed, using: kek, authenticating: wrapAAD())
        } catch {
            throw VaultKeyEnvelopeError.incorrectPassword
        }
        defer { SecureBytes.wipe(&plain) }
        guard plain.count == Self.vmkByteCount else {
            throw VaultKeyEnvelopeError.malformed("主密钥长度无效")
        }
        return SymmetricKey(data: plain)
    }

    func verifyPassword(_ password: String) -> Bool {
        (try? unwrapVMK(password: password)) != nil
    }
}
