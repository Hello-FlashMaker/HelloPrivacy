import Foundation

enum SecureDelete {

    static func deleteFile(at url: URL, passes: Int = 1) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }

        let attrs = try? fm.attributesOfItem(atPath: url.path)
        let type = attrs?[.type] as? FileAttributeType
        // 只删链接本身，别顺着链接去覆盖目标文件
        if type == .typeSymbolicLink {
            try fm.removeItem(at: url)
            return
        }
        if type == .typeRegular {
            try overwriteRegularFile(at: url, passes: max(passes, 1))
        }
        try fm.removeItem(at: url)
    }

    static func deleteDirectory(at url: URL, passes: Int = 1) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }

        if let attrs = try? fm.attributesOfItem(atPath: url.path),
           (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
            try fm.removeItem(at: url)
            return
        }

        var regularFiles: [URL] = []
        var symlinks: [URL] = []
        if let enumerator = fm.enumerator(
            at: url,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .isDirectoryKey],
            options: []
        ) {
            for case let fileURL as URL in enumerator {
                let values = try? fileURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey])
                if values?.isSymbolicLink == true {
                    symlinks.append(fileURL)
                } else if values?.isRegularFile == true {
                    regularFiles.append(fileURL)
                }
            }
        }

        for fileURL in regularFiles {
            try overwriteRegularFile(at: fileURL, passes: max(passes, 1))
            try fm.removeItem(at: fileURL)
        }
        for linkURL in symlinks {
            try? fm.removeItem(at: linkURL)
        }
        if fm.fileExists(atPath: url.path) {
            try fm.removeItem(at: url)
        }
    }

    private static func overwriteRegularFile(at url: URL, passes: Int) throws {
        let fm = FileManager.default
        let attrs = try fm.attributesOfItem(atPath: url.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize > 0 else { return }

        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)

        let bufferSize = 1024 * 1024
        for _ in 0..<passes {
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            handle.seek(toFileOffset: 0)
            var remaining = fileSize
            while remaining > 0 {
                let writeSize = Int(min(UInt64(bufferSize), remaining))
                var randomData = Data(count: writeSize)
                let status: Int32 = randomData.withUnsafeMutableBytes { ptr -> Int32 in
                    guard let baseAddress = ptr.baseAddress else { return -1 }
                    return SecRandomCopyBytes(kSecRandomDefault, writeSize, baseAddress)
                }
                guard status == errSecSuccess else {
                    throw NSError(domain: "HelloPrivacy.SecureDelete", code: Int(status),
                                  userInfo: [NSLocalizedDescriptionKey: "随机数生成失败"])
                }
                try handle.write(contentsOf: randomData)
                remaining -= UInt64(writeSize)
            }
            try handle.synchronize()
        }
    }
}
