import Foundation
import AppKit
import UniformTypeIdentifiers

class VaultItem: NSObject, Codable {
    var id: UUID
    var name: String
    var isDirectory: Bool
    var fileSize: UInt64
    var createdDate: Date
    var modifiedDate: Date
    var encryptedFileName: String
    var fileExtension: String
    var symlinkTarget: String?
    var children: [VaultItem]?

    enum CodingKeys: String, CodingKey {
        case id, name, isDirectory, fileSize, createdDate, modifiedDate
        case encryptedFileName, fileExtension, symlinkTarget, children
    }

    init(name: String, isDirectory: Bool, fileSize: UInt64 = 0,
         fileExtension: String = "", children: [VaultItem]? = nil,
         symlinkTarget: String? = nil) {
        self.id = UUID()
        self.name = name
        self.isDirectory = isDirectory
        self.fileSize = fileSize
        self.createdDate = Date()
        self.modifiedDate = Date()
        self.symlinkTarget = symlinkTarget
        if isDirectory || symlinkTarget != nil {
            self.encryptedFileName = ""
        } else {
            self.encryptedFileName = UUID().uuidString
        }
        self.fileExtension = fileExtension
        self.children = isDirectory ? (children ?? []) : nil
        super.init()
    }

    var isSymbolicLink: Bool { symlinkTarget != nil }

    var icon: NSImage {
        if isDirectory {
            return NSWorkspace.shared.icon(for: UTType.folder)
        }
        if let utType = utType {
            return NSWorkspace.shared.icon(for: utType)
        }
        return NSWorkspace.shared.icon(for: UTType.data)
    }

    var utType: UTType? {
        guard !fileExtension.isEmpty else { return nil }
        return UTType(filenameExtension: fileExtension)
    }

    var formattedSize: String {
        if isDirectory {
            let count = children?.count ?? 0
            return "\(count) 个项目"
        }
        return ByteCountFormatter.string(fromByteCount: Int64(fileSize), countStyle: .file)
    }

    var typeDescription: String {
        if isDirectory { return "文件夹" }
        if let utType = utType {
            return utType.localizedDescription ?? fileExtension.uppercased()
        }
        return fileExtension.isEmpty ? "文档" : fileExtension.uppercased()
    }

    var encryptedFileNameWithExtension: String {
        "\(encryptedFileName).enc"
    }

    func findChild(by targetID: UUID) -> VaultItem? {
        if id == targetID { return self }
        guard let children = children else { return nil }
        for child in children {
            if let found = child.findChild(by: targetID) {
                return found
            }
        }
        return nil
    }

    func addChild(_ item: VaultItem) {
        if children == nil { children = [] }
        children?.append(item)
        modifiedDate = Date()
    }

    @discardableResult
    func removeChild(by targetID: UUID) -> VaultItem? {
        guard var kids = children else { return nil }
        if let index = kids.firstIndex(where: { $0.id == targetID }) {
            let removed = kids.remove(at: index)
            children = kids
            modifiedDate = Date()
            return removed
        }
        for child in kids {
            if let removed = child.removeChild(by: targetID) {
                return removed
            }
        }
        return nil
    }

    func allEncryptedFileNames() -> [String] {
        var names: [String] = []
        if !isDirectory && symlinkTarget == nil && !encryptedFileName.isEmpty {
            names.append(encryptedFileNameWithExtension)
        }
        if let children = children {
            for child in children {
                names.append(contentsOf: child.allEncryptedFileNames())
            }
        }
        return names
    }
}
