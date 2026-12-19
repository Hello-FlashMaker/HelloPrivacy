import Foundation

struct VaultMetadata: Codable {
    var version: Int = 1
    var createdDate: Date
    var lastModifiedDate: Date
    var rootItems: [VaultItem]
    var fileManifest: [String: String]?

    init() {
        self.createdDate = Date()
        self.lastModifiedDate = Date()
        self.rootItems = []
        self.fileManifest = nil
    }

    func findItem(by id: UUID) -> VaultItem? {
        for item in rootItems {
            if let found = item.findChild(by: id) {
                return found
            }
        }
        return nil
    }

    mutating func addItem(_ item: VaultItem, to parentID: UUID?) {
        if let parentID = parentID, let parent = findItem(by: parentID) {
            parent.addChild(item)
        } else {
            rootItems.append(item)
        }
        lastModifiedDate = Date()
    }

    @discardableResult
    mutating func removeItem(by id: UUID) -> VaultItem? {
        if let index = rootItems.firstIndex(where: { $0.id == id }) {
            let removed = rootItems.remove(at: index)
            lastModifiedDate = Date()
            return removed
        }
        for item in rootItems {
            if let removed = item.removeChild(by: id) {
                lastModifiedDate = Date()
                return removed
            }
        }
        return nil
    }

    func items(in parentID: UUID?) -> [VaultItem] {
        if let parentID = parentID, let parent = findItem(by: parentID) {
            return parent.children ?? []
        }
        return rootItems
    }

    func allFolders() -> [VaultItem] {
        var folders: [VaultItem] = []
        func collectFolders(from items: [VaultItem]) {
            for item in items {
                if item.isDirectory {
                    folders.append(item)
                    if let children = item.children {
                        collectFolders(from: children)
                    }
                }
            }
        }
        collectFolders(from: rootItems)
        return folders
    }

    func allItems() -> [VaultItem] {
        var items: [VaultItem] = []
        func collect(from list: [VaultItem]) {
            for item in list {
                items.append(item)
                if let children = item.children {
                    collect(from: children)
                }
            }
        }
        collect(from: rootItems)
        return items
    }

    func parentID(of itemID: UUID) -> UUID? {
        func findParent(in items: [VaultItem], parentID: UUID?) -> UUID?? {
            for item in items {
                if item.id == itemID {
                    return .some(parentID)
                }
                if let children = item.children {
                    if let result = findParent(in: children, parentID: item.id) {
                        return result
                    }
                }
            }
            return nil
        }

        if let result = findParent(in: rootItems, parentID: nil) {
            return result
        }
        return nil
    }

    func isDescendant(_ potentialDescendantID: UUID, ofItemWithID ancestorID: UUID) -> Bool {
        guard let ancestor = findItem(by: ancestorID) else { return false }
        guard let children = ancestor.children else { return false }
        for child in children {
            if child.id == potentialDescendantID { return true }
            if let grandchildren = child.children, !grandchildren.isEmpty {
                if child.findChild(by: potentialDescendantID) != nil { return true }
            }
        }
        return false
    }

    @discardableResult
    mutating func moveItem(itemID: UUID, to targetFolderID: UUID?) -> Bool {
        if targetFolderID == itemID { return false }

        if let targetID = targetFolderID {
            guard let target = findItem(by: targetID), target.isDirectory else { return false }
            if isDescendant(targetID, ofItemWithID: itemID) { return false }
        }

        let currentParent = parentID(of: itemID)
        if currentParent == targetFolderID { return false }

        guard let removed = removeItem(by: itemID) else { return false }

        addItem(removed, to: targetFolderID)
        lastModifiedDate = Date()
        return true
    }

    func allEncryptedFileNames() -> [String] {
        rootItems.flatMap { $0.allEncryptedFileNames() }
    }
}
