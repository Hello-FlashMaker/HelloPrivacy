import AppKit

class FreePlusWindowController: NSWindowController, NSWindowDelegate {

    private var statusLabel: NSTextField!
    private var fileCountLabel: NSTextField!

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 350, height: 300),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered, defer: false
        )
        window.title = "Hello Privacy"
        window.isReleasedWhenClosed = false
        window.center()
        super.init(window: window)
        window.delegate = self
        setupUI()
        updateStatus()
    }

    required init?(coder: NSCoder) { fatalError() }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }
        contentView.wantsLayer = true

        let container = NSStackView()
        container.orientation = .vertical
        container.spacing = 16
        container.alignment = .centerX
        container.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(container)

        NSLayoutConstraint.activate([
            container.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 24),
            container.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -24),
            container.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 32),
            container.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -32)
        ])

        let iconView = NSImageView()
        if let lockImage = NSImage(systemSymbolName: "lock.open.fill", accessibilityDescription: "已解锁") {
            let config = NSImage.SymbolConfiguration(pointSize: 36, weight: .light)
            iconView.image = lockImage.withSymbolConfiguration(config)
        }
        iconView.contentTintColor = .systemGreen
        iconView.translatesAutoresizingMaskIntoConstraints = false
        iconView.heightAnchor.constraint(equalToConstant: 44).isActive = true
        iconView.widthAnchor.constraint(equalToConstant: 44).isActive = true
        container.addArrangedSubview(iconView)

        statusLabel = NSTextField(labelWithString: "文件空间已解锁")
        statusLabel.font = .systemFont(ofSize: 16, weight: .semibold)
        statusLabel.textColor = .labelColor
        statusLabel.alignment = .center
        container.addArrangedSubview(statusLabel)

        fileCountLabel = NSTextField(labelWithString: "")
        fileCountLabel.font = .systemFont(ofSize: 12)
        fileCountLabel.textColor = .secondaryLabelColor
        fileCountLabel.alignment = .center
        container.addArrangedSubview(fileCountLabel)

        let spacer = NSView()
        spacer.translatesAutoresizingMaskIntoConstraints = false
        spacer.heightAnchor.constraint(equalToConstant: 8).isActive = true
        container.addArrangedSubview(spacer)

        let finderButton = NSButton(title: "在访达中打开", target: self, action: #selector(openInFinder))
        finderButton.bezelStyle = .rounded
        finderButton.controlSize = .large
        finderButton.translatesAutoresizingMaskIntoConstraints = false
        finderButton.widthAnchor.constraint(equalToConstant: 220).isActive = true
        if let finderImage = NSImage(systemSymbolName: "folder", accessibilityDescription: nil) {
            finderButton.image = finderImage
            finderButton.imagePosition = .imageLeading
        }
        container.addArrangedSubview(finderButton)

        let lockButton = NSButton(title: "重新加密并锁定", target: self, action: #selector(reencryptAndLock))
        lockButton.bezelStyle = .rounded
        lockButton.controlSize = .large
        lockButton.translatesAutoresizingMaskIntoConstraints = false
        lockButton.widthAnchor.constraint(equalToConstant: 220).isActive = true
        lockButton.keyEquivalent = "\r"
        if let lockImage = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil) {
            lockButton.image = lockImage
            lockButton.imagePosition = .imageLeading
        }
        lockButton.contentTintColor = .controlAccentColor
        container.addArrangedSubview(lockButton)
    }

    func updateStatus() {
        let metadata = VaultManager.shared.metadata
        let allItems = metadata?.allItems() ?? []
        let fileCount = allItems.filter { !$0.isDirectory }.count
        let folderCount = allItems.filter { $0.isDirectory }.count

        var parts: [String] = []
        if folderCount > 0 { parts.append("\(folderCount) 个文件夹") }
        if fileCount > 0 { parts.append("\(fileCount) 个文件") }
        fileCountLabel.stringValue = parts.isEmpty ? "文件空间为空" : parts.joined(separator: "，")
    }

    @objc private func openInFinder() {
        FreePlusManager.shared.openTempInFinder()
    }

    @objc private func reencryptAndLock() {
        NotificationCenter.default.post(name: .lockVaultNotification, object: nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        let alert = NSAlert()
        alert.messageText = "关闭窗口"
        alert.informativeText = "是否重新加密文件并锁定文件空间？"
        alert.alertStyle = .informational
        alert.addButton(withTitle: "重新加密并锁定")
        alert.addButton(withTitle: "取消")

        guard let window = self.window else { return true }
        alert.beginSheetModal(for: window) { response in
            if response == .alertFirstButtonReturn {
                NotificationCenter.default.post(name: .lockVaultNotification, object: nil)
            }
        }
        return false
    }
}
