import AppKit

class ProgressWindowController: NSWindowController {

    private var progressIndicator: NSProgressIndicator!
    private var descriptionLabel: NSTextField!
    private var percentLabel: NSTextField!

    convenience init() {
        let window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 380, height: 120),
            styleMask: [.titled, .docModalWindow],
            backing: .buffered,
            defer: false
        )
        window.title = ""
        window.isMovableByWindowBackground = true
        window.center()

        self.init(window: window)
        setupUI()
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }

        descriptionLabel = NSTextField(labelWithString: "正在处理...")
        descriptionLabel.font = .systemFont(ofSize: 13)
        descriptionLabel.lineBreakMode = .byTruncatingMiddle
        descriptionLabel.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(descriptionLabel)

        progressIndicator = NSProgressIndicator()
        progressIndicator.style = .bar
        progressIndicator.isIndeterminate = false
        progressIndicator.minValue = 0
        progressIndicator.maxValue = 1
        progressIndicator.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(progressIndicator)

        percentLabel = NSTextField(labelWithString: "0%")
        percentLabel.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        percentLabel.textColor = .secondaryLabelColor
        percentLabel.alignment = .right
        percentLabel.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(percentLabel)

        NSLayoutConstraint.activate([
            descriptionLabel.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 20),
            descriptionLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 20),
            descriptionLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20),

            progressIndicator.topAnchor.constraint(equalTo: descriptionLabel.bottomAnchor, constant: 12),
            progressIndicator.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 20),
            progressIndicator.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20),

            percentLabel.topAnchor.constraint(equalTo: progressIndicator.bottomAnchor, constant: 6),
            percentLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20)
        ])
    }

    func show(title: String) {
        window?.title = title
        descriptionLabel?.stringValue = title
        progressIndicator?.doubleValue = 0
        percentLabel?.stringValue = "0%"

        if let win = window, let parentWindow = NSApp.mainWindow ?? NSApp.keyWindow {
            parentWindow.beginSheet(win) { _ in }
        } else {
            window?.center()
            window?.makeKeyAndOrderFront(nil)
        }
    }

    func updateProgress(_ fraction: Double, description: String) {
        NSAnimationContext.runAnimationGroup { context in
            context.duration = 0.2
            context.allowsImplicitAnimation = true
            progressIndicator?.doubleValue = fraction
        }
        descriptionLabel?.stringValue = description
        percentLabel?.stringValue = "\(Int(fraction * 100))%"
    }

    func dismiss() {
        guard let win = window else { return }
        if let parentWindow = win.sheetParent {
            parentWindow.endSheet(win)
        } else {
            win.close()
        }
    }
}
