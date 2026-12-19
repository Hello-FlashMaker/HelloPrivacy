import AppKit
import SwiftUI

@main
class AppDelegate: NSObject, NSApplicationDelegate {

    private var passwordWindow: NSWindow?
    private var settingsWindow: NSWindow?

    private let passwordManager = PasswordManager.shared
    private let vaultManager = VaultManager.shared
    private let sessionManager = SessionManager.shared
    private let freePlusManager = FreePlusManager.shared

    private var isVaultUnlocked = false
    private var isTransitioningWindows = false
    private var isLocking = false

    private var freePlusWindowController: FreePlusWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        UserDefaults.standard.register(defaults: [
            AppConstants.userDefaultsAutoLockKey: 600.0,
            AppConstants.userDefaultsOpenFinderOnUnlockKey: true,
            AppConstants.userDefaultsConfirmBeforeQuitKey: false,
            AppConstants.userDefaultsSecureDeletePassesKey: 1,
            AppConstants.userDefaultsMaxPasswordAttemptsKey: 5,
            AppConstants.userDefaultsLockoutDurationKey: 60.0,
            AppConstants.userDefaultsProgressiveLockoutKey: true
        ])

        setupMainMenu()

        UserDefaults.standard.removeObject(forKey: "appMode")

        NotificationCenter.default.addObserver(self, selector: #selector(handleLockNotification),
                                               name: .lockVaultNotification, object: nil)
        sessionManager.onAutoLock = { [weak self] in self?.lockVault() }

        let recovery = vaultManager.recoverInterruptedSwap()
        passwordManager.reconcilePendingVerifier(recovery: recovery)
        vaultManager.cleanupArchiveExtracts()
        vaultManager.cleanupStaleStaging()

        let fm = FileManager.default
        let v3KeyExists = fm.fileExists(atPath: AppConstants.vaultKeyURL.path)
        let legacyCredentialExists = !v3KeyExists && passwordManager.isPasswordSet()
        let vaultBaseExists = fm.fileExists(atPath: AppConstants.vaultBaseURL.path)

        if v3KeyExists {
            if !vaultBaseExists {
                handleDataGuard(
                    title: "文件空间数据不完整",
                    message: "检测到 v3 密钥信封，但数据目录缺失。应用不会自动删除任何数据。请勿继续写入，先退出并从备份恢复；如确认放弃全部数据，可选择清空并重新开始。"
                )
            } else {
                showPasswordVerify()
            }
        } else if legacyCredentialExists {
            let saltExists = fm.fileExists(atPath: AppConstants.saltURL.path)
            if !saltExists || !vaultBaseExists {
                handleDataGuard(
                    title: "文件空间数据不完整",
                    message: "检测到旧版凭据，但缺少盐值文件或数据目录。\n应用不会自动删除任何数据。请先退出并从备份恢复；如确认放弃全部数据，可选择清空并重新开始。"
                )
            } else {
                showPasswordVerify()
            }
        } else if hasExistingVaultData() {
            handleDataGuard(
                title: "检测到已有加密数据，但密钥凭据缺失",
                message: "应用不会自动清空或重建文件空间。\n可能是 vault.key 或钥匙串条目丢失、签名身份变化导致无法读取。请先退出并从备份恢复；如确认放弃全部数据，可选择清空并重新开始。"
            )
        } else {
            showOnboarding()
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if isVaultUnlocked && AppConstants.confirmBeforeQuit {
            let alert = NSAlert()
            alert.messageText = "退出 Hello Privacy？"
            alert.informativeText = "退出前将重新加密所有文件并锁定文件空间。"
            alert.alertStyle = .informational
            alert.addButton(withTitle: "退出并锁定")
            alert.addButton(withTitle: "取消")
            if alert.runModal() == .alertFirstButtonReturn {
                return .terminateNow
            }
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        if isVaultUnlocked {
            do {
                try freePlusManager.reencryptFromTemp(progressHandler: nil)
                try vaultManager.lockVault()
            } catch {
                // 别删 保险库/，用户刚改的东西还在这儿
                NSLog("[AppDelegate] 退出前重加密失败，明文目录已保留: \(error.localizedDescription)")
                let alert = NSAlert()
                alert.alertStyle = .critical
                alert.messageText = "退出前重新加密失败，明文已保留"
                alert.informativeText = "未加密修改仍保留在 ~/.HelloPrivacy/保险库/，未被删除。\n请勿手动删除该目录；下次启动应用会提示继续恢复。\n\n原因：\(error.localizedDescription)"
                alert.addButton(withTitle: "好")
                alert.runModal()
            }
        }
        vaultManager.cleanupArchiveExtracts()
        sessionManager.stopMonitoring()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        if isTransitioningWindows { return false }
        if freePlusWindowController != nil { return false }
        if settingsWindow?.isVisible == true { return false }
        return false
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }

    private func hasExistingVaultData() -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: AppConstants.vaultBaseURL.path) else { return false }
        if fm.fileExists(atPath: AppConstants.vaultKeyURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.vaultKeyNewURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.vaultKeyOldURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.saltURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.metadataURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.metadataOldURL.path) { return true }
        if fm.fileExists(atPath: AppConstants.vaultOldURL.path) { return true }
        if let items = try? fm.contentsOfDirectory(atPath: AppConstants.encryptedVaultURL.path), !items.isEmpty { return true }
        if let items = try? fm.contentsOfDirectory(atPath: AppConstants.tempURL.path), !items.isEmpty { return true }
        return false
    }

    private func handleDataGuard(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "退出应用（保留数据）")
        alert.addButton(withTitle: "清空全部数据并重新开始…")
        guard alert.runModal() == .alertSecondButtonReturn else {
            NSApp.terminate(nil)
            return
        }

        let confirm = NSAlert()
        confirm.alertStyle = .critical
        confirm.messageText = "确认清空全部加密数据？"
        confirm.informativeText = "此操作不可恢复：~/.HelloPrivacy 下的密文、元数据、盐值与凭据将被永久清除。"
        confirm.addButton(withTitle: "取消")
        confirm.addButton(withTitle: "确认清空")
        guard confirm.runModal() == .alertSecondButtonReturn else {
            NSApp.terminate(nil)
            return
        }

        try? passwordManager.deletePasswordHash()
        try? vaultManager.destroyVault()
        isVaultUnlocked = false
        isTransitioningWindows = true
        passwordWindow?.close(); passwordWindow = nil
        isTransitioningWindows = false
        showOnboarding()
    }

    private func showOnboarding() {
        let onboardingView = OnboardingView(
            onComplete: { [weak self] password in self?.handlePasswordSetupComplete(password) },
            onCancel: { NSApp.terminate(nil) }
        )
        showPasswordWindow(with: onboardingView, title: "欢迎使用 Hello Privacy", size: NSSize(width: 600, height: 520))
    }

    private func showPasswordVerify() {
        let verifyView = PasswordVerifyView(
            onUnlock: { [weak self] password in self?.handlePasswordVerifySuccess(password) },
            onReset: { [weak self] in
                self?.isTransitioningWindows = true
                self?.passwordWindow?.close(); self?.passwordWindow = nil
                self?.isTransitioningWindows = false
                self?.showPasswordReset()
            }
        )
        showPasswordWindow(with: verifyView, title: "解锁")
    }

    private func showPasswordReset() {
        let resetView = PasswordResetView(
            onConfirmReset: { [weak self] in self?.handlePasswordReset() },
            onCancel: { [weak self] in
                self?.isTransitioningWindows = true
                self?.passwordWindow?.close(); self?.passwordWindow = nil
                self?.isTransitioningWindows = false
                self?.showPasswordVerify()
            }
        )
        showPasswordWindow(with: resetView, title: "重置密码")
    }

    private func showPasswordWindow<V: View>(with view: V, title: String, size: NSSize = NSSize(width: 400, height: 500)) {
        passwordWindow?.close()
        passwordWindow = nil
        let hostingController = NSHostingController(rootView: view)
        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable], backing: .buffered, defer: false
        )
        window.title = title
        window.contentViewController = hostingController
        window.center()
        window.isReleasedWhenClosed = false
        window.delegate = self
        passwordWindow = window
        window.makeKeyAndOrderFront(nil)
    }

    private func handlePasswordSetupComplete(_ password: String) {
        do {
            try vaultManager.createVault(with: password)
            isTransitioningWindows = true
            enterFreePlusMode()
        } catch {
            showAlert(message: "创建文件空间失败", info: error.localizedDescription)
        }
    }

    private func handlePasswordVerifySuccess(_ password: String) {
        let progress = ProgressWindowController()
        progress.show(title: "正在解密文件空间...")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try self?.vaultManager.unlockVault(with: password)
                DispatchQueue.main.async {
                    progress.dismiss()
                    guard let self = self else { return }
                    self.isTransitioningWindows = true

                    if self.freePlusManager.isTempPopulated() {
                        let alert = NSAlert()
                        alert.messageText = "检测到未加密的临时文件"
                        alert.informativeText = "上次退出时可能未正常完成加密，~/.HelloPrivacy/保险库/ 中仍有明文文件。是否立即重新加密这些文件？\n\n选择“丢弃残留”将删除这些未加密修改并回到上次锁定时的状态。"
                        alert.alertStyle = .warning
                        alert.addButton(withTitle: "重新加密")
                        alert.addButton(withTitle: "丢弃残留并继续")
                        if alert.runModal() == .alertFirstButtonReturn {
                            self.runCrashRecovery()
                            return
                        }
                    }
                    self.enterFreePlusMode()
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.isVaultUnlocked = false
                    self?.showAlert(message: "解锁失败", info: error.localizedDescription)
                }
            }
        }
    }

    private func runCrashRecovery() {
        let recoveryProgress = ProgressWindowController()
        recoveryProgress.show(title: "正在恢复加密...")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try self?.freePlusManager.reencryptFromTemp(progressHandler: { fraction, desc in
                    DispatchQueue.main.async {
                        recoveryProgress.updateProgress(fraction, description: desc)
                    }
                })
                DispatchQueue.main.async {
                    recoveryProgress.dismiss()
                    self?.enterFreePlusMode()
                }
            } catch {
                DispatchQueue.main.async {
                    recoveryProgress.dismiss()
                    self?.presentRecoveryFailure(error)
                }
            }
        }
    }

    private func presentRecoveryFailure(_ error: Error) {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "恢复加密失败，明文已保留"
        alert.informativeText = "~/.HelloPrivacy/保险库/ 中的明文未被删除。请检查磁盘空间或文件权限后重试。\n\n原因：\(error.localizedDescription)"
        alert.addButton(withTitle: "重试")
        alert.addButton(withTitle: "退出应用（保留明文）")
        if alert.runModal() == .alertFirstButtonReturn {
            runCrashRecovery()
        } else {
            NSApp.terminate(nil)
        }
    }

    private func handlePasswordReset() {
        do {
            try passwordManager.deletePasswordHash()
            try vaultManager.destroyVault()
            isVaultUnlocked = false
            isTransitioningWindows = true
            passwordWindow?.close(); passwordWindow = nil
            isTransitioningWindows = false
            showOnboarding()
        } catch { showAlert(message: "重置失败", info: error.localizedDescription) }
    }

    private func lockVault() {
        guard isVaultUnlocked, !isLocking else { return }
        isLocking = true
        sessionManager.stopMonitoring()

        let progress = ProgressWindowController()
        progress.show(title: "正在重新加密并锁定...")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try self?.freePlusManager.reencryptFromTemp(progressHandler: { fraction, desc in
                    DispatchQueue.main.async {
                        progress.updateProgress(fraction * 0.8, description: desc)
                    }
                })

                DispatchQueue.main.async {
                    progress.updateProgress(0.9, description: "正在锁定文件空间...")
                }
                try self?.vaultManager.lockVault()
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.isVaultUnlocked = false
                    self?.isLocking = false
                    self?.isTransitioningWindows = true
                    self?.settingsWindow?.close(); self?.settingsWindow = nil
                    self?.freePlusWindowController?.close()
                    self?.freePlusWindowController = nil
                    self?.showPasswordVerify()
                    self?.isTransitioningWindows = false
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.isLocking = false
                    self?.sessionManager.startMonitoring()
                    self?.showAlert(message: "加密失败，明文已保留", info: error.localizedDescription)
                }
            }
        }
    }

    @objc private func handleLockNotification() { lockVault() }

    private func enterFreePlusMode() {
        let progress = ProgressWindowController()
        progress.show(title: "正在解密所有文件...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try self?.freePlusManager.decryptAllToTemp(progressHandler: { fraction, desc in
                    DispatchQueue.main.async {
                        progress.updateProgress(fraction, description: desc)
                    }
                })
                DispatchQueue.main.async {
                    progress.dismiss()
                    guard let self = self else { return }
                    self.isVaultUnlocked = true
                    if AppConstants.openFinderOnUnlock {
                        self.freePlusManager.openTempInFinder()
                    }
                    let wc = FreePlusWindowController()
                    self.freePlusWindowController = wc
                    wc.showWindow(nil)
                    self.passwordWindow?.close(); self.passwordWindow = nil
                    self.isTransitioningWindows = false
                    self.sessionManager.startMonitoring()
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    guard let self = self else { return }
                    self.freePlusManager.cleanupIncompleteTemp()
                    self.vaultManager.abortUnlock()
                    self.isVaultUnlocked = false
                    self.isTransitioningWindows = false
                    self.isLocking = false
                    self.showAlert(message: "解密文件空间失败", info: error.localizedDescription)
                    self.showPasswordVerify()
                }
            }
        }
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenu = NSMenu()
        let appMenuItem = NSMenuItem(); appMenuItem.submenu = appMenu
        let aboutItem = appMenu.addItem(withTitle: "关于 Hello Privacy", action: #selector(showAbout(_:)), keyEquivalent: "")
        aboutItem.target = self
        appMenu.addItem(.separator())
        let lockMenuItem = appMenu.addItem(withTitle: "锁定文件空间", action: #selector(menuLockVault(_:)), keyEquivalent: "l")
        lockMenuItem.target = self
        let settingsItem = appMenu.addItem(withTitle: "设置...", action: #selector(showSettings(_:)), keyEquivalent: ",")
        settingsItem.target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Hello Privacy", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        mainMenu.addItem(appMenuItem)

        let fileMenu = NSMenu(title: "文件")
        let fileMenuItem = NSMenuItem(); fileMenuItem.submenu = fileMenu
        let exportVaultItem = fileMenu.addItem(withTitle: "导出文件空间...", action: #selector(menuExportVault(_:)), keyEquivalent: "E")
        exportVaultItem.keyEquivalentModifierMask = [.command, .shift]
        exportVaultItem.target = self
        let openVaultItem = fileMenu.addItem(withTitle: "打开归档...", action: #selector(menuOpenVault(_:)), keyEquivalent: "O")
        openVaultItem.keyEquivalentModifierMask = [.command, .shift]
        openVaultItem.target = self
        mainMenu.addItem(fileMenuItem)

        let editMenu = NSMenu(title: "编辑")
        let editMenuItem = NSMenuItem(); editMenuItem.submenu = editMenu
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        mainMenu.addItem(editMenuItem)

        let windowMenu = NSMenu(title: "窗口")
        let windowMenuItem = NSMenuItem(); windowMenuItem.submenu = windowMenu
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: "全部置于前方", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        mainMenu.addItem(windowMenuItem)

        let helpMenu = NSMenu(title: "帮助")
        let helpMenuItem = NSMenuItem(); helpMenuItem.submenu = helpMenu
        helpMenu.addItem(withTitle: "Hello Privacy 帮助", action: #selector(NSApplication.showHelp(_:)), keyEquivalent: "?")
        mainMenu.addItem(helpMenuItem)

        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
        NSApp.helpMenu = helpMenu
    }

    @objc private func showAbout(_ sender: Any?) {
        presentSettingsWindow(selectedTab: .about)
    }

    @objc private func showSettings(_ sender: Any?) {
        presentSettingsWindow(selectedTab: isVaultUnlocked ? .general : .about)
    }

    private func presentSettingsWindow(selectedTab: SettingsTab = .general) {
        if let existing = settingsWindow, existing.isVisible {
            existing.makeKeyAndOrderFront(nil)
            return
        }
        let settingsView = SettingsView(
            selectedTab: selectedTab,
            isUnlocked: isVaultUnlocked,
            onChangePassword: { [weak self] in
                self?.changePassword()
            },
            onResetPassword: { [weak self] in
                DispatchQueue.main.async {
                    self?.settingsWindow?.close(); self?.settingsWindow = nil
                    self?.resetPassword()
                }
            }
        )
        let hostingController = NSHostingController(rootView: settingsView)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: 620),
            styleMask: [.titled, .closable],
            backing: .buffered, defer: false
        )
        window.title = "设置"
        window.contentViewController = hostingController
        window.center()
        window.isReleasedWhenClosed = false
        window.delegate = self
        settingsWindow = window
        window.makeKeyAndOrderFront(nil)
    }

    @objc private func menuLockVault(_ sender: Any?) { lockVault() }

    private func resetPassword() {
        if isVaultUnlocked {
            lockVault()
            func waitAndShowReset() {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in
                    guard let self = self else { return }
                    if self.isLocking {
                        waitAndShowReset()
                    } else {
                        self.isTransitioningWindows = true
                        self.passwordWindow?.close(); self.passwordWindow = nil
                        self.isTransitioningWindows = false
                        self.showPasswordReset()
                    }
                }
            }
            waitAndShowReset()
        } else {
            showPasswordReset()
        }
    }

    private func changePassword() {
        guard isVaultUnlocked else { return }
        var changeView = ChangePasswordView()
        changeView.onComplete = { [weak self] oldPwd, newPwd in
            self?.handleChangePasswordComplete(oldPassword: oldPwd, newPassword: newPwd)
        }
        changeView.onCancel = { [weak self] in
            self?.passwordWindow?.close(); self?.passwordWindow = nil
        }
        showPasswordWindow(with: changeView, title: "修改密码")
    }

    private func handleChangePasswordComplete(oldPassword: String, newPassword: String) {
        passwordWindow?.close(); passwordWindow = nil
        sessionManager.stopMonitoring()

        let progress = ProgressWindowController()
        progress.show(title: "正在修改密码...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try self?.vaultManager.changePassword(
                    from: oldPassword, to: newPassword,
                    progressHandler: { fraction, description in
                        DispatchQueue.main.async {
                            progress.updateProgress(fraction, description: description)
                        }
                    }
                )
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.sessionManager.startMonitoring()
                    let alert = NSAlert()
                    alert.messageText = "密码已修改"
                    alert.informativeText = "文件空间密码已成功更新。请牢记新密码。"
                    alert.alertStyle = .informational
                    alert.addButton(withTitle: "好")
                    alert.runModal()
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.sessionManager.startMonitoring()
                    self?.showAlert(message: "修改密码失败", info: error.localizedDescription)
                }
            }
        }
    }

    @objc private func menuExportVault(_ sender: Any?) {
        guard isVaultUnlocked else { return }

        let panel = NSSavePanel()
        let dateStr = {
            let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"; return f.string(from: Date())
        }()
        panel.nameFieldStringValue = "HelloPrivacy-\(dateStr).\(AppConstants.hpvaultExtension)"
        panel.allowedContentTypes = [.data]
        panel.message = "选择文件空间归档的保存位置"
        panel.prompt = "导出"

        panel.begin { [weak self] response in
            guard response == .OK, var url = panel.url else { return }
            if url.pathExtension != AppConstants.hpvaultExtension {
                url = url.appendingPathExtension(AppConstants.hpvaultExtension)
            }
            self?.performExportVault(to: url)
        }
    }

    private func performExportVault(to url: URL) {
        do {
            try vaultManager.saveMetadata()
        } catch {
            showAlert(message: "导出前保存元数据失败", info: error.localizedDescription)
            return
        }

        let progress = ProgressWindowController()
        progress.show(title: "正在导出文件空间...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try VaultArchiver.exportVault(to: url, progressHandler: { fraction, desc in
                    DispatchQueue.main.async {
                        progress.updateProgress(fraction, description: desc)
                    }
                })
                DispatchQueue.main.async {
                    progress.dismiss()
                    NSWorkspace.shared.activateFileViewerSelecting([url])
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.showAlert(message: "导出文件空间失败", info: error.localizedDescription)
                }
            }
        }
    }

    @objc private func menuOpenVault(_ sender: Any?) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.data]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.message = "选择要打开的 .hpvault 归档"
        panel.prompt = "打开"

        panel.begin { [weak self] response in
            guard response == .OK, let url = panel.url else { return }
            self?.openVaultArchive(at: url)
        }
    }

    func openVaultArchive(at url: URL) {
        let alert = NSAlert()
        alert.messageText = "输入文件空间密码"
        alert.informativeText = "请输入 \(url.lastPathComponent) 的密码以浏览其内容。"
        alert.alertStyle = .informational
        alert.addButton(withTitle: "打开")
        alert.addButton(withTitle: "取消")

        let passwordField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        passwordField.placeholderString = "文件空间密码"
        alert.accessoryView = passwordField
        alert.window.initialFirstResponder = passwordField

        let response = alert.runModal()
        guard response == .alertFirstButtonReturn else { return }

        let password = passwordField.stringValue
        guard !password.isEmpty else {
            showAlert(message: "密码不能为空", info: "请输入文件空间密码。")
            return
        }

        openVaultArchiveInFinder(at: url, password: password)
    }

    private func openVaultArchiveInFinder(at url: URL, password: String) {
        let progress = ProgressWindowController()
        progress.show(title: "正在验证密码...")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let result = try VaultArchiver.openReadOnly(at: url, password: password)
                defer { try? result.fileHandle.close() }

                let archiveName = url.deletingPathExtension().lastPathComponent
                let safeName = archiveName.replacingOccurrences(of: "/", with: "_")
                    .replacingOccurrences(of: ":", with: "_")
                let extractDir = AppConstants.vaultBaseURL
                    .appendingPathComponent(AppConstants.archiveExtractionPrefix + safeName)

                if FileManager.default.fileExists(atPath: extractDir.path) {
                    try? SecureDelete.deleteDirectory(at: extractDir, passes: AppConstants.secureDeletePasses)
                    if FileManager.default.fileExists(atPath: extractDir.path) {
                        try FileManager.default.removeItem(at: extractDir)
                    }
                }
                try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
                try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: extractDir.path)
                var protectedDir = extractDir
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try? protectedDir.setResourceValues(values)

                DispatchQueue.main.async {
                    progress.updateProgress(0.1, description: "正在解密文件...")
                }

                try VaultArchiver.extractItems(
                    result.metadata.rootItems,
                    from: result.fileHandle,
                    fileIndex: result.fileIndex,
                    key: result.key,
                    vaultID: result.vaultID,
                    fileManifest: result.metadata.fileManifest,
                    to: extractDir,
                    progressHandler: { fraction, desc in
                        DispatchQueue.main.async {
                            progress.updateProgress(0.1 + fraction * 0.8, description: desc)
                        }
                    }
                )

                DispatchQueue.main.async {
                    progress.updateProgress(0.95, description: "正在设置只读权限...")
                }
                self?.setDirectoryReadOnly(at: extractDir)

                DispatchQueue.main.async {
                    progress.dismiss()
                    NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: extractDir.path)
                }
            } catch {
                DispatchQueue.main.async {
                    progress.dismiss()
                    self?.showVaultArchiveError(error)
                }
            }
        }
    }

    private func setDirectoryReadOnly(at url: URL) {
        guard let enumerator = FileManager.default.enumerator(
            at: url, includingPropertiesForKeys: [.isDirectoryKey],
            options: []
        ) else { return }

        for case let fileURL as URL in enumerator {
            let isDir = (try? fileURL.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? false
            if !isDir {
                try? FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: fileURL.path)
            }
        }
    }

    private func showVaultArchiveError(_ error: Error) {
        let msg: String
        if let archiveError = error as? VaultArchiveError {
            switch archiveError {
            case .passwordIncorrect: msg = "密码错误，无法解密该归档。"
            case .invalidFormat: msg = "文件格式无效，不是有效的 .hpvault 归档。"
            default: msg = archiveError.localizedDescription
            }
        } else {
            msg = error.localizedDescription
        }
        showAlert(message: "打开归档失败", info: msg)
    }

    private func showAlert(message: String, info: String) {
        let alert = NSAlert()
        alert.alertStyle = .critical; alert.messageText = message
        alert.informativeText = info; alert.addButton(withTitle: "好"); alert.runModal()
    }

    private func importExternalFiles(_ urls: [URL]) {
        guard isVaultUnlocked else { return }
        let fm = FileManager.default
        let tempURL = AppConstants.tempURL
        try? fm.createDirectory(at: tempURL, withIntermediateDirectories: true)
        for url in urls {
            let baseName = url.lastPathComponent
            var dest = tempURL.appendingPathComponent(baseName)
            var counter = 1
            while fm.fileExists(atPath: dest.path) {
                let ns = baseName as NSString
                let ext = ns.pathExtension
                let stem = ns.deletingPathExtension
                let candidate = ext.isEmpty ? "\(stem)(\(counter))" : "\(stem)(\(counter)).\(ext)"
                dest = tempURL.appendingPathComponent(candidate)
                counter += 1
            }
            try? fm.copyItem(at: url, to: dest)
        }
    }
}

extension AppDelegate: NSWindowDelegate {
    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        if isTransitioningWindows { return }

        if window === passwordWindow && !isVaultUnlocked {
            NSApp.terminate(nil)
        }
        if window === settingsWindow {
            settingsWindow = nil
            return
        }
        if window === passwordWindow {
            passwordWindow = nil
            return
        }
        if window === freePlusWindowController?.window {
            freePlusWindowController = nil
        }
    }
}

extension AppDelegate {
    func application(_ sender: NSApplication, openFile filename: String) -> Bool {
        let url = URL(fileURLWithPath: filename)
        if url.pathExtension == AppConstants.hpvaultExtension {
            openVaultArchive(at: url)
            return true
        }
        guard isVaultUnlocked else { return false }
        importExternalFiles([url])
        return true
    }

    func application(_ sender: NSApplication, openFiles filenames: [String]) {
        let urls = filenames.map { URL(fileURLWithPath: $0) }
        let vaultFiles = urls.filter { $0.pathExtension == AppConstants.hpvaultExtension }
        let normalFiles = urls.filter { $0.pathExtension != AppConstants.hpvaultExtension }
        for vaultFile in vaultFiles { openVaultArchive(at: vaultFile) }
        if !normalFiles.isEmpty, isVaultUnlocked {
            importExternalFiles(normalFiles)
        }
    }
}

extension AppDelegate {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
