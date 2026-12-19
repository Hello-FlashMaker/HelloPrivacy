import SwiftUI
import ServiceManagement

enum SettingsTab: Int {
    case general = 0
    case security = 1
    case about = 2
}

struct SettingsView: View {
    @AppStorage(AppConstants.userDefaultsAutoLockKey) private var autoLockValue: Double = 600
    @AppStorage(AppConstants.userDefaultsOpenFinderOnUnlockKey) private var openFinderOnUnlock: Bool = true
    @AppStorage(AppConstants.userDefaultsConfirmBeforeQuitKey) private var confirmBeforeQuit: Bool = false
    @AppStorage(AppConstants.userDefaultsSecureDeletePassesKey) private var secureDeletePasses: Int = 1
    @AppStorage(AppConstants.userDefaultsMaxPasswordAttemptsKey) private var maxPasswordAttempts: Int = 5
    @AppStorage(AppConstants.userDefaultsLockoutDurationKey) private var lockoutDuration: Double = 60
    @State private var launchAtLogin: Bool = false
    @State private var selectedTab: SettingsTab

    let isUnlocked: Bool
    var onChangePassword: () -> Void
    var onResetPassword: () -> Void

    init(selectedTab: SettingsTab = .general,
         isUnlocked: Bool,
         onChangePassword: @escaping () -> Void,
         onResetPassword: @escaping () -> Void) {
        _selectedTab = State(initialValue: selectedTab)
        self.isUnlocked = isUnlocked
        self.onChangePassword = onChangePassword
        self.onResetPassword = onResetPassword
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            generalTab
                .tag(SettingsTab.general)
                .tabItem {
                    Label("通用", systemImage: "gear")
                }

            securityTab
                .tag(SettingsTab.security)
                .tabItem {
                    Label("安全", systemImage: "lock.shield")
                }

            AboutView()
                .tag(SettingsTab.about)
                .tabItem {
                    Label("关于", systemImage: "info.circle")
                }
        }
        .onChange(of: selectedTab) { _, newTab in
            if !isUnlocked && newTab != .about {
                selectedTab = .about
            }
        }
        .frame(width: 500, height: 620)
    }

    private var generalTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if !isUnlocked {
                    lockedHint
                }

                settingsSection(title: "自动锁定") {
                    HStack {
                        Text("在无操作后自动锁定文件空间：")
                            .font(.system(size: 13))

                        Picker("", selection: $autoLockValue) {
                            ForEach(AutoLockOption.allCases) { option in
                                Text(option.displayName).tag(option.rawValue)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 120)
                    }

                    Text("设为「永不」后，文件空间将不会自动锁定。离开电脑时请手动锁定（\u{2318}L）。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Divider()

                settingsSection(title: "访达") {
                    Toggle("解锁后自动在访达中打开文件空间", isOn: $openFinderOnUnlock)
                        .font(.system(size: 13))

                    Text("关闭后，解锁文件空间时不会自动打开访达窗口，需手动打开。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Divider()

                settingsSection(title: "启动") {
                    Toggle("登录时自动启动 Hello Privacy", isOn: $launchAtLogin)
                        .font(.system(size: 13))
                        .onChange(of: launchAtLogin) { _, newValue in
                            if #available(macOS 13.0, *) {
                                do {
                                    if newValue {
                                        try SMAppService.mainApp.register()
                                    } else {
                                        try SMAppService.mainApp.unregister()
                                    }
                                } catch {
                                    launchAtLogin = !newValue
                                }
                            }
                        }
                        .onAppear {
                            if #available(macOS 13.0, *) {
                                launchAtLogin = SMAppService.mainApp.status == .enabled
                            }
                        }
                }

                Divider()

                settingsSection(title: "退出") {
                    Toggle("退出时确认锁定", isOn: $confirmBeforeQuit)
                        .font(.system(size: 13))

                    Text("开启后，退出应用前会弹出确认对话框，防止意外退出。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(24)
            .disabled(!isUnlocked)
            .opacity(isUnlocked ? 1 : 0.6)
        }
    }

    private var securityTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if !isUnlocked {
                    lockedHint
                }

                settingsSection(title: "修改密码") {
                    Text("修改文件空间的加密密码。需要验证当前密码，所有文件将使用新密码重新加密。")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    Button("修改密码...") {
                        onChangePassword()
                    }
                }

                Divider()

                settingsSection(title: "安全擦除") {
                    HStack {
                        Text("覆写次数：")
                            .font(.system(size: 13))

                        Picker("", selection: $secureDeletePasses) {
                            ForEach(SecureDeletePassesOption.allCases) { option in
                                Text(option.displayName).tag(option.rawValue)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 160)
                    }

                    Text("锁定文件空间时，临时文件会被随机数据覆写后删除。由于 APFS/SSD 的写时复制与磨损均衡，覆写不能保证物理擦除，建议同时开启 FileVault。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Divider()

                settingsSection(title: "密码保护") {
                    HStack {
                        Text("允许错误次数：")
                            .font(.system(size: 13))

                        Picker("", selection: $maxPasswordAttempts) {
                            ForEach(MaxAttemptsOption.allCases) { option in
                                Text(option.displayName).tag(option.rawValue)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 100)
                    }

                    HStack {
                        Text("错误锁定时长：")
                            .font(.system(size: 13))

                        Picker("", selection: $lockoutDuration) {
                            ForEach(LockoutDurationOption.allCases) { option in
                                Text(option.displayName).tag(option.rawValue)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 100)
                    }

                    Text("连续输错密码达到允许次数后，需要等待锁定时长才能再次尝试。")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Divider()

                settingsSection(title: "重置密码") {
                    Text("重置密码将删除文件空间中的所有数据，此操作不可恢复。")
                        .font(.system(size: 12))
                        .foregroundColor(Color(nsColor: .systemRed).opacity(0.8))
                        .fixedSize(horizontal: false, vertical: true)

                    Button("重置密码...") {
                        onResetPassword()
                    }
                    .foregroundColor(.red)
                }
            }
            .padding(24)
            .disabled(!isUnlocked)
            .opacity(isUnlocked ? 1 : 0.6)
        }
    }

    @ViewBuilder
    private func settingsSection<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
            content()
        }
    }

    private var lockedHint: some View {
        HStack(spacing: 6) {
            Image(systemName: "lock.fill")
                .font(.system(size: 11))
            Text("解锁文件空间后可修改此页设置")
                .font(.system(size: 12))
        }
        .foregroundColor(.secondary)
        .padding(.bottom, 4)
    }
}
