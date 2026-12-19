import SwiftUI

struct OnboardingView: View {
    @Environment(\.colorScheme) private var colorScheme

    @State private var currentPage: Int = 0

    @State private var password: String = ""
    @State private var confirmPassword: String = ""
    @State private var strength: PasswordStrength = .weak
    @State private var showMismatchError: Bool = false
    @State private var showWeakError: Bool = false

    @State private var iconScale: CGFloat = 0.5
    @State private var iconOpacity: Double = 0
    @State private var contentAppeared: Bool = false
    @State private var cardsAppeared: [Bool] = Array(repeating: false, count: 4)

    var onComplete: ((String) -> Void)?
    var onCancel: (() -> Void)?

    var body: some View {
        ZStack {
            backgroundLayer
            VStack(spacing: 0) {
                TabView(selection: $currentPage) {
                    welcomePage
                        .tabItem { Label("欢迎", systemImage: "hand.wave") }
                        .tag(0)
                    fileSpacePage
                        .tabItem { Label("文件空间", systemImage: "square.grid.3x3.square") }
                        .tag(1)
                    securityPage
                        .tabItem { Label("安全", systemImage: "shield.checkerboard") }
                        .tag(2)
                    passwordSetupPage
                        .tabItem { Label("开始", systemImage: "key") }
                        .tag(3)
                }
                .padding(.top, 4)
                .padding(.bottom, 4)

                bottomButtons
                    .padding(.horizontal, 40)
                    .padding(.bottom, 18)
            }
        }
        .frame(width: 600, height: 520)
        .onAppear {
            withAnimation(.spring(response: 0.6, dampingFraction: 0.7)) {
                iconScale = 1.0
                iconOpacity = 1.0
            }
            withAnimation(.easeOut(duration: 0.5).delay(0.2)) {
                contentAppeared = true
            }
        }
    }

    private var backgroundLayer: some View {
        ZStack {
            LinearGradient(
                colors: colorScheme == .dark
                    ? [Color(nsColor: .windowBackgroundColor), Color(nsColor: .controlBackgroundColor)]
                    : [Color(white: 0.97), Color(white: 0.93)],
                startPoint: .top, endPoint: .bottom
            )
            Ellipse()
                .fill(
                    RadialGradient(
                        colors: [
                            Color.accentColor.opacity(colorScheme == .dark ? 0.1 : 0.08),
                            Color.clear
                        ],
                        center: .center, startRadius: 0, endRadius: 200
                    )
                )
                .frame(width: 400, height: 260)
                .offset(y: -140)
        }
    }

    private var welcomePage: some View {
        VStack(spacing: 16) {
            Spacer()

            ZStack {
                RoundedRectangle(cornerRadius: 22, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color.accentColor.opacity(0.15), Color.accentColor.opacity(0.05)],
                            startPoint: .topLeading, endPoint: .bottomTrailing
                        )
                    )
                    .frame(width: 96, height: 96)

                Group {
                    if let appIcon = NSApp.applicationIconImage {
                        Image(nsImage: appIcon)
                            .resizable()
                            .aspectRatio(contentMode: .fit)
                    } else {
                        Image(systemName: "lock.shield.fill")
                            .font(.system(size: 48))
                            .foregroundColor(.accentColor)
                    }
                }
                .frame(width: 80, height: 80)
            }
            .shadow(color: Color.accentColor.opacity(0.2), radius: 16, y: 6)
            .scaleEffect(iconScale)
            .opacity(iconOpacity)

            Text("欢迎使用 Hello Privacy")
                .font(.system(size: 26, weight: .bold, design: .rounded))
                .opacity(contentAppeared ? 1 : 0)

            Text("您的私密加密文件空间")
                .font(.system(size: 15, weight: .bold))
                .foregroundColor(.accentColor)
                .opacity(contentAppeared ? 1 : 0)

            Text("Hello Privacy 在您的 Mac 上创建一个加密文件空间。\n解锁后，文件直接在访达中打开，\n锁定时自动重新加密，只有您能访问。")
                .font(.system(size: 13))
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .lineSpacing(4)
                .padding(.horizontal, 50)
                .opacity(contentAppeared ? 1 : 0)

            Spacer()
        }
    }

    private var fileSpacePage: some View {
        VStack(spacing: 14) {
            Spacer().frame(height: 24)

            Text("您的文件空间")
                .font(.system(size: 22, weight: .bold, design: .rounded))

            Text("在访达中自由操作，锁定后坚不可摧")
                .font(.system(size: 13))
                .foregroundColor(.secondary)

            Spacer().frame(height: 6)

            VStack(spacing: 10) {
                infoCard(
                    index: 0,
                    icon: "lock.open.fill",
                    iconColor: .blue,
                    title: "解锁即用",
                    description: "输入密码后，加密文件自动解密到本地文件夹，在访达中直接打开"
                )
                infoCard(
                    index: 1,
                    icon: "folder.badge.gearshape",
                    iconColor: .indigo,
                    title: "访达原生体验",
                    description: "用访达管理文件：创建文件夹、重命名、拖拽、用任何应用打开编辑"
                )
                infoCard(
                    index: 2,
                    icon: "arrow.triangle.branch",
                    iconColor: .orange,
                    title: "随身迁移",
                    description: "将整个文件空间导出为 .hpvault 加密归档，跨设备传输或作为安全备份"
                )
                infoCard(
                    index: 3,
                    icon: "lock.badge.clock",
                    iconColor: .purple,
                    title: "智能守护",
                    description: "锁定时自动重新加密并随机覆写清理临时文件（受 APFS/SSD 限制，建议开启 FileVault），支持闲置与休眠/锁屏自动锁定"
                )
            }
            .padding(.horizontal, 40)

            Spacer()
        }
        .onAppear { triggerCardsAnimation() }
    }

    private var securityPage: some View {
        VStack(spacing: 14) {
            Spacer().frame(height: 24)

            Text("文件空间如何保护您")
                .font(.system(size: 22, weight: .bold, design: .rounded))

            Text("三层防线，确保文件空间坚不可摧")
                .font(.system(size: 13))
                .foregroundColor(.secondary)

            Spacer().frame(height: 10)

            VStack(spacing: 14) {
                protectCard(
                    number: "1",
                    color: .blue,
                    title: "军事级加密",
                    description: "文件空间中的每个文件都使用 AES-256-GCM 独立分块加密，口令经 PBKDF2-HMAC-SHA256 慢速派生。即使文件被复制走，没有口令也无法打开。"
                )
                protectCard(
                    number: "2",
                    color: .green,
                    title: "密码零存储",
                    description: "您的密码不会被保存在任何地方。仅通过 macOS Keychain 存储哈希摘要，受 Apple 芯片级安全模块保护。"
                )
                protectCard(
                    number: "3",
                    color: .orange,
                    title: "完全本地",
                    description: "文件空间完全运行在您的 Mac 上，没有服务器、没有云端、没有网络请求。您的数据永远不会离开这台电脑。"
                )
            }
            .padding(.horizontal, 40)

            Spacer()
        }
    }

    private func infoCard(index: Int, icon: String, iconColor: Color, title: String, description: String) -> some View {
        HStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(iconColor.opacity(0.12))
                    .frame(width: 38, height: 38)
                Image(systemName: icon)
                    .font(.system(size: 17, weight: .medium))
                    .foregroundColor(iconColor)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                Text(description)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .lineLimit(2)
            }
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(colorScheme == .dark
                      ? Color.white.opacity(0.04)
                      : Color.white.opacity(0.7))
                .shadow(color: Color.black.opacity(0.04), radius: 4, y: 2)
        )
        .opacity(cardsAppeared.indices.contains(index) && cardsAppeared[index] ? 1 : 0)
        .offset(y: cardsAppeared.indices.contains(index) && cardsAppeared[index] ? 0 : 12)
    }

    private func protectCard(number: String, color: Color, title: String, description: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            ZStack {
                Circle()
                    .fill(color.opacity(0.12))
                    .frame(width: 32, height: 32)
                Text(number)
                    .font(.system(size: 15, weight: .bold, design: .rounded))
                    .foregroundColor(color)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 13, weight: .semibold))
                Text(description)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(colorScheme == .dark
                      ? Color.white.opacity(0.04)
                      : Color.white.opacity(0.7))
                .shadow(color: Color.black.opacity(0.04), radius: 4, y: 2)
        )
    }

    private func triggerCardsAnimation() {
        for i in 0..<4 {
            withAnimation(.spring(response: 0.5, dampingFraction: 0.7).delay(Double(i) * 0.1)) {
                cardsAppeared[i] = true
            }
        }
    }

    private var passwordSetupPage: some View {
        VStack(spacing: 16) {
            Spacer().frame(height: 24)

            Image(systemName: "lock.shield.fill")
                .font(.system(size: 36))
                .foregroundColor(.accentColor)

            Text("设置文件空间密码")
                .font(.system(size: 20, weight: .bold, design: .rounded))

            Text("此密码是打开您的加密文件空间的唯一钥匙")
                .font(.system(size: 12))
                .foregroundColor(.secondary)

            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("密码")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    SecureField("请输入密码", text: $password)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: password) { _, newValue in
                            strength = PasswordStrength.evaluate(newValue)
                            showMismatchError = false
                            showWeakError = false
                        }
                }

                if !password.isEmpty {
                    HStack(spacing: 8) {
                        Text("强度")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        GeometryReader { geometry in
                            ZStack(alignment: .leading) {
                                RoundedRectangle(cornerRadius: 3)
                                    .fill(Color.gray.opacity(0.2))
                                    .frame(height: 6)
                                RoundedRectangle(cornerRadius: 3)
                                    .fill(Color(nsColor: strength.color))
                                    .frame(width: geometry.size.width * strength.progress, height: 6)
                                    .animation(.easeInOut(duration: 0.3), value: strength)
                            }
                        }
                        .frame(height: 6)
                        Text(strength.localizedName)
                            .font(.caption)
                            .foregroundColor(Color(nsColor: strength.color))
                            .frame(width: 20)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("确认密码")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    SecureField("请再次输入密码", text: $confirmPassword)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: confirmPassword) { _, _ in
                            showMismatchError = false
                        }
                }

                if showMismatchError {
                    Text("两次输入的密码不一致")
                        .font(.caption)
                        .foregroundColor(.red)
                }
                if showWeakError {
                    Text("密码强度不足，请设置至少8位密码")
                        .font(.caption)
                        .foregroundColor(.red)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("密码要求：")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    requirementRow("至少8个字符", met: password.count >= 8)
                    requirementRow("建议包含大小写字母、数字和特殊字符", met: strength >= .medium)
                }
                .padding(.top, 4)
            }
            .padding(.horizontal, 60)

            Spacer()
        }
    }

    private func requirementRow(_ text: String, met: Bool) -> some View {
        HStack(spacing: 4) {
            Image(systemName: met ? "checkmark.circle.fill" : "circle")
                .font(.caption)
                .foregroundColor(met ? .green : .gray)
            Text(text)
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }

    private var bottomButtons: some View {
        HStack {
            if currentPage > 0 {
                Button("上一步") {
                    withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) {
                        currentPage -= 1
                    }
                }
                .keyboardShortcut(.cancelAction)
            }

            Spacer()

            if currentPage < 3 {
                Button("下一步") {
                    withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) {
                        currentPage += 1
                    }
                }
                .keyboardShortcut(.defaultAction)
            } else {
                Button("创建文件空间") {
                    createVault()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || confirmPassword.isEmpty)
            }
        }
    }

    private func createVault() {
        guard strength >= .medium && password.count >= 8 else {
            showWeakError = true
            return
        }
        guard password == confirmPassword else {
            showMismatchError = true
            return
        }
        onComplete?(password)
    }
}

#if DEBUG
struct OnboardingView_Previews: PreviewProvider {
    static var previews: some View {
        OnboardingView()
            .frame(width: 600, height: 520)
    }
}
#endif
