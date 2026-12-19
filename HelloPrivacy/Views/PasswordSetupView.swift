import SwiftUI

struct PasswordSetupView: View {
    @State private var password: String = ""
    @State private var confirmPassword: String = ""
    @State private var strength: PasswordStrength = .weak
    @State private var showMismatchError: Bool = false
    @State private var showWeakError: Bool = false

    var onComplete: ((String) -> Void)?
    var onCancel: (() -> Void)?

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 48))
                .foregroundColor(.accentColor)
                .padding(.top, 20)

            Text("Hello Privacy")
                .font(.title)
                .fontWeight(.bold)

            Text("设置文件空间密码")
                .font(.headline)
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
                    Group {
                        requirementRow("至少8个字符", met: password.count >= 8)
                        requirementRow("建议包含大小写字母、数字和特殊字符",
                                      met: strength >= .medium)
                    }
                }
                .padding(.top, 4)
            }
            .padding(.horizontal, 30)

            HStack(spacing: 16) {
                Button("取消") {
                    onCancel?()
                }
                .keyboardShortcut(.cancelAction)

                Button("创建文件空间") {
                    createVault()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || confirmPassword.isEmpty)
            }
            .padding(.bottom, 20)
        }
        .frame(width: 400, height: 500)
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
