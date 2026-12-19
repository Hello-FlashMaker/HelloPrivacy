import SwiftUI

struct ChangePasswordView: View {
    @State private var oldPassword: String = ""
    @State private var newPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var strength: PasswordStrength = .weak
    @State private var showOldPasswordError: Bool = false
    @State private var showMismatchError: Bool = false
    @State private var showWeakError: Bool = false
    @State private var showSamePasswordError: Bool = false

    var onComplete: ((String, String) -> Void)?
    var onCancel: (() -> Void)?

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.rotation")
                .font(.system(size: 48))
                .foregroundColor(.accentColor)
                .padding(.top, 20)

            Text("Hello Privacy")
                .font(.title)
                .fontWeight(.bold)

            Text("修改文件空间密码")
                .font(.headline)
                .foregroundColor(.secondary)

            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("当前密码")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    SecureField("请输入当前密码", text: $oldPassword)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: oldPassword) { _, _ in
                            showOldPasswordError = false
                            showSamePasswordError = false
                        }
                }

                if showOldPasswordError {
                    Text("当前密码不正确")
                        .font(.caption)
                        .foregroundColor(.red)
                }

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    Text("新密码")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    SecureField("请输入新密码", text: $newPassword)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: newPassword) { _, newValue in
                            strength = PasswordStrength.evaluate(newValue)
                            showMismatchError = false
                            showWeakError = false
                            showSamePasswordError = false
                        }
                }

                if !newPassword.isEmpty {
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
                    Text("确认新密码")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    SecureField("请再次输入新密码", text: $confirmPassword)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: confirmPassword) { _, _ in
                            showMismatchError = false
                        }
                }

                if showMismatchError {
                    Text("两次输入的新密码不一致")
                        .font(.caption)
                        .foregroundColor(.red)
                }
                if showWeakError {
                    Text("密码强度不足，请设置至少8位密码")
                        .font(.caption)
                        .foregroundColor(.red)
                }
                if showSamePasswordError {
                    Text("新密码不能与当前密码相同")
                        .font(.caption)
                        .foregroundColor(.red)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("密码要求：")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    requirementRow("至少8个字符", met: newPassword.count >= 8)
                    requirementRow("建议包含大小写字母、数字和特殊字符", met: strength >= .medium)
                }
                .padding(.top, 4)
            }
            .padding(.horizontal, 30)

            HStack(spacing: 16) {
                Button("取消") {
                    onCancel?()
                }
                .keyboardShortcut(.cancelAction)

                Button("确认修改") {
                    changePassword()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(oldPassword.isEmpty || newPassword.isEmpty || confirmPassword.isEmpty)
            }
            .padding(.bottom, 20)
        }
        .frame(width: 400, height: 560)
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

    private func changePassword() {
        guard PasswordManager.shared.verifyPassword(oldPassword) else {
            showOldPasswordError = true
            return
        }

        guard newPassword != oldPassword else {
            showSamePasswordError = true
            return
        }

        guard strength >= .medium && newPassword.count >= 8 else {
            showWeakError = true
            return
        }

        guard newPassword == confirmPassword else {
            showMismatchError = true
            return
        }

        onComplete?(oldPassword, newPassword)
    }
}
