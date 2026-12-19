import SwiftUI

struct PasswordResetView: View {
    @State private var confirmText: String = ""
    @State private var isConfirmed: Bool = false

    var onConfirmReset: (() -> Void)?
    var onCancel: (() -> Void)?

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 48))
                .foregroundColor(.red)
                .padding(.top, 20)

            Text("重置密码")
                .font(.title2)
                .fontWeight(.bold)

            VStack(spacing: 8) {
                Text("重置密码将清空文件空间中的所有文件！")
                    .font(.body)
                    .foregroundColor(.red)
                    .fontWeight(.semibold)

                Text("此操作不可撤销！")
                    .font(.body)
                    .foregroundColor(.red)
            }
            .padding(.horizontal, 20)

            VStack(alignment: .leading, spacing: 4) {
                Text("请输入\"重置\"以确认操作")
                    .font(.caption)
                    .foregroundColor(.secondary)
                TextField("输入\"重置\"", text: $confirmText)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: confirmText) { _, newValue in
                        isConfirmed = newValue == "重置"
                    }
            }
            .padding(.horizontal, 40)

            HStack(spacing: 16) {
                Button("取消") {
                    onCancel?()
                }
                .keyboardShortcut(.cancelAction)

                Button("确认重置") {
                    if isConfirmed {
                        onConfirmReset?()
                    }
                }
                .disabled(!isConfirmed)
                .foregroundColor(.white)
                .buttonStyle(.borderedProminent)
                .tint(.red)
            }
            .padding(.bottom, 20)
        }
        .frame(width: 380, height: 340)
    }
}
