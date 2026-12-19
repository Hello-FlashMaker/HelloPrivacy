import SwiftUI

struct PasswordVerifyView: View {
    @State private var password: String = ""
    @State private var errorMessage: String?
    @State private var isLockedOut: Bool = false
    @State private var lockoutCountdown: Int = 0
    @State private var timer: Timer?

    let passwordManager = PasswordManager.shared

    var onUnlock: ((String) -> Void)?
    var onReset: (() -> Void)?

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.fill")
                .font(.system(size: 48))
                .foregroundColor(.accentColor)
                .padding(.top, 30)

            Text("Hello Privacy")
                .font(.title)
                .fontWeight(.bold)

            Text("请输入密码解锁文件空间")
                .font(.headline)
                .foregroundColor(.secondary)

            VStack(alignment: .leading, spacing: 12) {
                SecureField("请输入密码", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .disabled(isLockedOut)
                    .onSubmit {
                        if !isLockedOut {
                            verifyPassword()
                        }
                    }

                if let errorMessage = errorMessage {
                    HStack {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(.red)
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundColor(.red)
                    }
                }

                if isLockedOut {
                    HStack {
                        Image(systemName: "clock.fill")
                            .foregroundColor(.orange)
                        Text("已锁定，请等待 \(lockoutCountdown) 秒")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                }
            }
            .padding(.horizontal, 40)

            HStack(spacing: 16) {
                Button("重置密码") {
                    onReset?()
                }
                .foregroundColor(.red)

                Button("解锁") {
                    verifyPassword()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || isLockedOut)
            }
            .padding(.bottom, 30)
        }
        .frame(width: 380, height: 350)
        .onAppear {
            checkLockoutState()
        }
        .onDisappear {
            timer?.invalidate()
        }
    }

    private func verifyPassword() {
        guard !passwordManager.isLockedOut() else {
            checkLockoutState()
            return
        }

        if passwordManager.verifyPassword(password) {
            passwordManager.resetAttempts()
            errorMessage = nil
            onUnlock?(password)
        } else {
            let locked = passwordManager.recordFailedAttempt()
            let remaining = passwordManager.remainingAttempts()

            if locked {
                checkLockoutState()
            } else {
                errorMessage = "密码错误，还剩 \(remaining) 次尝试机会"
            }
            password = ""
        }
    }

    private func checkLockoutState() {
        isLockedOut = passwordManager.isLockedOut()
        if isLockedOut {
            lockoutCountdown = passwordManager.remainingLockoutSeconds()
            errorMessage = nil
            startCountdownTimer()
        }
    }

    private func startCountdownTimer() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
            DispatchQueue.main.async {
                lockoutCountdown = passwordManager.remainingLockoutSeconds()
                if lockoutCountdown <= 0 {
                    isLockedOut = false
                    timer?.invalidate()
                }
            }
        }
    }
}
