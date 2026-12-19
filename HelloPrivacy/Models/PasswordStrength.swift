import Foundation
import AppKit

enum PasswordStrength: Int, Comparable {
    case weak = 0
    case medium = 1
    case strong = 2

    static func < (lhs: PasswordStrength, rhs: PasswordStrength) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    var localizedName: String {
        switch self {
        case .weak: return "弱"
        case .medium: return "中"
        case .strong: return "强"
        }
    }

    var color: NSColor {
        switch self {
        case .weak: return .systemRed
        case .medium: return .systemOrange
        case .strong: return .systemGreen
        }
    }

    var progress: Double {
        switch self {
        case .weak: return 0.33
        case .medium: return 0.66
        case .strong: return 1.0
        }
    }

    static func evaluate(_ password: String) -> PasswordStrength {
        let length = password.count
        let minLen = AppConstants.minPasswordLength
        guard length >= minLen else { return .weak }

        var typeCount = 0
        let hasLowercase = password.range(of: "[a-z]", options: .regularExpression) != nil
        let hasUppercase = password.range(of: "[A-Z]", options: .regularExpression) != nil
        let hasDigit = password.range(of: "[0-9]", options: .regularExpression) != nil
        let hasSpecial = password.range(of: "[^a-zA-Z0-9]", options: .regularExpression) != nil

        if AppConstants.requireSpecialChars && !hasSpecial {
            return .weak
        }

        if hasLowercase { typeCount += 1 }
        if hasUppercase { typeCount += 1 }
        if hasDigit { typeCount += 1 }
        if hasSpecial { typeCount += 1 }

        if length >= minLen + 4 && typeCount >= 3 {
            return .strong
        } else if length >= minLen + 2 && typeCount >= 2 {
            return .medium
        }

        return .weak
    }
}
