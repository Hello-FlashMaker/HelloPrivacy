import Foundation
import AppKit

class SessionManager {
    static let shared = SessionManager()

    private var idleTimer: Timer?
    private var lastActivityDate: Date = Date()
    private var eventMonitor: Any?
    private var localEventMonitor: Any?
    private var workspaceObservers: [NSObjectProtocol] = []
    private var distributedObservers: [NSObjectProtocol] = []

    var onAutoLock: (() -> Void)?

    private init() {}

    func startMonitoring() {
        stopMonitoring()
        lastActivityDate = Date()

        eventMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.mouseMoved, .keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]
        ) { [weak self] _ in
            self?.recordActivity()
        }

        localEventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.mouseMoved, .keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]
        ) { [weak self] event in
            self?.recordActivity()
            return event
        }

        idleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            self?.checkIdleTimeout()
        }

        let center = NSWorkspace.shared.notificationCenter
        let lockNames: [Notification.Name] = [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ]
        for name in lockNames {
            let token = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.onAutoLock?()
            }
            workspaceObservers.append(token)
        }

        let distributed = DistributedNotificationCenter.default()
        let screenLockNames = ["com.apple.screenIsLocked", "com.apple.sessionDidResignActive"]
        for name in screenLockNames {
            let token = distributed.addObserver(forName: Notification.Name(name), object: nil, queue: .main) { [weak self] _ in
                self?.onAutoLock?()
            }
            distributedObservers.append(token)
        }
    }

    func stopMonitoring() {
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
            eventMonitor = nil
        }
        if let monitor = localEventMonitor {
            NSEvent.removeMonitor(monitor)
            localEventMonitor = nil
        }
        idleTimer?.invalidate()
        idleTimer = nil
        let center = NSWorkspace.shared.notificationCenter
        for token in workspaceObservers {
            center.removeObserver(token)
        }
        workspaceObservers.removeAll()
        let distributed = DistributedNotificationCenter.default()
        for token in distributedObservers {
            distributed.removeObserver(token)
        }
        distributedObservers.removeAll()
    }

    func recordActivity() {
        lastActivityDate = Date()
    }

    private func checkIdleTimeout() {
        let timeout = AppConstants.autoLockTimeoutSeconds
        guard timeout > 0 else { return } // "永不"锁定
        let idleDuration = Date().timeIntervalSince(lastActivityDate)
        if idleDuration >= timeout {
            DispatchQueue.main.async { [weak self] in
                self?.onAutoLock?()
            }
        }
    }
}
