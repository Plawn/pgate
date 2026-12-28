// Short-lived companion of pyle-agent. stdout is a private readiness pipe.
import AppKit
import LocalAuthentication

guard (3...4).contains(CommandLine.arguments.count),
      ["verify", "skip"].contains(CommandLine.arguments[1]),
      ["watch", "once"].contains(CommandLine.arguments[2]) else { exit(2) }

let watch = CommandLine.arguments[2] == "watch"
let prompt = CommandLine.arguments.count == 4
    ? CommandLine.arguments[3] : "Unlock pyle-agent for database access"
let parent = getppid()
func active() -> Bool {
    guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
          session[kCGSessionOnConsoleKey as String] as? Bool == true,
          session[kCGSessionLoginDoneKey as String] as? Bool == true else { return false }
    return session["CGSSessionScreenIsLocked"] as? Bool != true && getppid() == parent
}
func ready() {
    guard active() else { exit(1) }
    FileHandle.standardOutput.write(Data("READY".utf8))
    if !watch { exit(0) }
}

let workspace = NSWorkspace.shared.notificationCenter
for name in [NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.willSleepNotification] {
    _ = workspace.addObserver(forName: name, object: nil, queue: .main) { _ in exit(1) }
}
let lock = Notification.Name("com.apple.screenIsLocked")
_ = DistributedNotificationCenter.default().addObserver(forName: lock, object: nil, queue: .main) { _ in exit(1) }
_ = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
    if !active() { exit(1) }
}
guard active() else { exit(1) }
let context = LAContext()
if CommandLine.arguments[1] == "verify" {
    context.localizedFallbackTitle = ""
    let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
    guard context.canEvaluatePolicy(policy, error: nil), context.biometryType == .touchID else { exit(1) }
    context.evaluatePolicy(policy, localizedReason: prompt) { ok, _ in
        DispatchQueue.main.async {
            guard ok else { exit(1) }
            ready()
        }
    }
} else {
    ready()
}
RunLoop.main.run()
exit(1)
