import Foundation

public enum DiffMacKit {
    @inline(never)
    public static func banner() -> String {
        "DiffMac \(ProcessInfo.processInfo.operatingSystemVersionString)"
    }
}
