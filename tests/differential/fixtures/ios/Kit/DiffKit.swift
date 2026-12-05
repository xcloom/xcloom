import Foundation

public enum DiffKit {
    @inline(never)
    public static func greeting(for name: String) -> String {
        "Hello, \(name) (\(Bundle(for: Marker.self).bundleIdentifier ?? "?"))"
    }
}

final class Marker {}
