import Foundation

public enum Greeting {
    public static func text() -> String {
        let url = Bundle(for: Marker.self).url(forResource: "greeting", withExtension: "txt")
        return url.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "missing"
    }
}

final class Marker {}
