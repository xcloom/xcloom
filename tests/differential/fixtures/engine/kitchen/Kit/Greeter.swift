import Foundation

public struct Greeter: Sendable {
    public init() {}
    public func greeting(for name: String) -> String { "Hello, \(name)" }
}
