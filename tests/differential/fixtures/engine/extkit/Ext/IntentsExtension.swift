import AppIntents
import ExtensionFoundation

@main
struct IntentsExtension: AppIntentsExtension {}

struct PingIntent: AppIntent {
    static let title: LocalizedStringResource = "Ping"
    func perform() async throws -> some IntentResult { .result() }
}
