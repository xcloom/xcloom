import SwiftUI
import SwiftData
import KitchenKit
import ActivityKit
import AppIntents

@main
struct KitchenApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    @State private var count = 0
    var body: some View {
        VStack(spacing: 12) {
            Text(Greeter().greeting(for: "Kitchen"))
            Text(.welcome)
            Button("Count \(count)") { count += 1 }
                .tint(Color.brand)
        }
        .onAppear { startActivityIfRequested() }
    }

    private func startActivityIfRequested() {
        guard ProcessInfo.processInfo.arguments.contains("-start-activity") else { return }
        let attrs = KitchenActivityAttributes(name: "Kitchen")
        _ = try? Activity.request(
            attributes: attrs,
            content: .init(state: .init(step: 1), staleDate: nil)
        )
    }
}

struct OpenKitchenIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Kitchen"
    func perform() async throws -> some IntentResult { .result() }
}

struct KitchenShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: OpenKitchenIntent(), phrases: ["Open \(.applicationName)"], shortTitle: "Open", systemImageName: "fork.knife")
    }
}
