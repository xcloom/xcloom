import SwiftUI

@main
struct BenchShowcaseApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                StaticFormView()
                    .tabItem {
                        Label("Form", systemImage: "checklist")
                            .accessibilityIdentifier("tab_form")
                    }

                AnimatedShaderView()
                    .tabItem {
                        Label("Shader", systemImage: "waveform.path.ecg")
                            .accessibilityIdentifier("tab_shader")
                    }
            }
        }
    }
}
