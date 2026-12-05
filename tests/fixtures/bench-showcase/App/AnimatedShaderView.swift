import ShowcaseShaders
import SwiftUI

struct AnimatedShaderView: View {
    @State private var amplitude: Double = 0.6
    private let startDate = Date()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Metal Shader Preview")
                        .font(.title2.bold())
                        .accessibilityIdentifier("shader_heading")

                    TimelineView(.animation) { timeline in
                        let elapsed = timeline.date.timeIntervalSince(startDate)
                        let uniforms = ShowcaseShaders.makeUniforms(
                            elapsedSeconds: elapsed,
                            amplitude: amplitude
                        )
                        RoundedRectangle(cornerRadius: 16)
                            .fill(
                                LinearGradient(
                                    colors: [.blue, .teal, .indigo],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                            .frame(height: 180)
                            .colorEffect(ShowcaseShaders.rippleTint(uniforms: uniforms))
                            .overlay(alignment: .bottomLeading) {
                                Text("RippleShader.metal")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.white)
                                    .padding(12)
                            }
                            .accessibilityIdentifier("shader_canvas")
                    }

                    HStack(spacing: 12) {
                        Button("Low") { amplitude = 0.25 }
                            .buttonStyle(.bordered)
                            .frame(minWidth: 44, minHeight: 44)
                            .accessibilityIdentifier("amplitude_low_btn")
                        Button("Medium") { amplitude = 0.6 }
                            .buttonStyle(.bordered)
                            .frame(minWidth: 44, minHeight: 44)
                            .accessibilityIdentifier("amplitude_mid_btn")
                        Button("High") { amplitude = 1.0 }
                            .buttonStyle(.bordered)
                            .frame(minWidth: 44, minHeight: 44)
                            .accessibilityIdentifier("amplitude_high_btn")
                    }

                    NavigationLink {
                        ShaderDetailView(amplitude: amplitude)
                    } label: {
                        Text("Inspect Shader Parameters")
                            .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("shader_detail_link")
                }
                .padding(20)
            }
            .navigationTitle("Shader")
        }
    }
}

struct ShaderDetailView: View {
    let amplitude: Double

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Shader Parameters")
                .font(.title3.bold())
                .accessibilityIdentifier("shader_detail_heading")
            Text(String(format: "Active amplitude: %.2f", amplitude))
                .font(.body.monospaced())
                .accessibilityIdentifier("shader_detail_amplitude")
            Text("Compiled from Packages/ShowcaseShaders/Sources/ShowcaseShaders/RippleShader.metal.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            Spacer()
        }
        .padding(20)
        .navigationTitle("Details")
    }
}
