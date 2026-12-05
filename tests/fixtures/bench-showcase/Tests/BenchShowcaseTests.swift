import ShowcaseShaders
import Testing
@testable import BenchShowcase

struct BenchShowcaseTests {
    @Test
    func formatsSummaryWithCount() {
        let summary = BenchShowcaseLogic.formattedSummary(
            title: "Sprint",
            itemCount: 4,
            remindersEnabled: true
        )
        #expect(summary == "Sprint: 4 items (reminders on)")
    }

    @Test
    func normalizesDisplayTitle() {
        #expect(BenchShowcaseLogic.normalizedTitle("   ") == "Untitled Session")
        #expect(BenchShowcaseLogic.normalizedTitle("  Review  ") == "Review")
    }

    @Test
    func buildsShaderUniforms() {
        let uniforms = ShowcaseShaders.makeUniforms(elapsedSeconds: -2.0, amplitude: 1.8)
        #expect(uniforms.time == 0.0)
        #expect(uniforms.amplitude == 1.0)
    }

    @Test
    func executesShowcaseSummaryIntent() async throws {
        var intent = ShowcaseSummaryIntent()
        intent.sessionTitle = "Release"
        intent.itemCount = 2
        let result = try await intent.perform()
        #expect(result.value == "Release: 2 items (reminders on)")
    }
}
