import AppIntents

struct ShowcaseSummaryIntent: AppIntent {
    static var title: LocalizedStringResource = "Summarize BenchShowcase"
    static var description = IntentDescription("Returns a formatted BenchShowcase status summary.")

    @Parameter(title: "Title", default: "Daily Check")
    var sessionTitle: String

    @Parameter(title: "Item Count", default: 3)
    var itemCount: Int

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let summary = BenchShowcaseLogic.formattedSummary(
            title: sessionTitle,
            itemCount: itemCount,
            remindersEnabled: true
        )
        return .result(value: summary)
    }
}
