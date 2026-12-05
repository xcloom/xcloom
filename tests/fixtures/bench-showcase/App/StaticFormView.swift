import SwiftUI

enum BenchShowcaseLogic {
    static func normalizedTitle(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "Untitled Session" : trimmed
    }

    static func formattedSummary(title: String, itemCount: Int, remindersEnabled: Bool) -> String {
        let cleanTitle = normalizedTitle(title)
        let suffix = remindersEnabled ? "reminders on" : "reminders off"
        return "\(cleanTitle): \(max(0, itemCount)) items (\(suffix))"
    }
}

struct StaticFormView: View {
    @State private var sessionTitle: String = "Daily Check"
    @State private var itemCount: Int = 3
    @State private var remindersEnabled: Bool = true
    @State private var submittedSummary: String = ""

    private var summaryText: String {
        BenchShowcaseLogic.formattedSummary(
            title: sessionTitle,
            itemCount: itemCount,
            remindersEnabled: remindersEnabled
        )
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Static Form")
                        .font(.title2.bold())
                        .accessibilityIdentifier("form_heading")

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Session Title")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        TextField("Session title", text: $sessionTitle)
                            .textFieldStyle(.roundedBorder)
                            .accessibilityIdentifier("session_title_field")
                    }

                    Toggle("Enable Reminders", isOn: $remindersEnabled)
                        .frame(minHeight: 44)
                        .accessibilityIdentifier("reminders_toggle")

                    Stepper("Items: \(itemCount)", value: $itemCount, in: 1...20)
                        .frame(minHeight: 44)
                        .accessibilityIdentifier("items_stepper")

                    Text(summaryText)
                        .font(.body)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemBackground))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                        .accessibilityIdentifier("live_summary_label")

                    Button {
                        submittedSummary = summaryText
                    } label: {
                        Text("Record Snapshot")
                            .frame(maxWidth: .infinity, minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("submit_form_btn")

                    if !submittedSummary.isEmpty {
                        Text("Recorded: \(submittedSummary)")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .accessibilityIdentifier("recorded_summary_label")
                    }
                }
                .padding(20)
            }
            .navigationTitle("BenchShowcase")
        }
    }
}
