import WidgetKit
import SwiftUI
import ActivityKit

@main
struct KitchenWidgetsBundle: WidgetBundle {
    var body: some Widget {
        KitchenWidget()
        KitchenLiveActivity()
    }
}

struct Entry: TimelineEntry { let date: Date }

struct Provider: TimelineProvider {
    func placeholder(in context: Context) -> Entry { Entry(date: .now) }
    func getSnapshot(in context: Context, completion: @escaping (Entry) -> Void) { completion(Entry(date: .now)) }
    func getTimeline(in context: Context, completion: @escaping (Timeline<Entry>) -> Void) {
        completion(Timeline(entries: [Entry(date: .now)], policy: .never))
    }
}

struct KitchenWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "KitchenWidget", provider: Provider()) { entry in
            Text(entry.date, style: .time).containerBackground(.fill, for: .widget)
        }
        .configurationDisplayName("Kitchen")
    }
}

struct KitchenActivityAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable { var step: Int }
    var name: String
}

struct KitchenLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: KitchenActivityAttributes.self) { context in
            Text("Step \(context.state.step)")
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.center) { Text(context.attributes.name) }
            } compactLeading: { Text("K") } compactTrailing: { Text("\(context.state.step)") } minimal: { Text("K") }
        }
    }
}
