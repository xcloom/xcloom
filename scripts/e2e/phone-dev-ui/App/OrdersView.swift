import SwiftUI
import UIKit

/// A SwiftUI page: list rows with labels and badges and no accessibility identifiers or source
/// tags, so a pin on it can only be named from the accessibility elements SwiftUI exposes. The
/// Account fields hold known secrets (`OrdersView.passwordSentinel`, `codeSentinel`) that a pin
/// on them must never carry.
struct OrdersView: View {
    static let passwordSentinel = "pw-Sentinel-7Q4p"
    static let codeSentinel = "otp-482913-otp"
    @State private var password = OrdersView.passwordSentinel
    @State private var code = OrdersView.codeSentinel

    var body: some View {
        List {
            Section("Today") {
                Button {} label: { Label("New Orders", systemImage: "bag") }
                    .badge(3)
                Button {} label: { Label("Truck", systemImage: "box.truck") }
                Button {} label: { Label("Donut Editor", systemImage: "circle.circle") }
            }
            Section("Insights") {
                Button {} label: { Label("Top 5 Donuts", systemImage: "chart.bar") }
                Button {} label: { Label("Cities", systemImage: "map") }
            }
            Section("Account") {
                SecureField("Password", text: $password)
                TextField("One-time code", text: $code)
                    .textContentType(.oneTimeCode)
            }
        }
    }
}

enum OrdersPage {
    @MainActor static func make() -> UIViewController {
        let host = UIHostingController(rootView: OrdersView())
        host.title = "Orders"
        return host
    }
}
