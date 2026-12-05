// Selector probe for `xcloom sim tap` / `sim assert` selector resolution.
//
// The main screen has two visible buttons labelled "Continue", a third "Continue" far below
// the fold, and buttons that present a sheet (with its own "Continue"), an alert (at once, or
// four seconds later so a `sim tree` snapshot can be taken first), a confirmation dialog, a
// same-window opaque overlay without an accessibility container, and opaque cards exposed as
// an accessibility container with and without the `.isModal` trait. Every tap writes the
// tapped button's name into the text with identifier "probe.last", so a test can read back
// which control a selector reached.

import SwiftUI

@main
struct SelectProbeApp: App {
    var body: some Scene {
        WindowGroup { ProbeScreen() }
    }
}

struct ProbeScreen: View {
    @State private var last = "none"
    @State private var showSheet = false
    @State private var showAlert = false
    @State private var showDialog = false
    @State private var showOverlay = false
    @State private var showModalCard = false
    @State private var showGroupCard = false

    var body: some View {
        ZStack {
            ScrollView {
                VStack(spacing: 16) {
                    Text("last=\(last)").accessibilityIdentifier("probe.last")
                    Button("Continue") { last = "main-a" }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("main.continue.a")
                    Button("Continue") { last = "main-b" }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("main.continue.b")
                    Button("Show Sheet") { showSheet = true }
                    Button("Show Alert") { showAlert = true }
                    Button("Show Alert Later") {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 4) { showAlert = true }
                    }
                    Button("Show Dialog") { showDialog = true }
                    Button("Show Overlay") { showOverlay = true }
                    Button("Show Modal Card") { showModalCard = true }
                    Button("Show Group Card") { showGroupCard = true }
                    Color.clear.frame(height: 1600)
                    Button("Continue") { last = "below-fold" }
                        .accessibilityIdentifier("main.continue.c")
                }
                .padding(.top, 40)
                .frame(maxWidth: .infinity)
            }
            if showOverlay {
                VStack(spacing: 16) {
                    Text("Overlay card")
                    Button("Dismiss Overlay") {
                        last = "overlay-dismiss"
                        showOverlay = false
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(.systemBackground))
                .accessibilityIdentifier("probe.overlay")
            }
            if showModalCard {
                card(id: "probe.modalcard", close: { showModalCard = false })
                    .accessibilityAddTraits(.isModal)
            }
            if showGroupCard {
                card(id: "probe.groupcard", close: { showGroupCard = false })
            }
        }
        .sheet(isPresented: $showSheet) {
            VStack(spacing: 16) {
                Text("Sheet")
                Button("Continue") { last = "sheet" }
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("sheet.continue")
                Button("Close Sheet") { showSheet = false }
            }
            .presentationDetents([.medium])
        }
        .alert("Probe alert", isPresented: $showAlert) {
            Button("OK") { last = "alert-ok" }
        }
        .confirmationDialog("Probe dialog", isPresented: $showDialog, titleVisibility: .visible) {
            Button("Pick") { last = "dialog-pick" }
        }
    }

    /// An opaque full-screen card drawn in the same window as the main screen, exposed to
    /// accessibility as one container with its own "Continue" button.
    private func card(id: String, close: @escaping () -> Void) -> some View {
        VStack(spacing: 16) {
            Text("Card")
            Button("Continue") { last = "\(id)-continue" }
                .buttonStyle(.borderedProminent)
            Button("Close Card") { close() }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemBackground))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(id)
    }
}
