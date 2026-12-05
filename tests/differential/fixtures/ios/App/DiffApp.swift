import DiffKit
import SwiftUI

@main
struct DiffApp: App {
    var body: some Scene {
        WindowGroup {
            VStack(spacing: 12) {
                Text(DiffKit.greeting(for: "differential"))
                Image("Photo")
                Image("VectorPDF")
                Image("VectorSVG")
                Image("Localized")
                Image(systemName: "star")
                Image("star.circle.diff")
                Color("Brand").frame(width: 40, height: 20)
                Color("WideP3").frame(width: 40, height: 20)
            }
        }
    }
}
