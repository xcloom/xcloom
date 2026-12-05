import DiffMacKit
import SwiftUI

@main
struct DiffMacApp: App {
    var body: some Scene {
        WindowGroup {
            VStack {
                Text(DiffMacKit.banner())
                Image("Photo")
                Color("Brand").frame(width: 40, height: 20)
            }
            .padding()
        }
    }
}
