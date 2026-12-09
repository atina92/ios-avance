import SwiftUI

@main
struct AvanceApp: App {
    @StateObject private var model = PhoneModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
        }
    }
}
