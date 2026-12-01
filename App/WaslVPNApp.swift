import SwiftUI

@main
struct WaslVPNApp: App {
    @StateObject private var store = VPNStore()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(store)
        }
    }
}
