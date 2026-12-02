import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif
#if canImport(PigeonUI)
import PigeonUI
#endif

@main
struct PigeonApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var viewModel = PigeonAppViewModel()

    var body: some Scene {
        WindowGroup {
            PigeonRootView(viewModel: viewModel)
        }
        .onChange(of: scenePhase) { _, newPhase in
            switch newPhase {
            case .background:
                viewModel.handleAppDidEnterBackground()
            case .active:
                viewModel.handleAppDidBecomeActive()
            case .inactive:
                break
            @unknown default:
                break
            }
        }
    }
}
