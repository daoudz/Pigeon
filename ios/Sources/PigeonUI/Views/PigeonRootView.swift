import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Root SwiftUI View for Pigeon iOS:
/// - Native Apple HIG `TabView` (`Call`, `Contacts`, `Identity & Security`)
/// - `.onOpenURL` handler for `pigeon://call/join?token=PGN1...` deep links
/// - Floating tactile toast & error alert presentation
/// - Full-screen Active Call Room presentation
public struct PigeonRootView: View {
    @Bindable public var viewModel: PigeonAppViewModel
    @State private var isCallCoverMounted = false

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ZStack(alignment: .top) {
            TabView(selection: $viewModel.selectedTab) {
                CallDashboardView(viewModel: viewModel)
                    .tabItem {
                        Label("Call", systemImage: "phone.fill")
                    }
                    .tag(PigeonAppViewModel.SelectedTab.call)

                ContactsListView(viewModel: viewModel)
                    .tabItem {
                        Label("Contacts", systemImage: "person.2.fill")
                    }
                    .tag(PigeonAppViewModel.SelectedTab.contacts)

                IdentitySecurityView(viewModel: viewModel)
                    .tabItem {
                        Label("Identity", systemImage: "checkmark.shield.fill")
                    }
                    .tag(PigeonAppViewModel.SelectedTab.identity)
            }
            .tint(PigeonTheme.emerald)

            if let toast = viewModel.toastConfirmationMessage {
                toastCapsule(toast)
                    .padding(.top, 8)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .zIndex(10)
            }
        }
        .animation(.spring(duration: 0.3), value: viewModel.toastConfirmationMessage)
        .preferredColorScheme(.dark)
        .onOpenURL { url in
            viewModel.handleIncomingURL(url)
        }
        #if os(iOS)
        .fullScreenCover(
            isPresented: $viewModel.isPresentingCallScreen,
            onDismiss: { isCallCoverMounted = false }
        ) {
            callCoverContent
        }
        #else
        .sheet(
            isPresented: $viewModel.isPresentingCallScreen,
            onDismiss: { isCallCoverMounted = false }
        ) {
            callCoverContent
                .frame(minWidth: 420, minHeight: 680)
        }
        #endif
        .alert(
            "Pigeon Notice",
            isPresented: Binding(
                get: { !viewModel.isPresentingCallScreen && !isCallCoverMounted && viewModel.bannerAlertMessage != nil },
                set: { if !$0 { viewModel.bannerAlertMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {
                viewModel.bannerAlertMessage = nil
            }
        } message: {
            Text(viewModel.bannerAlertMessage ?? "")
        }
    }

    private var callCoverContent: some View {
        ZStack(alignment: .top) {
            ActiveCallView(viewModel: viewModel)
            if let toast = viewModel.toastConfirmationMessage {
                toastCapsule(toast)
                    .padding(.top, 8)
                    .zIndex(20)
            }
        }
        .onAppear {
            isCallCoverMounted = true
        }
        .alert(
            "Pigeon Notice",
            isPresented: Binding(
                get: { viewModel.isPresentingCallScreen && viewModel.bannerAlertMessage != nil },
                set: { if !$0 { viewModel.bannerAlertMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {
                viewModel.bannerAlertMessage = nil
            }
        } message: {
            Text(viewModel.bannerAlertMessage ?? "")
        }
    }

    private func toastCapsule(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundStyle(PigeonTheme.emerald)
            Text(message)
                .font(.caption.weight(.semibold))
                .foregroundStyle(PigeonTheme.textPrimary)
                .lineLimit(2)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(PigeonTheme.surfaceElevated)
        .clipShape(Capsule())
        .overlay(Capsule().strokeBorder(PigeonTheme.emerald.opacity(0.45), lineWidth: 1))
        .shadow(color: .black.opacity(0.35), radius: 10, y: 4)
    }
}
