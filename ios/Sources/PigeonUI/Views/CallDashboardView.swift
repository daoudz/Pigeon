import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Main Call Dashboard designed per Apple HIG:
/// - Live Network Readiness pill with expandable 4-Layer Connectivity Sheet
/// - Host Encrypted Call card with Contact Picker & SHA-256 Contact-Lock toggle
/// - Join Call card with One-Tap Paste, QR Code Scanner, and Live Invite Preview validation
/// - Recent Encrypted Calls quick-dial history
public struct CallDashboardView: View {
    @Bindable public var viewModel: PigeonAppViewModel

    @State private var showingContactPickerSheet = false
    @State private var showingAddContactSheet = false
    @State private var showingQRScannerSheet = false
    @State private var showingNetworkSheet = false

    private static let joinSectionScrollId = "pigeon-dashboard-join-card"

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(spacing: 18) {
                        brandAndNetworkHeader
                        hostCallCard
                        joinCallCard
                            .id(Self.joinSectionScrollId)
                        if !viewModel.recentCalls.isEmpty {
                            recentCallsCard
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 28)
                }
                .scrollDismissesKeyboard(.interactively)
                .onChange(of: viewModel.joinInviteFocusRevision) { _, _ in
                    withAnimation(.easeOut(duration: 0.25)) {
                        proxy.scrollTo(Self.joinSectionScrollId, anchor: .top)
                    }
                }
            }
            .background(PigeonTheme.background.ignoresSafeArea())
            #if os(iOS)
            .navigationBarHidden(true)
            #endif
            .onAppear {
                viewModel.refreshNetworkDiagnostics()
                viewModel.reloadContacts(refreshSystemStore: true)
            }
            .sheet(isPresented: $showingContactPickerSheet) {
                ChooseContactSheet(
                    viewModel: viewModel,
                    onRequestAddNew: {
                        showingContactPickerSheet = false
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                            showingAddContactSheet = true
                        }
                    }
                )
                .presentationDetents([.medium, .large])
            }
            .sheet(isPresented: $showingAddContactSheet) {
                AddContactSheet(viewModel: viewModel)
                    .presentationDetents([.medium])
            }
            .sheet(isPresented: $showingQRScannerSheet) {
                QRScannerSheet { scanned in
                    viewModel.handleIncomingSharedText(scanned)
                }
            }
            .sheet(isPresented: $showingNetworkSheet) {
                NetworkDiagnosticsSheet(viewModel: viewModel)
                    .presentationDetents([.medium, .large])
            }
        }
    }

    // MARK: - Header & Network Readiness Pill

    private var brandAndNetworkHeader: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                ShieldLogoView(size: 42, isPulsing: false)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Pigeon")
                        .font(.system(size: 28, weight: .bold, design: .rounded))
                        .foregroundStyle(PigeonTheme.textPrimary)

                    Text("Serverless P2P Encrypted Voice • Chat • Photos")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(PigeonTheme.emerald)
                }

                Spacer()
            }

            Button {
                PigeonTheme.impactHaptic(light: true)
                viewModel.refreshNetworkDiagnostics()
                showingNetworkSheet = true
            } label: {
                HStack(spacing: 8) {
                    Circle()
                        .fill(PigeonTheme.emerald)
                        .frame(width: 8, height: 8)

                    Text(viewModel.networkSummaryText)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(PigeonTheme.textPrimary)
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    Text("\(viewModel.candidateAddresses.count) endpoint(s)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(PigeonTheme.emerald)

                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(PigeonTheme.textSecondary)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(Color(red: 0.055, green: 0.165, blue: 0.118))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .strokeBorder(PigeonTheme.emerald.opacity(0.45), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(viewModel.networkSummaryText). Tap for P2P network diagnostics.")
        }
    }

    // MARK: - Host Encrypted Call Card

    private var hostCallCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Host Encrypted Call", systemImage: "antenna.radiowaves.left.and.right")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(PigeonTheme.emerald)
                Spacer()
                Text("Server Mode")
                    .font(.caption2.weight(.bold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(PigeonTheme.emerald.opacity(0.14))
                    .foregroundStyle(PigeonTheme.emerald)
                    .clipShape(Capsule())
            }

            Text("Your iPhone acts as the encrypted call host and generates a one-time link & QR code exclusively for 1 peer.")
                .font(.footnote)
                .foregroundStyle(PigeonTheme.textSecondary)

            // Selected Recipient Pill Row
            Button {
                PigeonTheme.impactHaptic(light: true)
                showingContactPickerSheet = true
            } label: {
                HStack(spacing: 12) {
                    ZStack {
                        Circle()
                            .fill(viewModel.selectedContact != nil ? PigeonTheme.emerald.opacity(0.2) : PigeonTheme.surface)
                            .frame(width: 38, height: 38)
                        if let contact = viewModel.selectedContact {
                            Text(contact.initials)
                                .font(.subheadline.weight(.bold))
                                .foregroundStyle(PigeonTheme.emerald)
                        } else {
                            Image(systemName: "person.crop.circle.badge.checkmark")
                                .font(.system(size: 18))
                                .foregroundStyle(PigeonTheme.cyanAccent)
                        }
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text(viewModel.selectedContact?.name ?? "Any Token Holder (Open 1-on-1)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(PigeonTheme.textPrimary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.86)

                        Text(
                            viewModel.selectedContact.map { "\($0.phoneOrHandle) • Tap to change" }
                                ?? "Anyone with your one-time link can join"
                        )
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.textSecondary)
                        .lineLimit(2)
                    }

                    Spacer(minLength: 4)

                    if viewModel.selectedContact != nil {
                        Button {
                            viewModel.selectContactForHosting(nil)
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(PigeonTheme.textSecondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Clear selected contact")
                    } else {
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(PigeonTheme.textSecondary)
                    }
                }
                .padding(12)
                .background(PigeonTheme.surfaceElevated)
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .buttonStyle(.plain)

            // Aligned Single-Line Contact Action Pair
            HStack(spacing: 10) {
                Button {
                    PigeonTheme.impactHaptic(light: true)
                    showingContactPickerSheet = true
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "person.2.fill")
                        Text("Choose Contact")
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                    }
                    .font(.subheadline.weight(.semibold))
                    .padding(.horizontal, 12)
                    .pigeonActionSurface(tint: PigeonTheme.cyanAccent, height: 44, cornerRadius: 12)
                }
                .buttonStyle(.plain)

                Button {
                    PigeonTheme.impactHaptic(light: true)
                    showingAddContactSheet = true
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "plus")
                        Text("Add Contact")
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                    }
                    .font(.subheadline.weight(.semibold))
                    .padding(.horizontal, 12)
                    .pigeonActionSurface(tint: PigeonTheme.emerald, height: 44, cornerRadius: 12)
                }
                .buttonStyle(.plain)
            }

            Toggle(isOn: $viewModel.lockInviteToContact) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Lock invite to selected contact only")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(PigeonTheme.textPrimary)
                    Text("Verifies peer's SHA-256 phone/handle hash during handshake")
                        .font(.caption2)
                        .foregroundStyle(PigeonTheme.textSecondary)
                }
            }
            .tint(PigeonTheme.emerald)

            Button {
                PigeonTheme.impactHaptic()
                Task {
                    await viewModel.startHostingCall()
                }
            } label: {
                HStack(spacing: 8) {
                    if viewModel.isPreparingCall {
                        ProgressView()
                            .tint(.black)
                    } else {
                        Image(systemName: "lock.shield.fill")
                    }
                    Text(viewModel.isPreparingCall ? "Preparing Encrypted Room..." : "Generate Token & Host Call")
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }
                .font(.headline.weight(.bold))
                .foregroundStyle(.black)
                .frame(maxWidth: .infinity, minHeight: 50)
                .background(PigeonTheme.emerald.opacity(viewModel.isPreparingCall ? 0.75 : 1.0))
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isPreparingCall)
            .accessibilityIdentifier("btnHostCall")
        }
        .pigeonCard()
    }

    // MARK: - Join Call via Token, Link, or QR Card

    private var joinCallCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Join Call via Token or Link", systemImage: "link.icloud.fill")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(PigeonTheme.cyanAccent)
                Spacer()
            }

            Text("Paste the invite link (pigeon://call/join?token=...) or PGN1 token sent by the host, or scan their QR code.")
                .font(.footnote)
                .foregroundStyle(PigeonTheme.textSecondary)

            HStack(spacing: 8) {
                TextField(
                    "Paste pigeon://call/join?token=... or PGN1 token",
                    text: $viewModel.joinTokenInput
                )
                .textFieldStyle(.plain)
                .font(.system(.subheadline, design: .monospaced))
                .foregroundStyle(PigeonTheme.textPrimary)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

                if !viewModel.joinTokenInput.isEmpty {
                    Button {
                        viewModel.joinTokenInput = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(PigeonTheme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Clear invite token input")
                }
            }
            .padding(12)
            .background(PigeonTheme.surfaceElevated)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

            if let preview = viewModel.parsedJoinPreview {
                InvitePreviewCard(
                    preview: preview,
                    localContactHash: viewModel.localContactHash,
                    onConfigureIdentityTapped: {
                        viewModel.selectedTab = .identity
                    }
                )
            }

            // Aligned Single-Line Action Row
            HStack(spacing: 8) {
                Button {
                    PigeonTheme.impactHaptic(light: true)
                    if let clip = PigeonTheme.readFromClipboard()?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !clip.isEmpty {
                        viewModel.joinTokenInput = clip
                    } else {
                        viewModel.showToast("Clipboard is empty")
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.on.clipboard")
                        Text("Paste")
                            .lineLimit(1)
                    }
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PigeonTheme.textPrimary)
                    .padding(.horizontal, 12)
                    .frame(height: 48)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(PigeonTheme.surfaceElevated)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(PigeonTheme.borderSubtle, lineWidth: 1)
                    )
                    .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)

                Button {
                    PigeonTheme.impactHaptic(light: true)
                    showingQRScannerSheet = true
                } label: {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 19, weight: .semibold))
                        .frame(width: 48, height: 48)
                        .pigeonActionSurface(
                            tint: PigeonTheme.cyanAccent,
                            height: 48,
                            cornerRadius: 12,
                            expandHorizontally: false
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Scan QR Code")

                Button {
                    PigeonTheme.impactHaptic()
                    Task {
                        await viewModel.joinCallFromInput()
                    }
                } label: {
                    HStack(spacing: 6) {
                        if viewModel.isPreparingCall {
                            ProgressView()
                                .tint(.black)
                        } else {
                            Image(systemName: "checkmark.shield.fill")
                        }
                        Text(viewModel.isPreparingCall ? "Connecting..." : "Verify & Join Call")
                            .lineLimit(1)
                            .minimumScaleFactor(0.84)
                    }
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.black)
                    .padding(.horizontal, 10)
                    .frame(maxWidth: .infinity)
                    .frame(height: 48)
                    .background(PigeonTheme.cyanAccent.opacity(viewModel.isPreparingCall ? 0.75 : 1.0))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isPreparingCall)
                .accessibilityIdentifier("btnJoinCall")
            }
        }
        .pigeonCard()
    }

    // MARK: - Recent Calls History Card

    private static func formatRecentDuration(_ seconds: Int) -> String {
        guard seconds >= 60 else { return "\(max(0, seconds))s" }
        let mins = seconds / 60
        let secs = seconds % 60
        return String(format: "%dm %02ds", mins, secs)
    }

    private var recentCallsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Recent Encrypted Sessions", systemImage: "clock.arrow.circlepath")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(PigeonTheme.textPrimary)
                Spacer()
                Button("Clear") {
                    viewModel.clearAllRecentCalls()
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(PigeonTheme.textSecondary)
            }

            ForEach(viewModel.recentCalls.prefix(5)) { rec in
                HStack(spacing: 12) {
                    Image(systemName: rec.role == .hosted ? "phone.arrow.up.right.fill" : "phone.arrow.down.left.fill")
                        .font(.subheadline)
                        .foregroundStyle(rec.role == .hosted ? PigeonTheme.emerald : PigeonTheme.cyanAccent)
                        .frame(width: 32, height: 32)
                        .background(PigeonTheme.surfaceElevated)
                        .clipShape(Circle())

                    VStack(alignment: .leading, spacing: 2) {
                        Text(rec.peerName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(PigeonTheme.textPrimary)
                        let sasSummary = rec.safetyNumber == "---" ? "Unconnected" : "SAS \(rec.safetyNumber)"
                        Text("\(rec.role == .hosted ? "Hosted" : "Joined") • \(Self.formatRecentDuration(rec.durationSeconds)) • \(sasSummary)")
                            .font(.caption2)
                            .foregroundStyle(PigeonTheme.textSecondary)
                    }

                    Spacer()

                    Button {
                        if !rec.peerPhoneOrHandle.isEmpty {
                            let tempContact = ContactItem(
                                name: rec.peerName,
                                phoneOrHandle: rec.peerPhoneOrHandle,
                                isSystemContact: false
                            )
                            if !tempContact.contactHash.isEmpty {
                                viewModel.selectedContact = tempContact
                                viewModel.lockInviteToContact = rec.wasContactLocked
                            } else {
                                viewModel.selectContactForHosting(nil)
                            }
                        } else {
                            viewModel.selectContactForHosting(nil)
                        }
                        Task { await viewModel.startHostingCall() }
                    } label: {
                        Image(systemName: "phone.fill")
                            .foregroundStyle(.black)
                            .frame(width: 34, height: 34)
                            .background(PigeonTheme.emerald)
                            .clipShape(Circle())
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isPreparingCall)
                    .accessibilityLabel("Host new call with \(rec.peerName)")
                }
                .padding(.vertical, 4)
                .contextMenu {
                    Button(role: .destructive) {
                        viewModel.deleteRecentCall(rec)
                    } label: {
                        Label("Delete Entry", systemImage: "trash")
                    }
                }
            }
        }
        .pigeonCard()
    }
}

// MARK: - Supporting Sheets (Contact Picker, Add Contact, Network Diagnostics)

public struct ChooseContactSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var viewModel: PigeonAppViewModel
    public let onRequestAddNew: () -> Void
    @State private var query = ""

    public init(viewModel: PigeonAppViewModel, onRequestAddNew: @escaping () -> Void) {
        self.viewModel = viewModel
        self.onRequestAddNew = onRequestAddNew
    }

    public var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        viewModel.selectContactForHosting(nil)
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "link.circle.fill")
                                .font(.title2)
                                .foregroundStyle(PigeonTheme.cyanAccent)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Open 1-on-1 Call")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(PigeonTheme.textPrimary)
                                Text("Any holder of the one-time token can join (locks at 1/1 peer)")
                                    .font(.caption)
                                    .foregroundStyle(PigeonTheme.textSecondary)
                            }
                        }
                    }
                    .listRowBackground(PigeonTheme.surface)
                }

                Section("Contacts") {
                    let _ = viewModel.contacts.count
                    let filtered = viewModel.contactsRepository.loadAllContacts(searchQuery: query)
                    if filtered.isEmpty {
                        Text("No contacts found. Tap '+ New' to add a Pigeon contact or enable iOS Contacts access.")
                            .font(.caption)
                            .foregroundStyle(PigeonTheme.textSecondary)
                            .listRowBackground(PigeonTheme.surface)
                    } else {
                        ForEach(filtered) { contact in
                            Button {
                                viewModel.selectContactForHosting(contact)
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    Text(contact.initials)
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(PigeonTheme.emerald)
                                        .frame(width: 34, height: 34)
                                        .background(PigeonTheme.emerald.opacity(0.16))
                                        .clipShape(Circle())

                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(contact.name)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(PigeonTheme.textPrimary)
                                        Text(contact.phoneOrHandle)
                                            .font(.caption)
                                            .foregroundStyle(PigeonTheme.textSecondary)
                                    }

                                    Spacer()

                                    Text(contact.isSystemContact ? "iOS" : "Pigeon")
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 3)
                                        .background(PigeonTheme.surfaceElevated)
                                        .foregroundStyle(PigeonTheme.textSecondary)
                                        .clipShape(Capsule())
                                }
                            }
                            .listRowBackground(PigeonTheme.surface)
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(PigeonTheme.background)
            .searchable(text: $query, prompt: "Search name or phone")
            .onAppear {
                viewModel.reloadContacts(refreshSystemStore: true)
            }
            .navigationTitle("Choose Contact")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("+ New") { onRequestAddNew() }
                        .foregroundStyle(PigeonTheme.emerald)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}

public struct AddContactSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var viewModel: PigeonAppViewModel
    @State private var name = ""
    @State private var phoneOrHandle = ""

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedHandle = phoneOrHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        let previewHash = ContactItem.computeContactHash(trimmedHandle)

        return NavigationStack {
            Form {
                Section("Contact Details") {
                    TextField("Contact Name (e.g. Alice)", text: $name)
                        .foregroundStyle(PigeonTheme.textPrimary)
                        #if os(iOS)
                        .submitLabel(.done)
                        #endif
                        .listRowBackground(PigeonTheme.surface)

                    TextField("Phone or @handle (e.g. +1 555 234 5678)", text: $phoneOrHandle)
                        .foregroundStyle(PigeonTheme.textPrimary)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .keyboardType(.asciiCapable)
                        .textInputAutocapitalization(.never)
                        .submitLabel(.done)
                        #endif
                        .listRowBackground(PigeonTheme.surface)

                    if !trimmedHandle.isEmpty && previewHash.isEmpty {
                        Label(
                            "Enter a valid phone number or handle with at least one letter or digit.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .font(.caption)
                        .foregroundStyle(PigeonTheme.warning)
                        .listRowBackground(PigeonTheme.surface)
                    }
                }

                if !previewHash.isEmpty {
                    Section("Privacy-Preserving Contact Lock Hash") {
                        LabeledContent("SHA-256 Prefix", value: previewHash)
                            .font(.system(.caption, design: .monospaced))
                            .listRowBackground(PigeonTheme.surface)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(PigeonTheme.background)
            .navigationTitle("Add Contact")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save & Select") {
                        if viewModel.addNewContact(name: name, phoneOrHandle: phoneOrHandle, selectForCall: true) {
                            dismiss()
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(trimmedName.isEmpty || previewHash.isEmpty)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}

public struct NetworkDiagnosticsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable public var viewModel: PigeonAppViewModel

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                Section("Discovered Local & Global Endpoints") {
                    if viewModel.activeInterfaces.isEmpty {
                        Text("Loopback only (127.0.0.1) — connect to Wi-Fi or 5G for remote calls.")
                            .font(.caption)
                            .foregroundStyle(PigeonTheme.textSecondary)
                            .listRowBackground(PigeonTheme.surface)
                    } else {
                        ForEach(viewModel.activeInterfaces) { info in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(info.interfaceKind) (\(info.interfaceName))")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(PigeonTheme.textPrimary)
                                    Text(info.address)
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(PigeonTheme.emerald)
                                }
                                Spacer()
                                Text(info.isIPv6 ? "Global IPv6" : "IPv4")
                                    .font(.caption2.weight(.bold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(PigeonTheme.surfaceElevated)
                                    .clipShape(Capsule())
                            }
                            .listRowBackground(PigeonTheme.surface)
                        }
                    }
                }

                Section("4-Layer Zero-Server Connectivity Stack") {
                    layerRow("Layer 1 • RFC 5389 STUN", "Google & Cloudflare parallel UDP NAT discovery")
                    layerRow("Layer 2 • Direct LAN & IPv6", "Sub-50ms parallel TCP racing over Wi-Fi, Hotspot, VPN & 2000::/3")
                    layerRow("Layer 3 • Blinded Rendezvous", "HKDF topic blinding + outer AES-256-GCM over TLS 8883")
                    layerRow("Layer 4 • UDP Hole Punching", "Simultaneous 3-way verified UDP + 5G CGNAT batched fallback")
                }
            }
            .scrollContentBackground(.hidden)
            .background(PigeonTheme.background)
            .navigationTitle("Network & P2P Readiness")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private func layerRow(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(PigeonTheme.textPrimary)
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(PigeonTheme.textSecondary)
        }
        .listRowBackground(PigeonTheme.surface)
    }
}
