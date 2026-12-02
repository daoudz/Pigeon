import Contacts
import SwiftUI
#if canImport(PigeonCore)
import PigeonCore
#endif

/// Searchable Contacts Tab combining Saved Pigeon Contacts and Apple `CNContactStore` contacts,
/// with swipe-to-delete and one-tap Contact-Locked Call hosting.
public struct ContactsListView: View {
    @Bindable public var viewModel: PigeonAppViewModel
    @State private var showingAddSheet = false

    public init(viewModel: PigeonAppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                if !ContactsRepository.hasContactsReadAccess(viewModel.contactsAuthStatus) {
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            Label("Import iPhone Contacts", systemImage: "person.crop.circle.badge.plus")
                                .font(.subheadline.weight(.bold))
                                .foregroundStyle(PigeonTheme.cyanAccent)

                            Text("Allow Contacts access so you can lock one-time call invitations directly to contacts in your address book. Contacts never leave your device.")
                                .font(.caption)
                                .foregroundStyle(PigeonTheme.textSecondary)

                            if viewModel.contactsAuthStatus == .notDetermined {
                                Button {
                                    Task { await viewModel.requestSystemContactsPermission() }
                                } label: {
                                    Text("Allow Contacts Access")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(.black)
                                        .padding(.horizontal, 14)
                                        .frame(height: 36)
                                        .background(PigeonTheme.cyanAccent)
                                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                                }
                                .buttonStyle(.plain)
                            } else if viewModel.contactsAuthStatus == .denied {
                                Button {
                                    PigeonTheme.openAppSettings()
                                } label: {
                                    Text("Open iOS Settings")
                                        .font(.caption.weight(.bold))
                                        .padding(.horizontal, 14)
                                        .pigeonActionSurface(
                                            tint: PigeonTheme.cyanAccent,
                                            height: 36,
                                            cornerRadius: 10,
                                            expandHorizontally: false
                                        )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 4)
                        .listRowBackground(PigeonTheme.surface)
                    }
                }

                Section {
                    if viewModel.contacts.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "person.2.slash")
                                .font(.title)
                                .foregroundStyle(PigeonTheme.textMuted)
                            Text("No contacts yet")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(PigeonTheme.textPrimary)
                            Text("Tap '+' in the top right to save a contact or phone/handle for contact-locked calls.")
                                .font(.caption)
                                .foregroundStyle(PigeonTheme.textSecondary)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                        .listRowBackground(PigeonTheme.surface)
                    } else {
                        ForEach(viewModel.contacts) { contact in
                            HStack(spacing: 12) {
                                Text(contact.initials)
                                    .font(.subheadline.weight(.bold))
                                    .foregroundStyle(PigeonTheme.emerald)
                                    .frame(width: 40, height: 40)
                                    .background(PigeonTheme.emerald.opacity(0.16))
                                    .clipShape(Circle())

                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(contact.name)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(PigeonTheme.textPrimary)
                                            .lineLimit(1)

                                        Text(contact.isSystemContact ? "iOS" : "Pigeon")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(PigeonTheme.surfaceElevated)
                                            .foregroundStyle(PigeonTheme.textSecondary)
                                            .clipShape(Capsule())
                                    }

                                    Text(contact.phoneOrHandle)
                                        .font(.caption)
                                        .foregroundStyle(PigeonTheme.textSecondary)

                                    if !contact.contactHash.isEmpty {
                                        Text("Hash: \(contact.contactHash)")
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(PigeonTheme.textMuted)
                                    }
                                }

                                Spacer()

                                Button {
                                    PigeonTheme.impactHaptic()
                                    viewModel.selectContactForHosting(contact)
                                    Task { await viewModel.startHostingCall() }
                                } label: {
                                    Image(systemName: "phone.fill")
                                        .font(.subheadline.weight(.bold))
                                        .foregroundStyle(.black)
                                        .frame(width: 38, height: 38)
                                        .background(PigeonTheme.emerald)
                                        .clipShape(Circle())
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel("Start contact-locked encrypted call with \(contact.name)")
                            }
                            .padding(.vertical, 4)
                            .listRowBackground(PigeonTheme.surface)
                            .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                if !contact.isSystemContact {
                                    Button(role: .destructive) {
                                        viewModel.deleteContact(contact)
                                    } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }
                } header: {
                    Text("Callable Contacts (\(viewModel.contacts.count))")
                }
            }
            .scrollContentBackground(.hidden)
            .background(PigeonTheme.background.ignoresSafeArea())
            .searchable(text: $viewModel.contactsSearchQuery, prompt: "Search contacts")
            .onChange(of: viewModel.contactsSearchQuery) { _, _ in
                viewModel.reloadContacts(refreshSystemStore: false)
            }
            .onAppear {
                viewModel.reloadContacts(refreshSystemStore: true)
            }
            .navigationTitle("Contacts")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showingAddSheet = true
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(PigeonTheme.emerald)
                    }
                    .accessibilityLabel("Add Contact")
                }
            }
            .sheet(isPresented: $showingAddSheet) {
                AddContactSheet(viewModel: viewModel)
                    .presentationDetents([.medium])
            }
        }
    }
}
