#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#endif

/// Panel 7 (`More`): clean hub grid linking to seven focused system subpages (`Profile`,
/// `Module`, `DNS`, `Settings`, `Appearance`, `Telegram & CLI`, and `Logbook`) (V001).
public struct MoreHubView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public var body: some View {
        if let destination = navigation.moreDestination {
            VStack(spacing: 0) {
                subpageHeader(destination)
                Divider()
                subpageContent(destination)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else {
            hubGrid
        }
    }

    private var hubGrid: some View {
        ScrollView {
            LazyVGrid(
                columns: [
                    GridItem(.flexible(minimum: 220), spacing: 12),
                    GridItem(.flexible(minimum: 220), spacing: 12),
                    GridItem(.flexible(minimum: 220), spacing: 12),
                ],
                spacing: 12
            ) {
                ForEach(MoreDestination.allCases) { item in
                    Button {
                        navigation.moreDestination = item
                    } label: {
                        VStack(alignment: .leading, spacing: 10) {
                            Image(systemName: item.symbolName)
                                .font(.title2)
                                .foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.rawValue)
                                    .font(.headline)
                                    .foregroundStyle(.primary)
                                Text(item.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                                    .multilineTextAlignment(.leading)
                            }
                            Spacer(minLength: 0)
                        }
                        .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
                        .velumCard(cornerRadius: 10, padding: 14)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(20)
        }
        .task {
            await store.loadConfiguration()
        }
    }

    private func subpageHeader(_ destination: MoreDestination) -> some View {
        HStack(spacing: 8) {
            Button {
                navigation.moreDestination = nil
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "chevron.left")
                        .font(.caption.weight(.semibold))
                    Text("More")
                        .font(.subheadline)
                }
            }
            .buttonStyle(.borderless)

            Text("/")
                .foregroundStyle(.secondary)
            Text(destination.rawValue)
                .font(.subheadline.weight(.semibold))
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private func subpageContent(_ destination: MoreDestination) -> some View {
        switch destination {
        case .profile:
            MoreProfileSubpage(store: store)
        case .module:
            MoreModuleSubpage(store: store)
        case .dnsFakeIp:
            MoreDnsSubpage(store: store)
        case .engineSettings:
            MoreSettingsSubpage(store: store, navigation: navigation)
        case .appearance:
            MoreAppearanceSubpage()
        case .telegramCli:
            MoreTelegramCliSubpage(store: store)
        case .logbook:
            LogsDashboardView(store: store)
        }
    }
}

// MARK: - Subpage 1: Profile

private struct MoreProfileSubpage: View {
    @Bindable var store: VelumStore

    private enum ProfileTab: String, CaseIterable, Identifiable {
        case installed = "Profiles"
        case rawEditor = "Raw .conf"
        var id: String { rawValue }
    }

    @State private var tab: ProfileTab = .installed
    @State private var selectedProfileName: String? = nil
    @State private var showImportWizard: Bool = false
    @State private var showCreateSheet: Bool = false
    @State private var newProfileName: String = "Default"
    @State private var showInstallUrlSheet: Bool = false
    @State private var remoteProfileUrl: String = ""
    @State private var remoteProfileName: String = ""
    @State private var activateInstalledProfile: Bool = true

    private var selectedProfile: ProfileInfo? {
        guard let selectedProfileName else { return nil }
        return store.profiles.first(where: { $0.name == selectedProfileName })
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Picker("View", selection: $tab) {
                    ForEach(ProfileTab.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(maxWidth: 220)

                Spacer()

                Button {
                    Task { await store.reloadProfile() }
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            switch tab {
            case .installed:
                profilesTabView
            case .rawEditor:
                rawEditorView
            }
        }
        .task {
            await store.refreshDaemonSettings()
            await store.refreshProfiles()
            await store.refreshRawProfile(force: !store.rawProfileDirty)
            if selectedProfileName == nil {
                selectedProfileName = store.profiles.first(where: { $0.active })?.name
                    ?? store.profiles.first?.name
            }
        }
        .sheet(isPresented: $showImportWizard) {
            SurgeImportWizardSheet(store: store, isPresented: $showImportWizard)
        }
        .sheet(isPresented: $showCreateSheet) {
            createProfileSheet
        }
        .sheet(isPresented: $showInstallUrlSheet) {
            installFromUrlSheet
        }
    }

    private var profilesTabView: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    profileStorageCard
                    profilesListCard
                }
                .padding(20)
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    newProfileName = suggestedProfileName()
                    showCreateSheet = true
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Create profile")
                .disabled(store.isBusy)

                Button {
                    if let target = selectedProfile, !target.active {
                        Task {
                            if await store.deleteProfile(name: target.name) {
                                selectedProfileName = store.profiles.first(where: { $0.active })?.name
                            }
                        }
                    }
                } label: {
                    Image(systemName: "minus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Delete selected profile")
                .disabled(store.isBusy || selectedProfile == nil || selectedProfile?.active == true)

                Divider()
                    .frame(height: 16)

                Button("Import...") {
                    showImportWizard = true
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Install from URL...") {
                    remoteProfileUrl = ""
                    remoteProfileName = ""
                    activateInstalledProfile = true
                    showInstallUrlSheet = true
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
    }

    private var profileStorageCard: some View {
        let profileDir = store.daemonSettings?.profileDir ?? ""
        let autoReload = store.daemonSettings?.autoReloadProfile ?? true

        return VStack(alignment: .leading, spacing: 10) {
            Text("Profile Storage")
                .font(.headline)

            HStack(spacing: 8) {
                Text("Profile Path")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 96, alignment: .leading)
                Text(profileDir.isEmpty ? "--" : profileDir)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Spacer()
                #if os(macOS)
                Button("Reveal Profiles in Finder") {
                    if !profileDir.isEmpty {
                        NSWorkspace.shared.open(URL(fileURLWithPath: profileDir))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(profileDir.isEmpty)

                Button("Change Profile Folder...") {
                    chooseProfileFolder()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)
                #endif
            }

            Toggle(
                "Automatically reload if the profile was modified externally",
                isOn: Binding(
                    get: { autoReload },
                    set: { next in
                        Task {
                            _ = await store.updateDaemonSettings(
                                DaemonSettingsPatch(autoReloadProfile: next)
                            )
                        }
                    }
                )
            )
            .controlSize(.small)
            .disabled(store.isBusy)
        }
        .velumCard()
    }

    private var profilesListCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Profiles")
                .font(.headline)

            if store.profiles.isEmpty {
                ContentUnavailableView("No Profiles Found", systemImage: "doc.text")
                    .padding(.vertical, 24)
            } else {
                ForEach(store.profiles) { profile in
                    let isSelected = selectedProfileName == profile.name
                    HStack(spacing: 12) {
                        Image(systemName: profile.active ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(profile.active ? Color.green : Color.secondary.opacity(0.45))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(profile.name)
                                .font(.subheadline.weight(.semibold))
                            Text("\(profile.proxyCount) proxies · \(profile.ruleCount) rules")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if profile.active {
                            Text("Active")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.green)
                        } else {
                            Button("Activate") {
                                Task {
                                    await store.switchProfile(name: profile.name)
                                    selectedProfileName = profile.name
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(store.isBusy)
                        }
                    }
                    .padding(10)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(
                                isSelected
                                    ? Color.accentColor.opacity(0.12)
                                    : Color.primary.opacity(0.03)
                            )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(
                                isSelected
                                    ? Color.accentColor.opacity(0.55)
                                    : Color.primary.opacity(0.08),
                                lineWidth: isSelected ? 1 : 0.75
                            )
                    )
                    .contentShape(Rectangle())
                    .onTapGesture {
                        selectedProfileName = profile.name
                    }
                }
            }
        }
        .velumCard()
    }

    private var createProfileSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("New Profile")
                .font(.headline)
            TextField("Profile Name", text: $newProfileName)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("Cancel") { showCreateSheet = false }
                    .buttonStyle(.bordered)
                Button("Create") {
                    let trimmed = newProfileName.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if await store.createProfile(name: trimmed) {
                            selectedProfileName = trimmed
                            showCreateSheet = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    store.isBusy
                        || newProfileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 340)
        #endif
    }

    private var installFromUrlSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Install Profile from URL")
                .font(.headline)
            TextField("https://example.com/profile.conf", text: $remoteProfileUrl)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
            TextField("Profile Name (optional)", text: $remoteProfileName)
                .textFieldStyle(.roundedBorder)
            Toggle("Activate after install", isOn: $activateInstalledProfile)
            HStack {
                Spacer()
                Button("Cancel") { showInstallUrlSheet = false }
                    .buttonStyle(.bordered)
                Button("Install") {
                    let url = remoteProfileUrl.trimmingCharacters(in: .whitespacesAndNewlines)
                    let nameTrim = remoteProfileName.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if await store.installProfileFromUrl(
                            url: url,
                            name: nameTrim.isEmpty ? nil : nameTrim,
                            activate: activateInstalledProfile
                        ) {
                            showInstallUrlSheet = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    store.isBusy
                        || remoteProfileUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 440)
        #endif
    }

    private func suggestedProfileName() -> String {
        let existing = Set(store.profiles.map { $0.name.lowercased() })
        if !existing.contains("default") {
            return "Default"
        }
        for idx in 2...99 {
            let candidate = "Profile-\(idx)"
            if !existing.contains(candidate.lowercased()) {
                return candidate
            }
        }
        return "Profile"
    }

    #if os(macOS)
    private func chooseProfileFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Select Profile Folder"
        guard panel.runModal() == .OK, let chosenUrl = panel.url else { return }
        let chosenPath = chosenUrl.path
        grantVelumAclIfInsideHome(directoryPath: chosenPath)
        Task {
            _ = await store.updateDaemonSettings(
                DaemonSettingsPatch(profileDir: chosenPath)
            )
        }
    }

    /// Best-effort ACL grant allowing the unprivileged `_velum` daemon user to read and update
    /// `.conf` profiles stored inside the user's home directory; ignores `chmod` failures cleanly
    /// in dev environments where `_velum` does not exist.
    private func grantVelumAclIfInsideHome(directoryPath: String) {
        let home = NSHomeDirectory()
        guard directoryPath == home || directoryPath.hasPrefix(home + "/") else { return }
        let dirAcl =
            "user:_velum allow list,add_file,search,delete,add_subdirectory,delete_child,"
            + "readattr,writeattr,readextattr,writeextattr,readsecurity,"
            + "file_inherit,directory_inherit"
        runBestEffortChmod(acl: dirAcl, path: directoryPath)

        let fileAcl =
            "user:_velum allow read,write,readattr,writeattr,readextattr,writeextattr,readsecurity"
        if let items = try? FileManager.default.contentsOfDirectory(atPath: directoryPath) {
            for item in items where item.hasSuffix(".conf") {
                let fullPath = (directoryPath as NSString).appendingPathComponent(item)
                runBestEffortChmod(acl: fileAcl, path: fullPath)
            }
        }
    }

    private func runBestEffortChmod(acl: String, path: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/chmod")
        proc.arguments = ["+a", acl, path]
        proc.standardOutput = Pipe()
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            // Best-effort only; ignore when `_velum` is absent or ACLs are unsupported.
        }
    }
    #endif

    private var rawEditorView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("\(store.rawProfileName).conf")
                    .font(.subheadline.monospaced().weight(.semibold))
                if store.rawProfileDirty {
                    Text("Unsaved")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Spacer()
                Button("Revert") {
                    Task { await store.refreshRawProfile(force: true) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!store.rawProfileDirty)

                Button("Validate & Save") {
                    Task { _ = await store.saveRawProfile() }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(store.isBusy)
            }

            #if !os(tvOS)
            TextEditor(
                text: Binding(
                    get: { store.rawProfileText },
                    set: { store.updateRawProfileDraft($0) }
                )
            )
            .font(.system(.caption, design: .monospaced))
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(Color.primary.opacity(0.12))
            )
            #else
            TextField(
                "Raw .conf",
                text: Binding(
                    get: { store.rawProfileText },
                    set: { store.updateRawProfileDraft($0) }
                )
            )
            #endif
        }
        .padding(16)
    }
}

// MARK: - Subpage 2: Module (2-Pane Split)

private struct MoreModuleSubpage: View {
    @Bindable var store: VelumStore
    @State private var preferences = VelumPreferences.shared
    @State private var selectedModuleId: String? = nil
    @State private var showInstallSheet: Bool = false

    private var selectedModule: ModuleView? {
        guard let selectedModuleId else { return store.modules.first }
        return store.modules.first(where: { $0.id == selectedModuleId }) ?? store.modules.first
    }

    var body: some View {
        VStack(spacing: 0) {
            if store.modules.isEmpty {
                ContentUnavailableView(
                    "No Installed Modules",
                    systemImage: "puzzlepiece.extension"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HStack(spacing: 0) {
                    moduleListPane
                        .frame(minWidth: 240, maxWidth: 300)
                    Divider()
                    moduleDetailPane
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }

            Divider()

            HStack(spacing: 12) {
                Button {
                    showInstallSheet = true
                } label: {
                    Label("Install from URL or File...", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Toggle(
                    "Show modules menu in menu bar",
                    isOn: $preferences.showModulesMenuInMenuBar
                )
                .toggleStyle(.checkbox)
                .controlSize(.small)

                Spacer()

                Button {
                    Task { await store.refreshModules() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Refresh modules")
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .task {
            await store.refreshModules()
            if selectedModuleId == nil {
                selectedModuleId = store.modules.first?.id
            }
        }
        .sheet(isPresented: $showInstallSheet) {
            InstallModuleSheet(store: store, isPresented: $showInstallSheet)
        }
    }

    private var moduleListPane: some View {
        ScrollView {
            VStack(spacing: 4) {
                ForEach(store.modules) { mod in
                    let isSelected = selectedModule?.id == mod.id
                    HStack(spacing: 8) {
                        Toggle(
                            mod.name,
                            isOn: Binding(
                                get: { mod.enabled },
                                set: { next in
                                    Task { await store.setModuleEnabled(id: mod.id, enabled: next) }
                                }
                            )
                        )
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                        .disabled(store.isBusy)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(mod.name)
                                .font(.subheadline.weight(isSelected ? .semibold : .regular))
                                .lineLimit(1)
                            Text("\(mod.rulesAdded) rules · \(mod.hostsAdded) hosts")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.clear)
                    )
                    .contentShape(Rectangle())
                    .onTapGesture {
                        selectedModuleId = mod.id
                    }
                }
            }
            .padding(10)
        }
    }

    @ViewBuilder
    private var moduleDetailPane: some View {
        if let mod = selectedModule {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(mod.name)
                                .font(.title3.weight(.semibold))
                            Text(mod.id)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Remove", role: .destructive) {
                            Task {
                                await store.removeModule(id: mod.id)
                                selectedModuleId = store.modules.first?.id
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.isBusy)
                    }

                    if let desc = mod.description, !desc.isEmpty {
                        Text(desc)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        let statusText: String = {
                            if let reason = mod.skippedReason, !reason.isEmpty {
                                return "Skipped (\(reason))"
                            }
                            return mod.applied ? "Applied" : "Disabled"
                        }()
                        detailRow("Status", value: statusText)
                        detailRow(
                            "Overlay Summary",
                            value: "\(mod.rulesAdded) rules, \(mod.generalKeysApplied) general keys, \(mod.hostsAdded) hosts"
                        )
                        if let url = mod.urlRedacted, !url.isEmpty {
                            detailRow("Source", value: url)
                        }
                        if !mod.ignoredSections.isEmpty {
                            detailRow(
                                "Ignored Sections",
                                value: mod.ignoredSections.joined(separator: ", ")
                            )
                        }
                    }
                    .velumCard(cornerRadius: 8, padding: 12)

                    if !mod.arguments.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Arguments")
                                .font(.subheadline.weight(.semibold))
                            ForEach(mod.arguments.keys.sorted(), id: \.self) { key in
                                detailRow(key, value: mod.arguments[key] ?? "")
                            }
                        }
                        .velumCard(cornerRadius: 8, padding: 12)
                    }
                }
                .padding(20)
            }
        } else {
            ContentUnavailableView("Select a Module", systemImage: "puzzlepiece.extension")
        }
    }

    private func detailRow(_ label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 115, alignment: .leading)
            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
            Spacer()
        }
    }
}

private struct InstallModuleSheet: View {
    @Bindable var store: VelumStore
    @Binding var isPresented: Bool

    private enum SourceKind: String, CaseIterable, Identifiable {
        case url = "HTTPS URL"
        case text = "Paste / File"
        var id: String { rawValue }
    }

    @State private var sourceKind: SourceKind = .url
    @State private var moduleId: String = ""
    @State private var remoteUrl: String = ""
    @State private var rawContent: String = ""
    @State private var enabledOnInstall: Bool = true
    #if os(macOS)
    @State private var showFileImporter: Bool = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Install .sgmodule")
                    .font(.title3.weight(.semibold))
                Spacer()
                Picker("Source", selection: $sourceKind) {
                    ForEach(SourceKind.allCases) { kind in
                        Text(kind.rawValue).tag(kind)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 210)
            }

            if let error = store.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            TextField("Module ID (optional)", text: $moduleId)
                .textFieldStyle(.roundedBorder)

            if sourceKind == .url {
                TextField("https://example.com/module.sgmodule", text: $remoteUrl)
                    .textFieldStyle(.roundedBorder)
            } else {
                #if os(macOS)
                HStack {
                    Button("Choose .sgmodule File...") {
                        showFileImporter = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
                #endif
                #if !os(tvOS)
                TextEditor(text: $rawContent)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 160)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Color.primary.opacity(0.12))
                    )
                #else
                TextField("Module text", text: $rawContent)
                #endif
            }

            Toggle("Enable immediately", isOn: $enabledOnInstall)

            HStack {
                Button("Cancel") { isPresented = false }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Install") { install() }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.isBusy || !canSubmit)
            }
        }
        .padding(20)
        #if os(macOS)
        .frame(minWidth: 500)
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            if case let .success(urls) = result, let url = urls.first {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    rawContent = text
                    if moduleId.isEmpty {
                        moduleId = url.deletingPathExtension().lastPathComponent
                    }
                }
            }
        }
        #endif
    }

    private var canSubmit: Bool {
        switch sourceKind {
        case .url:
            return !remoteUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .text:
            return !rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private func install() {
        let trimmedId = moduleId.trimmingCharacters(in: .whitespacesAndNewlines)
        let idArg = trimmedId.isEmpty ? nil : trimmedId
        let contentArg = sourceKind == .text ? rawContent : nil
        let urlArg = sourceKind == .url ? remoteUrl.trimmingCharacters(in: .whitespacesAndNewlines) : nil
        Task {
            if await store.installModule(
                id: idArg,
                content: contentArg,
                url: urlArg,
                enabled: enabledOnInstall
            ) {
                isPresented = false
            }
        }
    }
}

// MARK: - Subpage 3: DNS

private struct MoreDnsSubpage: View {
    @Bindable var store: VelumStore

    private enum DnsServerMode: String, CaseIterable, Identifiable {
        case system = "Use system DNS"
        case custom = "Custom DNS servers"
        var id: String { rawValue }
    }

    @State private var dnsMode: DnsServerMode = .system
    @State private var customDnsServer: String = ""
    @State private var encryptedDns: String = ""
    @State private var ruleDns: String = ""
    @State private var alwaysRealIp: String = ""
    @State private var hydrated: Bool = false

    @State private var selectedHostKey: String? = nil
    @State private var showAddHostSheet: Bool = false
    @State private var newHostPattern: String = ""
    @State private var newHostValue: String = ""

    @State private var showInspector: Bool = false
    @State private var probeDomain: String = "example.com"
    @State private var probeType: String = "A"
    @State private var fakeIpSearch: String = ""
    @State private var flushNotice: String? = nil

    private var hosts: [HostEntry] {
        store.compiledProfile?.hosts ?? []
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                dnsSettingsCard
                localDnsMappingCard
                inspectorDisclosure
            }
            .padding(20)
        }
        .task {
            await store.refreshCompiledProfile()
            hydrate()
            await store.refreshFakeIp(query: nil, limit: 200)
        }
        .sheet(isPresented: $showAddHostSheet) {
            addHostSheet
        }
    }

    private var dnsSettingsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("DNS Server")
                    .font(.headline)
                Spacer()
                Button("Save DNS Settings") { saveDnsSettings() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(store.isBusy)
            }

            Picker("DNS Server Mode", selection: $dnsMode) {
                ForEach(DnsServerMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 320)

            VStack(alignment: .leading, spacing: 8) {
                if dnsMode == .custom {
                    fieldRow("Custom DNS (dns-server)", text: $customDnsServer)
                }
                fieldRow("Encrypted DNS (Tier-1 DoQ)", text: $encryptedDns)
                fieldRow("Rule DNS (Tier-2 Proxied)", text: $ruleDns)
                fieldRow("Fake-IP Exempt (always-real-ip)", text: $alwaysRealIp)
            }
        }
        .velumCard()
    }

    private var localDnsMappingCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Local DNS Mapping")
                    .font(.headline)
                Spacer()
                Button {
                    newHostPattern = ""
                    newHostValue = ""
                    showAddHostSheet = true
                } label: {
                    Image(systemName: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Add [Host] mapping")
                .disabled(store.isBusy)

                Button {
                    if let key = selectedHostKey {
                        Task {
                            if await store.applyMutations([.removeHost(host: key)]) {
                                selectedHostKey = nil
                            }
                        }
                    }
                } label: {
                    Image(systemName: "minus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("Remove selected [Host] mapping")
                .disabled(store.isBusy || selectedHostKey == nil)
            }

            if hosts.isEmpty {
                Text("No [Host] entries configured.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 4) {
                    ForEach(hosts) { entry in
                        let isSelected = selectedHostKey == entry.host
                        HStack(spacing: 12) {
                            Text(entry.host)
                                .font(.caption.monospaced().weight(.medium))
                                .frame(minWidth: 160, alignment: .leading)
                            Text(entry.value.surgeText)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            Spacer()
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.primary.opacity(0.025))
                        )
                        .contentShape(Rectangle())
                        .onTapGesture {
                            selectedHostKey = entry.host
                        }
                    }
                }
            }
        }
        .velumCard()
    }

    private var addHostSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Local DNS Mapping")
                .font(.headline)
            TextField("Host or wildcard (e.g. api.local or *.corp.local)", text: $newHostPattern)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
            TextField("IP, alias, or server:192.168.1.1", text: $newHostValue)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
            HStack {
                Spacer()
                Button("Cancel") { showAddHostSheet = false }
                    .buttonStyle(.bordered)
                Button("Add") {
                    let host = newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
                    let val = newHostValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if await store.applyMutations([.upsertHost(host: host, value: val)]) {
                            showAddHostSheet = false
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    store.isBusy
                        || newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || newHostValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .padding(18)
        #if os(macOS)
        .frame(minWidth: 400)
        #endif
    }

    private var inspectorDisclosure: some View {
        DisclosureGroup("DNS Probe & Fake-IP Inspector", isExpanded: $showInspector) {
            VStack(alignment: .leading, spacing: 14) {
                dnsProbeSection
                Divider()
                fakeIpPoolSection
            }
            .padding(.top, 10)
        }
        .velumCard()
    }

    private var dnsProbeSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("3-Way DNS Probe")
                .font(.subheadline.weight(.semibold))

            HStack(spacing: 8) {
                TextField("Domain", text: $probeDomain)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .onSubmit { runProbe() }
                Picker("Type", selection: $probeType) {
                    Text("A").tag("A")
                    Text("AAAA").tag("AAAA")
                    Text("HTTPS").tag("HTTPS")
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 88)
                Button("Probe") { runProbe() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }

            if let probe = store.dnsProbeResult {
                LazyVGrid(
                    columns: [
                        GridItem(.flexible(minimum: 160), spacing: 10),
                        GridItem(.flexible(minimum: 160), spacing: 10),
                        GridItem(.flexible(minimum: 160), spacing: 10),
                    ],
                    spacing: 10
                ) {
                    probeResultColumn(
                        title: "Fake-IP Pool",
                        rttMs: nil,
                        values: probe.fakeIp.map { [$0] } ?? [],
                        error: nil
                    )
                    probeResultColumn(
                        title: "Tier-1 DoQ",
                        rttMs: probe.tier1RttMs,
                        values: probe.tier1Ips,
                        error: probe.tier1Error
                    )
                    probeResultColumn(
                        title: "Tier-2 DNS",
                        rttMs: probe.tier2RttMs,
                        values: probe.tier2Ips,
                        error: probe.tier2Error
                    )
                }
            }
        }
    }

    private func probeResultColumn(
        title: String,
        rttMs: UInt64?,
        values: [String],
        error: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let rttMs {
                    Text("\(rttMs) ms")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(VelumLatencyStyle.color(for: rttMs))
                }
            }
            if let error, !error.isEmpty {
                Text(error)
                    .font(.caption.monospaced())
                    .foregroundStyle(.red)
            } else if values.isEmpty {
                Text("None")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text(values.joined(separator: ", "))
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .padding(10)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    private var fakeIpPoolSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("Fake-IP Pool (\(store.fakeIpEntries.count))")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if let flushNotice {
                    Text(flushNotice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                TextField("Filter domain or IP...", text: $fakeIpSearch)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(maxWidth: 190)
                    .onSubmit {
                        Task { await store.refreshFakeIp(query: fakeIpSearch, limit: 200) }
                    }
                Button("Search") {
                    Task { await store.refreshFakeIp(query: fakeIpSearch, limit: 200) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Button("Flush DNS Cache", role: .destructive) {
                    Task {
                        if let cleared = await store.flushDns() {
                            flushNotice = "Cleared \(cleared) entries"
                        }
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if store.fakeIpEntries.isEmpty {
                Text("No Fake-IP mappings matching current filter.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 4) {
                    ForEach(store.fakeIpEntries.prefix(100)) { entry in
                        HStack {
                            Text(entry.ip)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .frame(width: 140, alignment: .leading)
                            Text(entry.domain)
                                .font(.caption.monospaced())
                                .lineLimit(1)
                                .textSelection(.enabled)
                            Spacer()
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
    }

    private func fieldRow(_ label: String, text: Binding<String>) -> some View {
        HStack(spacing: 12) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 210, alignment: .leading)
            TextField(label, text: text)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .font(.caption.monospaced())
        }
    }

    private func hydrate() {
        guard let g = store.compiledProfile?.general else { return }
        if !hydrated {
            let trimmed = g.dnsServer.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            if trimmed.isEmpty || (trimmed.count == 1 && trimmed[0].lowercased() == "system") {
                dnsMode = .system
                customDnsServer = ""
            } else {
                dnsMode = .custom
                customDnsServer = trimmed.joined(separator: ", ")
            }
            encryptedDns = g.encryptedDnsServer.joined(separator: ", ")
            ruleDns = g.ruleDnsServer.joined(separator: ", ")
            alwaysRealIp = g.alwaysRealIp.joined(separator: ", ")
            hydrated = true
        }
    }

    private func saveDnsSettings() {
        func optionalMutation(key: String, raw: String) -> ConfigMutation {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty
                ? .removeGeneralKey(key: key)
                : .setGeneralKey(key: key, value: trimmed)
        }
        let dnsMutation: ConfigMutation = {
            switch dnsMode {
            case .system:
                return .setGeneralKey(key: "dns-server", value: "system")
            case .custom:
                return optionalMutation(key: "dns-server", raw: customDnsServer)
            }
        }()
        let mutations: [ConfigMutation] = [
            dnsMutation,
            optionalMutation(key: "encrypted-dns-server", raw: encryptedDns),
            optionalMutation(key: "rule-dns-server", raw: ruleDns),
            optionalMutation(key: "always-real-ip", raw: alwaysRealIp),
        ]
        Task { _ = await store.applyMutations(mutations) }
    }

    private func runProbe() {
        Task { await store.runDnsProbe(domain: probeDomain, recordType: probeType) }
    }
}

// MARK: - Subpage 4: Settings (4-Tab Segmented View)

private struct MoreSettingsSubpage: View {
    @Bindable var store: VelumStore
    @Bindable var navigation: VelumNavigationState

    private enum SettingsTab: String, CaseIterable, Identifiable {
        case general = "General"
        case accessPorts = "Access & Ports"
        case diagnostics = "Diagnostic Settings"
        case advanced = "Advanced"
        var id: String { rawValue }
    }

    private enum LogLevelChoice: String, CaseIterable, Identifiable {
        case followProfile = "follow_profile"
        case error = "error"
        case warn = "warn"
        case info = "info"
        case debug = "debug"
        case trace = "trace"

        var id: String { rawValue }

        var displayLabel: String {
            switch self {
            case .followProfile: return "Follow Profile"
            case .error: return "Error"
            case .warn: return "Warning"
            case .info: return "Info"
            case .debug: return "Debug"
            case .trace: return "Trace"
            }
        }

        var asLogLevel: LogLevel? {
            switch self {
            case .followProfile: return nil
            case .error: return .error
            case .warn: return .warn
            case .info: return .info
            case .debug: return .debug
            case .trace: return .trace
            }
        }

        static func fromOverride(_ level: LogLevel?) -> Self {
            switch level {
            case nil: return .followProfile
            case .error: return .error
            case .warn: return .warn
            case .info: return .info
            case .debug: return .debug
            case .trace: return .trace
            }
        }
    }

    @State private var tab: SettingsTab = .general

    // General
    @State private var ipv6: Bool = false
    @State private var ipv6Vif: Bool = false
    @State private var vifLockdown: Bool = true
    @State private var utunMtuText: String = ""
    @State private var geoipCustomUrl: String = ""
    @State private var autoUpdateGeoipWeekly: Bool = true

    // Access & Ports
    @State private var allowWifiAccess: Bool = false
    @State private var httpListen: String = ""
    @State private var socks5Listen: String = ""
    @State private var mtprotoListen: String = ""

    // Diagnostic Settings
    @State private var logLevelChoice: LogLevelChoice = .followProfile

    // Advanced
    @State private var internetTestUrl: String = ""
    @State private var proxyTestUrl: String = ""
    @State private var testTimeoutText: String = "5"
    @State private var blockQuic: BlockQuicMode = .adaptive
    @State private var excludeSimpleHostnames: Bool = false

    @State private var hydrated: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("Settings Section", selection: $tab) {
                    ForEach(SettingsTab.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .controlSize(.small)
                .frame(maxWidth: 480)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch tab {
                    case .general:
                        generalTab
                    case .accessPorts:
                        accessPortsTab
                    case .diagnostics:
                        diagnosticsTab
                    case .advanced:
                        advancedTab
                    }
                }
                .padding(.bottom, 20)
            }
        }
        .task {
            await store.refreshCompiledProfile()
            await store.refreshDaemonSettings()
            hydrate()
        }
    }

    private var generalTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                Section("Network") {
                    Toggle("IPv6", isOn: $ipv6)
                    Toggle("Velum VIF IPv6", isOn: $ipv6Vif)
                    Toggle("VIF Lockdown", isOn: $vifLockdown)
                    HStack {
                        Text("utun MTU")
                        Spacer()
                        Text(utunMtuText.isEmpty ? "--" : "\(utunMtuText) bytes")
                            .font(.body.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }

                Section("GeoIP Database") {
                    TextField(
                        "URL",
                        text: $geoipCustomUrl,
                        prompt: Text("Default (Country.mmdb)")
                    )
                    .font(.body.monospaced())

                    Toggle(
                        "Automatic updates GeoIP database weekly",
                        isOn: Binding(
                            get: { autoUpdateGeoipWeekly },
                            set: { next in
                                autoUpdateGeoipWeekly = next
                                Task {
                                    _ = await store.updateDaemonSettings(
                                        DaemonSettingsPatch(autoUpdateGeoipWeekly: next)
                                    )
                                }
                            }
                        )
                    )

                    HStack {
                        Text(geoipStatusLabel)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Update Now") {
                            Task {
                                _ = await store.updateDaemonSettings(
                                    DaemonSettingsPatch(geoipCustomUrl: geoipCustomUrl)
                                )
                                _ = await store.updateGeoIpDatabase()
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.isBusy)
                    }
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save General Settings") {
                    Task {
                        _ = await store.applyMutations([
                            .setGeneralKey(key: "ipv6", value: ipv6 ? "true" : "false"),
                            .setGeneralKey(key: "ipv6-vif", value: ipv6Vif ? "true" : "false"),
                            .setGeneralKey(key: "vif-lockdown", value: vifLockdown ? "true" : "false"),
                        ])
                        _ = await store.updateDaemonSettings(
                            DaemonSettingsPatch(
                                geoipCustomUrl: geoipCustomUrl,
                                autoUpdateGeoipWeekly: autoUpdateGeoipWeekly
                            )
                        )
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
    }

    private var geoipStatusLabel: String {
        guard let settings = store.daemonSettings else { return "Status unavailable" }
        let installedText = settings.geoipInstalled ? "Installed" : "Not installed"
        if let updatedMs = settings.geoipLastUpdatedUnixMs, updatedMs > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(updatedMs) / 1000.0)
            let formatted = DateFormatter.localizedString(
                from: date,
                dateStyle: .medium,
                timeStyle: .short
            )
            return "\(installedText) · Updated \(formatted)"
        }
        return installedText
    }

    private var accessPortsTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                Section("Access & Ports") {
                    Toggle("Allow LAN Proxy Access", isOn: $allowWifiAccess)
                    TextField("HTTP Listen", text: $httpListen)
                        .font(.body.monospaced())
                    TextField("SOCKS5 Listen", text: $socks5Listen)
                        .font(.body.monospaced())
                    TextField("MTProto Listen", text: $mtprotoListen)
                        .font(.body.monospaced())
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save Access & Ports") {
                    func optionalKey(_ key: String, _ raw: String) -> ConfigMutation {
                        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                        return trimmed.isEmpty
                            ? .removeGeneralKey(key: key)
                            : .setGeneralKey(key: key, value: trimmed)
                    }
                    Task {
                        _ = await store.applyMutations([
                            .setGeneralKey(
                                key: "allow-wifi-access",
                                value: allowWifiAccess ? "true" : "false"
                            ),
                            optionalKey("http-listen", httpListen),
                            optionalKey("socks5-listen", socks5Listen),
                            optionalKey("mtproto-listen", mtprotoListen),
                        ])
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
    }

    private var diagnosticsTab: some View {
        let stateDir = store.daemonSettings?.stateDir ?? ""
        return Form {
            Section("Diagnostic Settings") {
                Picker(
                    "Log Level",
                    selection: Binding(
                        get: { logLevelChoice },
                        set: { next in
                            logLevelChoice = next
                            Task {
                                let patch = next == .followProfile
                                    ? DaemonSettingsPatch(clearLogLevelOverride: true)
                                    : DaemonSettingsPatch(logLevelOverride: next.asLogLevel)
                                _ = await store.updateDaemonSettings(patch)
                            }
                        }
                    )
                ) {
                    ForEach(LogLevelChoice.allCases) { item in
                        Text(item.displayLabel).tag(item)
                    }
                }

                Text("Stored on this Mac; does not modify the profile file.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack(spacing: 10) {
                    Button("Show Log") {
                        navigation.moreDestination = .logbook
                    }
                    .buttonStyle(.bordered)

                    #if os(macOS)
                    Button("Reveal State Folder in Finder") {
                        if !stateDir.isEmpty {
                            NSWorkspace.shared.open(URL(fileURLWithPath: stateDir))
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(stateDir.isEmpty)
                    #endif
                }
            }
        }
        .formStyle(.grouped)
    }

    private var advancedTab: some View {
        VStack(alignment: .leading, spacing: 14) {
            Form {
                Section("Connectivity & Policy") {
                    TextField("Internet Testing URL", text: $internetTestUrl)
                        .font(.body.monospaced())
                    TextField("Proxy Testing URL", text: $proxyTestUrl)
                        .font(.body.monospaced())
                    TextField("Proxy Testing Timeout (s)", text: $testTimeoutText)
                        .font(.body.monospacedDigit())
                    Picker("QUIC Blocking Policy", selection: $blockQuic) {
                        ForEach(BlockQuicMode.allCases, id: \.self) { mode in
                            Text(mode.surgeValue).tag(mode)
                        }
                    }
                    Toggle("Exclude Simple Hostnames", isOn: $excludeSimpleHostnames)
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Save Advanced Settings") {
                    func optionalKey(_ key: String, _ raw: String) -> ConfigMutation {
                        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                        return trimmed.isEmpty
                            ? .removeGeneralKey(key: key)
                            : .setGeneralKey(key: key, value: trimmed)
                    }
                    var mutations: [ConfigMutation] = [
                        optionalKey("internet-test-url", internetTestUrl),
                        optionalKey("proxy-test-url", proxyTestUrl),
                        .setGeneralKey(key: "block-quic", value: blockQuic.surgeValue),
                        .setGeneralKey(
                            key: "exclude-simple-hostnames",
                            value: excludeSimpleHostnames ? "true" : "false"
                        ),
                    ]
                    let timeoutTrim = testTimeoutText.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let secs = UInt64(timeoutTrim), secs > 0 {
                        mutations.append(.setGeneralKey(key: "test-timeout", value: String(secs)))
                    }
                    Task { _ = await store.applyMutations(mutations) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 20)
        }
    }

    private func hydrate() {
        if let g = store.compiledProfile?.general, !hydrated {
            ipv6 = g.ipv6
            ipv6Vif = g.ipv6Vif
            vifLockdown = g.vifLockdown
            allowWifiAccess = g.allowWifiAccess
            blockQuic = g.blockQuic
            excludeSimpleHostnames = g.excludeSimpleHostnames
            httpListen = g.httpListen ?? ""
            socks5Listen = g.socks5Listen ?? ""
            mtprotoListen = g.mtprotoListen ?? ""
            internetTestUrl = g.internetTestUrl ?? ""
            proxyTestUrl = g.proxyTestUrl ?? ""
            testTimeoutText = String(g.testTimeoutSecs)
            utunMtuText = store.overview?.utunMtu.map(String.init) ?? ""
            hydrated = true
        }
        if let settings = store.daemonSettings {
            geoipCustomUrl = settings.geoipCustomUrl ?? ""
            autoUpdateGeoipWeekly = settings.autoUpdateGeoipWeekly
            logLevelChoice = LogLevelChoice.fromOverride(settings.logLevelOverride)
        }
    }
}

// MARK: - Subpage 5: Appearance

private struct MoreAppearanceSubpage: View {
    @State private var preferences = VelumPreferences.shared

    var body: some View {
        ScrollView {
            Form {
                Section("Color Theme") {
                    Picker("Theme", selection: $preferences.themeMode) {
                        ForEach(VelumThemeMode.allCases) { mode in
                            Text(mode.displayLabel).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                Section("Menu Bar Icon") {
                    Picker("Display Mode", selection: $preferences.menuBarDisplayMode) {
                        ForEach(VelumMenuBarDisplayMode.allCases) { mode in
                            Text(mode.displayLabel).tag(mode)
                        }
                    }
                    Toggle(
                        "Display current outbound mode",
                        isOn: $preferences.showOutboundModeInMenuBar
                    )
                    Toggle(
                        "Gray out when neither System Proxy nor Enhanced Mode is enabled",
                        isOn: $preferences.grayOutWhenInactive
                    )
                    Toggle(
                        "Show connectivity quality in menu",
                        isOn: $preferences.showConnectivityQualityInMenu
                    )
                }

                Section("Window & Dock") {
                    Picker("Show Dock Icon", selection: $preferences.dockIconPolicy) {
                        ForEach(VelumDockIconPolicy.allCases) { policy in
                            Text(policy.displayLabel).tag(policy)
                        }
                    }
                    Toggle(
                        "Show main window after launching",
                        isOn: $preferences.showMainWindowOnLaunch
                    )
                }
            }
            .formStyle(.grouped)
            .padding(.bottom, 20)
        }
    }
}

// MARK: - Subpage 6: Telegram & CLI

private struct MoreTelegramCliSubpage: View {
    @Bindable var store: VelumStore
    @State private var coverDomain: String = ""
    @State private var copiedShell: Bool = false
    @State private var copiedLink: String? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                telegramCard
                shellExportCard
            }
            .padding(20)
        }
        .task {
            await store.refreshTelegramLinks(regenerateSecret: false, coverDomain: nil)
            if coverDomain.isEmpty, let existing = store.telegramLinks?.coverDomain {
                coverDomain = existing
            }
        }
    }

    private var telegramCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Telegram MTProto")
                    .font(.headline)
                Spacer()
                if let listen = store.telegramLinks?.listen {
                    Text(listen)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 8) {
                TextField("Fake-TLS cover domain (optional)", text: $coverDomain)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                    .frame(maxWidth: 280)
                Button("Regenerate Secret") {
                    Task { await store.regenerateTelegramSecret(coverDomain: coverDomain) }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let links = store.telegramLinks?.links, !links.isEmpty {
                HStack(alignment: .top, spacing: 16) {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(links, id: \.self) { link in
                            HStack(spacing: 8) {
                                Text(link)
                                    .font(.caption.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                                Spacer()
                                Button(copiedLink == link ? "Copied" : "Copy") {
                                    VelumClipboard.copy(link)
                                    copiedLink = link
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    #if canImport(CoreImage)
                    if let first = links.first,
                       let qr = QRCodeGenerator.generateSwiftUIImage(from: first, scale: 6)
                    {
                        qr
                            .frame(width: 132, height: 132)
                            .padding(6)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 8))
                    }
                    #endif
                }
            } else {
                Text("Configure mtproto-listen and mtproto-secret in Settings or regenerate a secret to enable Telegram deep links.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .velumCard()
    }

    private var shellExportCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Shell Export Command")
                    .font(.headline)
                Spacer()
                Button(copiedShell ? "Copied" : "Copy Shell Export Command") {
                    VelumClipboard.copy(store.shellExportCommand)
                    copiedShell = true
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            Text(store.shellExportCommand)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
        }
        .velumCard()
    }
}
#endif
