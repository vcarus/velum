#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#endif

/// Consolidated `Profiles & Modules` section (`Cmd+6`) hosting Profile storage & management,
/// bidirectional Raw `.conf` editing with clickable warning jump targets, and `.sgmodule` runtime
/// overlays (`V008`).
public struct ProfilesModulesDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    @State private var selectedProfileName: String? = nil
    @State private var showImportWizard: Bool = false
    @State private var showCreateSheet: Bool = false
    @State private var newProfileName: String = "Default"
    @State private var showInstallUrlSheet: Bool = false
    @State private var remoteProfileUrl: String = ""
    @State private var remoteProfileName: String = ""
    @State private var activateInstalledProfile: Bool = true

    @State private var preferences = VelumPreferences.shared
    @State private var selectedModuleId: String? = nil
    @State private var showInstallModuleSheet: Bool = false

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    private var selectedProfile: ProfileInfo? {
        guard let selectedProfileName else { return nil }
        return store.profiles.first(where: { $0.name == selectedProfileName })
    }

    private var selectedModule: ModuleView? {
        guard let selectedModuleId else { return store.modules.first }
        return store.modules.first(where: { $0.id == selectedModuleId }) ?? store.modules.first
    }

    public var body: some View {
        VStack(spacing: 0) {
            topBar
            Divider()
            Group {
                switch navigation.profilesModulesTab {
                case .profiles:
                    profilesTabView
                case .rawConf:
                    rawEditorTabView
                case .modules:
                    modulesTabView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task {
            await store.refreshDaemonSettings()
            await store.refreshProfiles()
            await store.refreshCompiledProfile()
            await store.refreshRawProfile(force: !store.rawProfileDirty)
            await store.refreshModules()
            if selectedProfileName == nil {
                selectedProfileName = store.profiles.first(where: { $0.active })?.name
                    ?? store.profiles.first?.name
            }
            if selectedModuleId == nil {
                selectedModuleId = store.modules.first?.id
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
        .sheet(isPresented: $showInstallModuleSheet) {
            InstallSgModuleSheet(store: store, isPresented: $showInstallModuleSheet)
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        HStack(spacing: 10) {
            Picker("Tab", selection: $navigation.profilesModulesTab) {
                ForEach(ProfilesModulesTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.small)
            .frame(maxWidth: 300)

            Spacer()

            switch navigation.profilesModulesTab {
            case .profiles:
                Button("Import Surge.conf...") {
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

                Button {
                    Task { await store.reloadProfile() }
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)

            case .rawConf:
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

            case .modules:
                Button {
                    showInstallModuleSheet = true
                } label: {
                    Label("Install .sgmodule...", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button {
                    Task { await store.refreshModules() }
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Tab 1: Profiles

    private var profilesTabView: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    profileStorageCard
                    profilesListCard
                }
                .padding(16)
            }

            Divider()

            HStack(spacing: 8) {
                Button {
                    newProfileName = suggestedProfileName()
                    showCreateSheet = true
                } label: {
                    Label("New", systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)

                Button(role: .destructive) {
                    if let target = selectedProfile, !target.active {
                        Task {
                            if await store.deleteProfile(name: target.name) {
                                selectedProfileName = store.profiles.first(where: { $0.active })?.name
                            }
                        }
                    }
                } label: {
                    Label("Delete", systemImage: "minus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy || selectedProfile == nil || selectedProfile?.active == true)

                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
    }

    private var profileStorageCard: some View {
        let profileDir = store.daemonSettings?.profileDir ?? ""
        let autoReload = store.daemonSettings?.autoReloadProfile ?? true

        return VStack(alignment: .leading, spacing: 10) {
            VelumSectionEyebrow("Profile Storage")

            HStack(spacing: 8) {
                Text("Folder")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(width: 60, alignment: .leading)
                Text(profileDir.isEmpty ? "--" : profileDir)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    #if !os(tvOS)
                    .textSelection(.enabled)
                    #endif
                Spacer()
                #if os(macOS)
                Button("Reveal in Finder") {
                    if !profileDir.isEmpty {
                        NSWorkspace.shared.open(URL(fileURLWithPath: profileDir))
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(profileDir.isEmpty)

                Button("Change Folder...") {
                    chooseProfileFolder()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.isBusy)
                #endif
            }

            Toggle(
                "Automatically reload when modified externally",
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
        .velumPane()
    }

    private var profilesListCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            VelumSectionEyebrow("Installed Profiles (\(store.profiles.count))")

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
        .velumPane()
    }

    // MARK: - Tab 2: Raw .conf

    private var rawEditorTabView: some View {
        let warnings = store.compiledProfile?.warnings ?? []

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text(store.rawProfileName.isEmpty ? "Active Profile" : "\(store.rawProfileName).conf")
                    .font(.subheadline.monospaced().weight(.semibold))
                if store.rawProfileDirty {
                    CapabilityChip("Unsaved", tint: .orange)
                }
                Spacer()
                if let targetLine = navigation.rawEditorTargetLine {
                    Text("Line \(targetLine)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if !warnings.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Label("\(warnings.count) warnings", systemImage: "exclamationmark.triangle.fill")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                        ForEach(warnings) { warning in
                            Button {
                                if let line = warning.line {
                                    navigation.rawEditorTargetLine = line
                                }
                            } label: {
                                let prefix = warning.line.map { "L\($0): " } ?? ""
                                Text("\(prefix)\(warning.message)")
                                    .font(.caption2.monospaced())
                                    .lineLimit(1)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }

            if let builder = VelumPlatformBridge.rawConfEditorBuilder {
                builder(store, navigation)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.75)
                    )
            } else {
                #if !os(tvOS)
                TextEditor(
                    text: Binding(
                        get: { store.rawProfileText },
                        set: { store.updateRawProfileDraft($0) }
                    )
                )
                .font(.system(.caption, design: .monospaced))
                .autocorrectionDisabled()
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.75)
                )
                #else
                ScrollView {
                    Text(store.rawProfileText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                #endif
            }
        }
        .padding(14)
    }

    // MARK: - Tab 3: Modules

    private var modulesTabView: some View {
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
                        .frame(minWidth: 230, maxWidth: 290)
                    Divider()
                    moduleDetailPane
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }

            Divider()

            HStack(spacing: 12) {
                Toggle(
                    "Show modules menu in menu bar",
                    isOn: $preferences.showModulesMenuInMenuBar
                )
                #if os(macOS)
                .toggleStyle(.checkbox)
                #endif
                .controlSize(.small)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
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
                    .padding(.vertical, 7)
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
                    .velumPane()

                    if !mod.arguments.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            VelumSectionEyebrow("Arguments")
                            ForEach(mod.arguments.keys.sorted(), id: \.self) { key in
                                detailRow(key, value: mod.arguments[key] ?? "")
                            }
                        }
                        .velumPane()
                    }
                }
                .padding(16)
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
                #if !os(tvOS)
                .textSelection(.enabled)
                #endif
            Spacer()
        }
    }

    // MARK: - Sheets & Helpers

    private var createProfileSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("New Profile")
                .font(.headline)
            TextField("Profile Name", text: $newProfileName)
                .velumRoundedTextField()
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
                .velumRoundedTextField()
                .font(.caption.monospaced())
            TextField("Profile Name (optional)", text: $remoteProfileName)
                .velumRoundedTextField()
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
}

private struct InstallSgModuleSheet: View {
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
                .velumRoundedTextField()

            if sourceKind == .url {
                TextField("https://example.com/module.sgmodule", text: $remoteUrl)
                    .velumRoundedTextField()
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
#endif
