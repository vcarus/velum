#if canImport(SwiftUI)
import SwiftUI
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#endif

/// Compatibility alias preserving pre-V011 references in `AdaptivePlatformShells` and XCTests.
public typealias ProfilesModulesDashboardView = ProfilesDashboardView

/// Dedicated `Profiles` section (`Cmd+6`) pairing a left file tree of master `.conf` profiles and
/// detached `#!include` (`.dconf`) fragments with a right full-height syntax-highlighted
/// `MacConfTextView` editor and one-click `Clean Surge Items` sanitization (`V008`, `V011`).
public struct ProfilesDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum EditorTarget: Equatable {
        case activeProfile
        case detached(String)
    }

    @State private var editorTarget: EditorTarget = .activeProfile
    @State private var detachedDraft: String = ""
    @State private var detachedOriginal: String = ""
    @State private var sanitizeBanner: String? = nil
    @State private var showUnsavedSwitchAlert: Bool = false
    @State private var pendingEditorTarget: EditorTarget? = nil
    @State private var pendingSwitchProfileName: String? = nil

    @State private var showImportWizard: Bool = false
    @State private var showCreateSheet: Bool = false
    @State private var newProfileName: String = "Default"
    @State private var showInstallUrlSheet: Bool = false
    @State private var remoteProfileUrl: String = ""
    @State private var remoteProfileName: String = ""
    @State private var activateInstalledProfile: Bool = true

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    private var isDetachedDirty: Bool {
        if case .detached = editorTarget {
            return detachedDraft != detachedOriginal
        }
        return false
    }

    private var isCurrentEditorDirty: Bool {
        switch editorTarget {
        case .activeProfile:
            return store.rawProfileDirty
        case .detached:
            return isDetachedDirty
        }
    }

    private var currentFilenameLabel: String {
        switch editorTarget {
        case .activeProfile:
            return store.rawProfileName.isEmpty ? "Active Profile" : "\(store.rawProfileName).conf"
        case let .detached(filename):
            return filename
        }
    }

    private var currentEditorIdentity: String {
        switch editorTarget {
        case .activeProfile:
            return "master:\(store.rawProfileName)"
        case let .detached(filename):
            return "detached:\(filename)"
        }
    }

    public var body: some View {
        HStack(spacing: 0) {
            leftFileTree
                .frame(width: 245)
            Divider()
            rightCodeEditorPane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Color.clear
                    .frame(width: 1, height: 1)
                    .accessibilityHidden(true)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Menu {
                    Button("New Blank Profile...") {
                        store.dismissError()
                        newProfileName = suggestedProfileName()
                        showCreateSheet = true
                    }
                    Button("Import Surge Profile...") {
                        store.dismissError()
                        showImportWizard = true
                    }
                    Button("Install from URL...") {
                        store.dismissError()
                        remoteProfileUrl = ""
                        remoteProfileName = ""
                        activateInstalledProfile = true
                        showInstallUrlSheet = true
                    }
                    Divider()
                    Button("Clean Surge Directives") {
                        runSanitize(name: nil)
                    }
                    .disabled(store.isBusy)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 11, weight: .semibold))
                        Text("Add / Import")
                            .font(.system(size: 12, weight: .medium))
                        Image(systemName: "chevron.down")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    .foregroundStyle(Color.primary)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(Color.primary.opacity(0.07))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.14), lineWidth: 1)
                    )
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Create, Import, or Clean Profiles")

                VelumToolbarSecondaryButton(
                    title: "Revert",
                    isDisabled: !isCurrentEditorDirty || store.isBusy
                ) {
                    revertCurrentEditor()
                }

                VelumToolbarPrimaryButton(
                    title: "Save & Reload",
                    systemImage: "checkmark.circle",
                    isDisabled: store.isBusy
                ) {
                    saveCurrentEditor()
                }
            }
        }
        #endif
        .task {
            if store.daemonSettings == nil {
                await store.refreshDaemonSettings()
            }
            if store.profiles.isEmpty {
                await store.refreshProfiles()
            }
            if store.detachedConfigs.isEmpty {
                await store.refreshDetachedConfigs(silent: true)
            }
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
            if store.rawProfileText.isEmpty && !store.rawProfileDirty {
                await store.refreshRawProfile(force: false)
            }
        }
        .sheet(isPresented: $showImportWizard) {
            SurgeImportWizardSheet(store: store, isPresented: $showImportWizard)
                .velumPresentationAppearance()
        }
        .sheet(isPresented: $showCreateSheet) {
            createProfileSheet
                .velumPresentationAppearance()
        }
        .sheet(isPresented: $showInstallUrlSheet) {
            installFromUrlSheet
                .velumPresentationAppearance()
        }
        .alert("Unsaved Changes in \(currentFilenameLabel)", isPresented: $showUnsavedSwitchAlert) {
            Button("Save & Switch") {
                Task {
                    if await saveCurrentEditorAsync() {
                        performPendingSwitch()
                    }
                }
            }
            Button("Discard Changes", role: .destructive) {
                revertCurrentEditor()
                performPendingSwitch()
            }
            Button("Cancel", role: .cancel) {
                pendingEditorTarget = nil
                pendingSwitchProfileName = nil
            }
        } message: {
            Text("Save or discard your edits before switching files.")
        }
    }

    // MARK: - Left Column: Master Profiles (.conf) + Detached Files (.dconf) + Folder Footer

    private var leftFileTree: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("MASTER PROFILES (.CONF)")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(.tertiary)
                            Spacer()
                            Text("\(store.profiles.count)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                        }
                        .padding(.horizontal, 6)

                        if store.profiles.isEmpty {
                            Text("No profiles found")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                        } else {
                            ForEach(store.profiles) { profile in
                                profileTreeRow(profile)
                            }
                        }
                    }

                    Divider()

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("DETACHED FILES (.DCONF)")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(.tertiary)
                            Spacer()
                            Text("\(store.detachedConfigs.count)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                        }
                        .padding(.horizontal, 6)

                        if store.detachedConfigs.isEmpty {
                            Text("No #!include .dconf files")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                        } else {
                            ForEach(store.detachedConfigs) { item in
                                detachedTreeRow(item)
                            }
                        }
                    }
                }
                .padding(10)
            }

            Divider()

            profileFolderFooter
        }
        .velumCanvasBackground()
    }

    private func profileTreeRow(_ profile: ProfileInfo) -> some View {
        let isEditingActive = profile.active && editorTarget == .activeProfile
        return HStack(spacing: 8) {
            Circle()
                .fill(profile.active ? Color.green : Color.secondary.opacity(0.35))
                .frame(width: 7, height: 7)

            VStack(alignment: .leading, spacing: 1) {
                VelumTruncatingText(
                    profile.name,
                    tooltip: "\(profile.name).conf (\(profile.proxyCount) proxies, \(profile.ruleCount) rules)",
                    truncationMode: .middle,
                    monospaced: false,
                    fontSize: 12.5,
                    fontWeight: isEditingActive ? .semibold : .medium
                )
                Text("\(profile.proxyCount) proxies \u{00B7} \(profile.ruleCount) rules")
                    .font(.system(size: 10.5).monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 4)

            if !profile.active {
                Button("Activate") {
                    requestSwitchToProfile(profile)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(store.isBusy)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(isEditingActive ? Color.accentColor.opacity(0.14) : Color.clear)
        )
        .contentShape(Rectangle())
        #if !os(tvOS)
        .help("\(profile.name).conf (\(profile.proxyCount) proxies, \(profile.ruleCount) rules)")
        #endif
        .onTapGesture {
            requestSwitchToProfile(profile)
        }
        .contextMenu {
            Button("Clean Unsupported Surge Items") {
                runSanitize(name: profile.name)
            }
            #if os(macOS)
            if let dir = store.daemonSettings?.profileDir, !dir.isEmpty {
                Button("Reveal in Finder") {
                    let path = (dir as NSString).appendingPathComponent("\(profile.name).conf")
                    VelumPlatformBridge.revealFileInFinder?(path)
                }
            }
            #endif
            if !profile.active {
                Divider()
                Button("Delete Profile", role: .destructive) {
                    Task { _ = await store.deleteProfile(name: profile.name) }
                }
            }
        }
    }

    private func detachedTreeRow(_ item: DetachedConfigInfo) -> some View {
        let isSelected = editorTarget == .detached(item.filename)
        return HStack(spacing: 8) {
            Image(systemName: "doc.plaintext")
                .font(.caption)
                .foregroundStyle(item.referencedByActive ? Color.accentColor : Color.secondary)

            VStack(alignment: .leading, spacing: 1) {
                VelumTruncatingText(
                    item.filename,
                    tooltip: item.filename,
                    truncationMode: .middle,
                    monospaced: true,
                    fontSize: 12,
                    fontWeight: isSelected ? .semibold : .regular
                )
                HStack(spacing: 5) {
                    Text(VelumFormatters.bytes(item.sizeBytes))
                        .font(.system(size: 10).monospacedDigit())
                        .foregroundStyle(.secondary)
                    if item.referencedByActive {
                        Text("Included")
                            .font(.system(size: 9.5, weight: .medium))
                            .foregroundStyle(Color.accentColor)
                    }
                }
            }

            Spacer(minLength: 4)

            if !item.referencedByActive {
                Button {
                    Task {
                        if await store.deleteDetachedConfig(filename: item.filename),
                           isSelected
                        {
                            editorTarget = .activeProfile
                        }
                    }
                } label: {
                    Image(systemName: "trash")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Delete unreferenced .dconf file")
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.clear)
        )
        .contentShape(Rectangle())
        #if !os(tvOS)
        .help(item.filename)
        #endif
        .onTapGesture {
            requestOpenDetachedFile(item.filename)
        }
    }

    private var profileFolderFooter: some View {
        let profileDir = store.daemonSettings?.profileDir ?? ""
        let resolvedDisplayPath = profileDir.isEmpty
            ? "/Library/Application Support/Velum"
            : (profileDir as NSString).abbreviatingWithTildeInPath
        let autoReload = store.daemonSettings?.autoReloadProfile ?? true

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("Profile Folder")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                #if os(macOS)
                if !profileDir.isEmpty {
                    Button {
                        VelumPlatformBridge.revealFileInFinder?(profileDir)
                    } label: {
                        Image(systemName: "arrow.up.forward.square")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .help("Reveal Profile Folder in Finder")
                }
                #endif
            }

            let fullProfileDir = profileDir.isEmpty ? "/Library/Application Support/Velum" : profileDir
            VelumTruncatingText(
                resolvedDisplayPath,
                tooltip: fullProfileDir,
                truncationMode: .middle,
                monospaced: true,
                fontSize: 11,
                isSecondary: true
            )

            HStack(spacing: 8) {
                #if os(macOS)
                Button("Choose Folder...") {
                    chooseProfileFolder()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(store.isBusy)
                #endif

                Spacer(minLength: 4)

                Toggle(
                    "Auto-Reload",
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
                #if os(macOS)
                .toggleStyle(.checkbox)
                #endif
                .controlSize(.small)
                .disabled(store.isBusy)
            }
        }
        .padding(10)
    }

    // MARK: - Right Column: Syntax-Highlighted Editor + Warnings + Sanitize Banner

    private var rightCodeEditorPane: some View {
        let warnings = store.compiledProfile?.warnings ?? []
        let editorFullPath: String = {
            if let dir = store.daemonSettings?.profileDir, !dir.isEmpty {
                return (dir as NSString).appendingPathComponent(currentFilenameLabel)
            }
            return currentFilenameLabel
        }()

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                VelumTruncatingText(
                    currentFilenameLabel,
                    tooltip: editorFullPath,
                    truncationMode: .middle,
                    monospaced: true,
                    fontSize: 13,
                    fontWeight: .semibold
                )
                if isCurrentEditorDirty {
                    CapabilityChip("Unsaved", tint: .orange)
                }
                Spacer()
                if editorTarget == .activeProfile, let targetLine = navigation.rawEditorTargetLine {
                    Text("Line \(targetLine)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                #if !os(macOS)
                Button("Clean Surge") { runSanitize(name: nil) }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                Button("Save") { saveCurrentEditor() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                #endif
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)

            if let sanitizeBanner {
                HStack(spacing: 8) {
                    Image(systemName: "sparkles")
                        .foregroundStyle(.green)
                    Text(sanitizeBanner)
                        .font(.caption)
                    Spacer()
                    Button {
                        self.sanitizeBanner = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.green.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
                .padding(.horizontal, 14)
                .padding(.bottom, 8)
            }

            if editorTarget == .activeProfile && !warnings.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Label(
                            "\(warnings.count) warnings",
                            systemImage: "exclamationmark.triangle.fill"
                        )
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
                .padding(.horizontal, 14)
                .padding(.bottom, 8)
            }

            Divider()

            editorBody
                .id(currentEditorIdentity)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private var editorBody: some View {
        switch editorTarget {
        case .activeProfile:
            if let builder = VelumPlatformBridge.rawConfEditorBuilder {
                builder(store, navigation)
            } else {
                fallbackTextEditor(
                    text: Binding(
                        get: { store.rawProfileText },
                        set: { store.updateRawProfileDraft($0) }
                    )
                )
            }
        case let .detached(filename):
            if let builder = VelumPlatformBridge.detachedConfEditorBuilder {
                builder($detachedDraft) {
                    Task {
                        if await store.saveDetachedConfig(filename: filename, content: detachedDraft) {
                            detachedOriginal = detachedDraft
                        }
                    }
                }
            } else {
                fallbackTextEditor(text: $detachedDraft)
            }
        }
    }

    @ViewBuilder
    private func fallbackTextEditor(text: Binding<String>) -> some View {
        #if !os(tvOS)
        TextEditor(text: text)
            .font(.system(.caption, design: .monospaced))
            .autocorrectionDisabled()
            .padding(6)
        #else
        ScrollView {
            Text(text.wrappedValue)
                .font(.system(.caption, design: .monospaced))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
        }
        #endif
    }

    // MARK: - Actions

    private func requestSwitchToProfile(_ profile: ProfileInfo) {
        if profile.active && editorTarget == .activeProfile {
            return
        }
        if isCurrentEditorDirty {
            pendingEditorTarget = .activeProfile
            pendingSwitchProfileName = profile.active ? nil : profile.name
            showUnsavedSwitchAlert = true
            return
        }
        if profile.active {
            editorTarget = .activeProfile
        } else {
            Task {
                await store.switchProfile(name: profile.name)
                await store.refreshDetachedConfigs()
                editorTarget = .activeProfile
            }
        }
    }

    private func requestOpenDetachedFile(_ filename: String) {
        if editorTarget == .detached(filename) {
            return
        }
        if isCurrentEditorDirty {
            pendingEditorTarget = .detached(filename)
            pendingSwitchProfileName = nil
            showUnsavedSwitchAlert = true
            return
        }
        openDetachedFile(filename)
    }

    private func performPendingSwitch() {
        let nextTarget = pendingEditorTarget
        let switchProfile = pendingSwitchProfileName
        pendingEditorTarget = nil
        pendingSwitchProfileName = nil

        if let switchProfile {
            Task {
                await store.switchProfile(name: switchProfile)
                await store.refreshDetachedConfigs()
                editorTarget = .activeProfile
            }
            return
        }
        guard let nextTarget else { return }
        switch nextTarget {
        case .activeProfile:
            editorTarget = .activeProfile
        case let .detached(filename):
            openDetachedFile(filename)
        }
    }

    private func openDetachedFile(_ filename: String) {
        Task {
            if let text = await store.loadDetachedConfig(filename: filename) {
                detachedDraft = text
                detachedOriginal = text
                editorTarget = .detached(filename)
            }
        }
    }

    private func revertCurrentEditor() {
        switch editorTarget {
        case .activeProfile:
            Task { await store.refreshRawProfile(force: true) }
        case .detached:
            detachedDraft = detachedOriginal
        }
    }

    private func saveCurrentEditor() {
        Task { _ = await saveCurrentEditorAsync() }
    }

    private func saveCurrentEditorAsync() async -> Bool {
        switch editorTarget {
        case .activeProfile:
            return await store.saveRawProfile()
        case let .detached(filename):
            let ok = await store.saveDetachedConfig(filename: filename, content: detachedDraft)
            if ok {
                detachedOriginal = detachedDraft
            }
            return ok
        }
    }

    private func runSanitize(name: String?) {
        Task {
            if let summary = await store.sanitizeProfile(name: name) {
                if case let .detached(filename) = editorTarget {
                    if let refreshed = await store.loadDetachedConfig(filename: filename) {
                        detachedDraft = refreshed
                        detachedOriginal = refreshed
                    } else {
                        editorTarget = .activeProfile
                    }
                }
                if summary.totalChanges == 0 {
                    sanitizeBanner = "Profile is already clean (0 unsupported Surge items found)."
                } else {
                    sanitizeBanner =
                        "Cleaned \(summary.removedSections.count) sections, "
                        + "\(summary.removedProxies.count) proxies, "
                        + "\(summary.removedRules) rules"
                        + (summary.removedGeneralKeys.isEmpty
                            ? ""
                            : ", \(summary.removedGeneralKeys.count) keys")
                }
            }
        }
    }

    // MARK: - Sheets & Helpers

    private var createProfileSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("New Profile")
                .font(.headline)
            SheetErrorBanner(store: store)
            TextField("Profile Name", text: $newProfileName)
                .velumRoundedTextField()
            HStack {
                Spacer()
                Button("Cancel") { showCreateSheet = false }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Create") {
                    let trimmed = newProfileName.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        if await store.createProfile(name: trimmed) {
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
        .onAppear { store.dismissError() }
    }

    private var installFromUrlSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Install Profile from URL")
                .font(.headline)
            SheetErrorBanner(store: store)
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
                    .keyboardShortcut(.cancelAction)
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
        .onAppear { store.dismissError() }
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
            await store.refreshDetachedConfigs()
        }
    }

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
            for item in items where item.hasSuffix(".conf") || item.hasSuffix(".dconf") {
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

// MARK: - Modules & Hosts Section (Cmd+7, V011)

/// Dedicated `Modules & Hosts` section (`Cmd+7`) separating runtime `.sgmodule` overlays (with
/// interactive `{{{arg}}}` editors) and local `[Host]` mappings cleanly from raw profile editing
/// (`V011`).
public struct ModulesAndHostsDashboardView: View {
    @Bindable public var store: VelumStore
    @Bindable public var navigation: VelumNavigationState

    private enum SubSection: String, CaseIterable, Identifiable {
        case modules = "Modules"
        case hosts = "Host Mappings"
        var id: String { rawValue }
    }

    @State private var subSection: SubSection = .modules
    @State private var preferences = VelumPreferences.shared
    @State private var selectedModuleId: String? = nil
    @State private var showInstallModuleSheet: Bool = false
    @State private var draftModuleId: String? = nil
    @State private var draftModuleArgs: [String: String] = [:]
    @State private var newArgKey: String = ""
    @State private var newArgValue: String = ""
    @State private var showAddArgRow: Bool = false

    // Module source (.sgmodule) viewer/editor & remote refresh state
    @State private var loadedModuleSourceId: String? = nil
    @State private var moduleSourceDraft: String = ""
    @State private var moduleSourceOriginal: String = ""
    @State private var isLoadingModuleSource: Bool = false
    @State private var moduleSourceSavedNotice: Bool = false
    @State private var updatingModuleTarget: String? = nil
    @State private var pendingModuleSelectionId: String? = nil
    @State private var showUnsavedModuleSwitchAlert: Bool = false

    // Local [Host] state
    @State private var showAddHostSheet: Bool = false
    @State private var editingOriginalHost: String? = nil
    @State private var newHostPattern: String = ""
    @State private var newHostValue: String = ""

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    private var selectedModule: ModuleView? {
        guard let selectedModuleId else { return store.modules.first }
        return store.modules.first(where: { $0.id == selectedModuleId }) ?? store.modules.first
    }

    public var body: some View {
        VStack(spacing: 0) {
            #if !os(macOS)
            HStack {
                Picker("Section", selection: $subSection) {
                    ForEach(SubSection.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Spacer()
                if subSection == .modules {
                    if hasRemoteModules {
                        Button(updatingModuleTarget == "__all__" ? "Updating..." : "Update All") {
                            triggerRemoteModuleRefresh(id: nil)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(store.isBusy || updatingModuleTarget != nil)
                    }
                    Button("+ Install .sgmodule...") { showInstallModuleSheet = true }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                } else {
                    Button("+ Add Host...") { openAddHost() }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            Divider()
            #endif

            Group {
                switch subSection {
                case .modules:
                    modulesBody
                case .hosts:
                    hostsBody
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Section", selection: $subSection) {
                    ForEach(SubSection.allCases) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 220)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                if subSection == .modules && hasRemoteModules {
                    VelumToolbarSecondaryButton(
                        title: updatingModuleTarget == "__all__" ? "Updating..." : "Update All",
                        systemImage: "arrow.clockwise",
                        helpText: "Refresh all remote HTTP(S) modules (also auto-checked every 12h)",
                        isDisabled: store.isBusy || updatingModuleTarget != nil
                    ) {
                        triggerRemoteModuleRefresh(id: nil)
                    }
                }

                VelumToolbarPrimaryButton(
                    title: subSection == .modules ? "Install Module..." : "Add Host...",
                    systemImage: "plus"
                ) {
                    if subSection == .modules {
                        showInstallModuleSheet = true
                    } else {
                        openAddHost()
                    }
                }
            }
        }
        #endif
        .task {
            if store.modules.isEmpty {
                await store.refreshModules()
            }
            if store.compiledProfile == nil {
                await store.refreshCompiledProfile()
            }
            if selectedModuleId == nil {
                selectedModuleId = store.modules.first?.id
            }
        }
        .sheet(isPresented: $showInstallModuleSheet) {
            InstallSgModuleSheet(store: store, isPresented: $showInstallModuleSheet)
                .velumPresentationAppearance()
        }
        .sheet(isPresented: $showAddHostSheet) {
            hostEditorSheet
                .velumPresentationAppearance()
        }
        .alert("Unsaved Changes in Module Source", isPresented: $showUnsavedModuleSwitchAlert) {
            Button("Discard Changes", role: .destructive) {
                moduleSourceDraft = moduleSourceOriginal
                if let next = pendingModuleSelectionId {
                    selectedModuleId = next
                }
                pendingModuleSelectionId = nil
            }
            Button("Cancel", role: .cancel) {
                pendingModuleSelectionId = nil
            }
        } message: {
            Text("Discard your unsaved .sgmodule edits before switching to another module?")
        }
    }

    // MARK: - Modules View

    private var modulesBody: some View {
        Group {
            if store.modules.isEmpty {
                ContentUnavailableView(
                    "No Installed Modules",
                    systemImage: "puzzlepiece.extension"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .velumCanvasBackground()
            } else {
                HStack(spacing: 0) {
                    moduleListPane
                        .frame(minWidth: 235, maxWidth: 285)
                    Divider()
                    moduleDetailPane
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .velumCanvasBackground()
                }
            }
        }
    }

    public struct ModuleOverlayPresentation: Equatable, Sendable {
        public let listSubtitle: String
        public let statusText: String
        public let overlaySummary: String
        public let isUnsupportedWarning: Bool

        public init(
            listSubtitle: String,
            statusText: String,
            overlaySummary: String,
            isUnsupportedWarning: Bool
        ) {
            self.listSubtitle = listSubtitle
            self.statusText = statusText
            self.overlaySummary = overlaySummary
            self.isUnsupportedWarning = isUnsupportedWarning
        }
    }

    /// Formats truthful, non-zero module overlay summaries so `[General]`-only modules, native
    /// raw-TCP HTTP-engine modules, and unsupported MITM/Rewrite modules never display misleading
    /// `"0 rules · 0 hosts"` counters (`V011`).
    public static func describeOverlay(for mod: ModuleView) -> ModuleOverlayPresentation {
        if !mod.enabled {
            return ModuleOverlayPresentation(
                listSubtitle: "Disabled",
                statusText: "Disabled",
                overlaySummary: "Enable this module to apply its runtime overlay",
                isUnsupportedWarning: false
            )
        }
        if !mod.applied, let reason = mod.skippedReason, !reason.isEmpty {
            return ModuleOverlayPresentation(
                listSubtitle: "Skipped",
                statusText: "Skipped (\(reason))",
                overlaySummary: reason,
                isUnsupportedWarning: true
            )
        }

        var listParts: [String] = []
        var detailParts: [String] = []
        if mod.generalKeysApplied > 0 {
            let n = mod.generalKeysApplied
            listParts.append("\(n) \(n == 1 ? "setting" : "settings")")
            detailParts.append("\(n) general \(n == 1 ? "key" : "keys")")
        }
        if mod.rulesAdded > 0 {
            let n = mod.rulesAdded
            let text = "\(n) \(n == 1 ? "rule" : "rules")"
            listParts.append(text)
            detailParts.append(text)
        }
        if mod.hostsAdded > 0 {
            let n = mod.hostsAdded
            let text = "\(n) \(n == 1 ? "host" : "hosts")"
            listParts.append(text)
            detailParts.append(text)
        }

        if !listParts.isEmpty {
            var summary = detailParts.joined(separator: ", ")
            if !mod.ignoredSections.isEmpty {
                summary += " (skipped: \(mod.ignoredSections.joined(separator: ", ")))"
            }
            return ModuleOverlayPresentation(
                listSubtitle: listParts.joined(separator: " \u{00B7} "),
                statusText: "Applied",
                overlaySummary: summary,
                isUnsupportedWarning: false
            )
        }

        if !mod.ignoredSections.isEmpty {
            let joined = mod.ignoredSections.joined(separator: ", ")
            return ModuleOverlayPresentation(
                listSubtitle: "Unsupported (\(joined))",
                statusText: "Skipped (unsupported Surge sections)",
                overlaySummary: "Out-of-scope sections ignored: \(joined)",
                isUnsupportedWarning: true
            )
        }

        return ModuleOverlayPresentation(
            listSubtitle: "Native default",
            statusText: "Active (built-in default)",
            overlaySummary: "No extra overlay needed (Velum forwards raw TCP natively without an L7 HTTP engine)",
            isUnsupportedWarning: false
        )
    }

    private var hasRemoteModules: Bool {
        store.modules.contains { ($0.urlRedacted ?? "").isEmpty == false }
    }

    private func triggerRemoteModuleRefresh(id: String?) {
        let marker = id ?? "__all__"
        updatingModuleTarget = marker
        Task {
            defer { updatingModuleTarget = nil }
            let ok = await store.refreshRemoteModules(id: id)
            if ok, let curId = selectedModule?.id, id == nil || id == curId {
                loadedModuleSourceId = nil
                await loadModuleSource(for: curId)
            }
        }
    }

    private var moduleSelectionBinding: Binding<String?> {
        Binding(
            get: { selectedModuleId },
            set: { next in
                guard next != selectedModuleId else { return }
                if let loadedId = loadedModuleSourceId,
                   loadedId == selectedModule?.id,
                   moduleSourceDraft != moduleSourceOriginal
                {
                    pendingModuleSelectionId = next
                    showUnsavedModuleSwitchAlert = true
                } else {
                    selectedModuleId = next
                }
            }
        )
    }

    private var moduleListPane: some View {
        List(store.modules, selection: moduleSelectionBinding) { mod in
            let isSelected = selectedModule?.id == mod.id
            let info = Self.describeOverlay(for: mod)
            let subtitleWithTime: String = {
                guard let ts = mod.updatedUnixSecs else { return info.listSubtitle }
                return "\(info.listSubtitle) \u{00B7} \(VelumFormatters.unixSeconds(ts))"
            }()
            let rowTooltip: String = {
                var lines = [
                    "\(mod.name) (\(mod.id))",
                    info.overlaySummary,
                ]
                if let url = mod.urlRedacted, !url.isEmpty {
                    lines.append("Source: \(url)")
                }
                lines.append("Updated: \(VelumFormatters.unixSeconds(mod.updatedUnixSecs))")
                return lines.joined(separator: "\n")
            }()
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
                    VelumTruncatingText(
                        mod.name,
                        tooltip: rowTooltip,
                        truncationMode: .tail,
                        monospaced: false,
                        fontSize: 12.5,
                        fontWeight: isSelected ? .semibold : .regular
                    )
                    Text(subtitleWithTime)
                        .font(.caption2)
                        .foregroundStyle(info.isUnsupportedWarning ? Color.orange : Color.secondary)
                        .lineLimit(1)
                }
                Spacer()
            }
            .padding(.vertical, 2)
            .tag(mod.id)
            #if !os(tvOS)
            .help(rowTooltip)
            #endif
        }
        #if os(macOS)
        .listStyle(.inset)
        #endif
    }

    @ViewBuilder
    private var moduleDetailPane: some View {
        if let mod = selectedModule {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .top, spacing: 8) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(mod.name)
                                .font(.title3.weight(.semibold))
                                #if !os(tvOS)
                                .help(mod.name)
                                #endif
                            Text(mod.id)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let url = mod.urlRedacted, !url.isEmpty {
                            let isUpdatingThis =
                                updatingModuleTarget == mod.id || updatingModuleTarget == "__all__"
                            Button {
                                triggerRemoteModuleRefresh(id: mod.id)
                            } label: {
                                Label(
                                    isUpdatingThis ? "Updating..." : "Update",
                                    systemImage: "arrow.clockwise"
                                )
                                .lineLimit(1)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .fixedSize(horizontal: true, vertical: false)
                            .disabled(store.isBusy || updatingModuleTarget != nil)
                            #if !os(tvOS)
                            .help("Fetch latest module from \(url)")
                            #endif
                        }
                        Button("Remove", role: .destructive) {
                            Task {
                                await store.removeModule(id: mod.id)
                                selectedModuleId = store.modules.first?.id
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .fixedSize(horizontal: true, vertical: false)
                        .disabled(store.isBusy)
                    }

                    if let desc = mod.description, !desc.isEmpty {
                        Text(desc.replacingOccurrences(of: "\\n", with: "\n"))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        let info = Self.describeOverlay(for: mod)
                        let hasRemoteUrl = (mod.urlRedacted ?? "").isEmpty == false
                        let updatedSummary: String = {
                            let tsText = VelumFormatters.unixSeconds(mod.updatedUnixSecs)
                            return hasRemoteUrl
                                ? "\(tsText) (auto-refresh every 12h)"
                                : "\(tsText) (local file)"
                        }()
                        detailRow("Status", value: info.statusText)
                        detailRow("Effect", value: info.overlaySummary)
                        detailRow("Updated", value: updatedSummary)
                        if let url = mod.urlRedacted, !url.isEmpty {
                            HStack(alignment: .firstTextBaseline, spacing: 10) {
                                Text("Source")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .frame(width: 115, alignment: .leading)
                                VelumTruncatingText(
                                    url,
                                    tooltip: url,
                                    truncationMode: .middle,
                                    monospaced: true,
                                    fontSize: 11.5
                                )
                                Spacer(minLength: 0)
                            }
                        }
                    }
                    .velumPane()

                    moduleArgumentsCard(for: mod)

                    moduleSourceEditorCard(for: mod)
                }
                .padding(16)
            }
            .onAppear {
                syncDraftModuleArgs(for: mod)
            }
            .onChange(of: mod.id) { _, _ in
                syncDraftModuleArgs(for: mod)
            }
            .onChange(of: mod.arguments) { _, _ in
                syncDraftModuleArgs(for: mod)
            }
            .task(id: mod.id) {
                await loadModuleSource(for: mod.id)
            }
            .onChange(of: moduleSourceDraft) { _, next in
                if next != moduleSourceOriginal {
                    moduleSourceSavedNotice = false
                }
            }
        } else {
            ContentUnavailableView("Select a Module", systemImage: "puzzlepiece.extension")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func syncDraftModuleArgs(for mod: ModuleView) {
        draftModuleId = mod.id
        draftModuleArgs = mod.arguments
        showAddArgRow = false
        newArgKey = ""
        newArgValue = ""
    }

    private func loadModuleSource(for id: String) async {
        guard loadedModuleSourceId != id else { return }
        isLoadingModuleSource = true
        moduleSourceSavedNotice = false
        let content = await store.loadModuleContent(id: id)
        guard selectedModule?.id == id else {
            isLoadingModuleSource = false
            return
        }
        let text = content ?? ""
        loadedModuleSourceId = id
        moduleSourceOriginal = text
        moduleSourceDraft = text
        isLoadingModuleSource = false
    }

    private func saveModuleSource(for id: String) {
        let draft = moduleSourceDraft
        Task {
            if await store.saveModuleContent(id: id, content: draft) {
                moduleSourceOriginal = draft
                moduleSourceSavedNotice = true
            }
        }
    }

    private func moduleSourceEditorCard(for mod: ModuleView) -> some View {
        let isEdited = loadedModuleSourceId == mod.id && moduleSourceDraft != moduleSourceOriginal

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                VelumSectionEyebrow("Module Source (.sgmodule)")
                VelumTruncatingText(
                    "\(mod.id).sgmodule",
                    tooltip: "\(mod.id).sgmodule",
                    truncationMode: .middle,
                    monospaced: true,
                    fontSize: 11.5,
                    isSecondary: true
                )
                if isEdited {
                    CapabilityChip("Edited", tint: .orange)
                } else if moduleSourceSavedNotice && loadedModuleSourceId == mod.id {
                    CapabilityChip("Saved & Applied", tint: .green)
                }
                Spacer()
                Button("Revert") {
                    moduleSourceDraft = moduleSourceOriginal
                    moduleSourceSavedNotice = false
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(!isEdited || store.isBusy || isLoadingModuleSource)

                Button("Save & Apply") {
                    saveModuleSource(for: mod.id)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(store.isBusy || isLoadingModuleSource || loadedModuleSourceId != mod.id)
            }

            if isLoadingModuleSource && loadedModuleSourceId != mod.id {
                ProgressView("Loading module source...")
                    .frame(maxWidth: .infinity, minHeight: 300)
            } else if let builder = VelumPlatformBridge.detachedConfEditorBuilder {
                builder($moduleSourceDraft) {
                    saveModuleSource(for: mod.id)
                }
                .id("sgmodule-source:\(mod.id):\(loadedModuleSourceId ?? "")")
                .frame(maxWidth: .infinity, minHeight: 300)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.10), lineWidth: 0.7)
                )
            } else {
                #if !os(tvOS)
                TextEditor(text: $moduleSourceDraft)
                    .font(.system(.caption, design: .monospaced))
                    .autocorrectionDisabled()
                    .frame(maxWidth: .infinity, minHeight: 300)
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.10), lineWidth: 0.7)
                    )
                #else
                ScrollView {
                    Text(moduleSourceDraft)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .frame(maxWidth: .infinity, minHeight: 300)
                #endif
            }
        }
        .velumPane()
    }

    private func moduleArgumentsCard(for mod: ModuleView) -> some View {
        let allKeys = Array(
            Set(mod.defaultArguments.keys)
                .union(mod.arguments.keys)
                .union(draftModuleId == mod.id ? Array(draftModuleArgs.keys) : [])
        ).sorted()

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VelumSectionEyebrow("Module Arguments")
                Spacer()
                Button("+ Add Argument") {
                    showAddArgRow.toggle()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)

                Button("Save Arguments") {
                    var payload: [String: String] = [:]
                    for (k, v) in draftModuleArgs {
                        let keyTrim = k.trimmingCharacters(in: .whitespacesAndNewlines)
                        let valTrim = v.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !keyTrim.isEmpty && !valTrim.isEmpty {
                            payload[keyTrim] = valTrim
                        }
                    }
                    Task {
                        _ = await store.setModuleArguments(id: mod.id, arguments: payload)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(store.isBusy)
            }

            if allKeys.isEmpty && !showAddArgRow {
                Text("No template arguments declared. Add an argument override for {{{key}}} placeholders.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 8) {
                    ForEach(allKeys, id: \.self) { key in
                        let defaultVal = mod.defaultArguments[key]
                        let hasOverride = draftModuleArgs[key] != nil
                        HStack(spacing: 8) {
                            Text(key)
                                .font(.caption.monospaced().weight(.medium))
                                .frame(width: 130, alignment: .leading)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                #if !os(tvOS)
                                .help(key)
                                #endif

                            TextField(
                                defaultVal.map { "Default: \($0)" } ?? "Value",
                                text: Binding(
                                    get: { draftModuleArgs[key] ?? "" },
                                    set: { next in
                                        if next.isEmpty {
                                            draftModuleArgs.removeValue(forKey: key)
                                        } else {
                                            draftModuleArgs[key] = next
                                        }
                                    }
                                )
                            )
                            .velumRoundedTextField()
                            .controlSize(.small)
                            .font(.caption.monospaced())

                            if hasOverride {
                                Button {
                                    draftModuleArgs.removeValue(forKey: key)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help("Remove override")
                            }
                        }
                    }
                }
            }

            if showAddArgRow {
                HStack(spacing: 8) {
                    TextField("Argument key", text: $newArgKey)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .font(.caption.monospaced())
                        .frame(width: 130)
                    TextField("Override value", text: $newArgValue)
                        .velumRoundedTextField()
                        .controlSize(.small)
                        .font(.caption.monospaced())
                    Button("Add") {
                        let k = newArgKey.trimmingCharacters(in: .whitespacesAndNewlines)
                        let v = newArgValue.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !k.isEmpty && !v.isEmpty {
                            draftModuleArgs[k] = v
                            newArgKey = ""
                            newArgValue = ""
                            showAddArgRow = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(
                        newArgKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || newArgValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
            }
        }
        .velumPane()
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

    // MARK: - Local [Host] Mappings View

    private var hostsBody: some View {
        let hosts = store.compiledProfile?.hosts ?? []

        return ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if hosts.isEmpty {
                    ContentUnavailableView(
                        "No Local [Host] Mappings",
                        systemImage: "list.bullet.rectangle"
                    )
                    .padding(.vertical, 40)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(hosts.enumerated()), id: \.element.id) { idx, entry in
                            HStack(spacing: 12) {
                                VelumTruncatingText(
                                    entry.host,
                                    tooltip: "\(entry.host) = \(entry.value.surgeText)",
                                    truncationMode: .middle,
                                    monospaced: true,
                                    fontSize: 12.5,
                                    fontWeight: .medium
                                )
                                .frame(minWidth: 200, maxWidth: 320, alignment: .leading)
                                VelumTruncatingText(
                                    entry.value.surgeText,
                                    tooltip: "\(entry.host) = \(entry.value.surgeText)",
                                    truncationMode: .middle,
                                    monospaced: true,
                                    fontSize: 12.5,
                                    isSecondary: true
                                )
                                Spacer()
                                Button("Edit") {
                                    editingOriginalHost = entry.host
                                    newHostPattern = entry.host
                                    newHostValue = entry.value.surgeText
                                    showAddHostSheet = true
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)

                                Button(role: .destructive) {
                                    Task {
                                        _ = await store.applyMutations([
                                            .removeHost(host: entry.host)
                                        ])
                                    }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)

                            if idx < hosts.count - 1 {
                                Divider()
                            }
                        }
                    }
                    .velumPane(padding: 0)
                }
            }
            .padding(16)
        }
        .velumCanvasBackground()
    }

    private func openAddHost() {
        editingOriginalHost = nil
        newHostPattern = ""
        newHostValue = ""
        showAddHostSheet = true
    }

    private var hostEditorSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(editingOriginalHost == nil ? "Add [Host] Mapping" : "Edit [Host] Mapping")
                .font(.headline)
            SheetErrorBanner(store: store)
            TextField("Host pattern (e.g. *.lan or router.local)", text: $newHostPattern)
                .velumRoundedTextField()
                .font(.caption.monospaced())
            TextField("Target (IP, alias, or server:1.1.1.1)", text: $newHostValue)
                .velumRoundedTextField()
                .font(.caption.monospaced())
            HStack {
                Spacer()
                Button("Cancel") { showAddHostSheet = false }
                    .buttonStyle(.bordered)
                    .keyboardShortcut(.cancelAction)
                Button("Save") {
                    saveHostMapping()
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
        .frame(minWidth: 420)
        #endif
        .onAppear { store.dismissError() }
    }

    private func saveHostMapping() {
        let pattern = newHostPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        let value = newHostValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pattern.isEmpty, !value.isEmpty else { return }
        var muts: [ConfigMutation] = []
        if let orig = editingOriginalHost, orig != pattern {
            muts.append(.removeHost(host: orig))
        }
        muts.append(.upsertHost(host: pattern, value: value))
        Task {
            if await store.applyMutations(muts) {
                showAddHostSheet = false
            }
        }
    }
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
                HStack(spacing: 8) {
                    #if os(macOS)
                    Button("Choose .sgmodule File...") {
                        showFileImporter = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    #endif
                    Button("Use Starter Template") {
                        rawContent = """
                        #!name=Custom Module
                        #!desc=Custom runtime overlay
                        #!system=mac

                        [General]

                        [Host]

                        [Rule]
                        """
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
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
