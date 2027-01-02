#if os(macOS)
import AppKit
import SharedUI
import SwiftUI

/// Registers all native macOS AppKit bridges (`NSWorkspace` icons, `NSTableView` data tables, and
/// `NSTextView` `.conf` editing) into `SharedUI.VelumPlatformBridge` once at app startup (`V008`).
@MainActor
public enum MacNativeComponentsRegistrar {
    private static var didRegister = false

    public static func registerAll() {
        guard !didRegister else { return }
        didRegister = true

        MacAppIconCache.shared.registerWithSharedUI()

        VelumPlatformBridge.requestsTableBuilder = { store, navigation, rows in
            AnyView(
                ZStack {
                    MacRequestsTableView(store: store, navigation: navigation, rows: rows)
                    if rows.isEmpty {
                        ContentUnavailableView(
                            "No Matching Requests",
                            systemImage: "list.bullet.rectangle"
                        )
                        .allowsHitTesting(false)
                    }
                }
            )
        }
        VelumPlatformBridge.rulesTableBuilder = { store, navigation, rows in
            AnyView(
                ZStack {
                    MacRulesTableView(store: store, navigation: navigation, rows: rows)
                    if rows.isEmpty {
                        ContentUnavailableView(
                            "No Matching Rules",
                            systemImage: "checklist"
                        )
                        .allowsHitTesting(false)
                    }
                }
            )
        }
        VelumPlatformBridge.logsTableBuilder = { store, entries in
            AnyView(MacLogsTableView(store: store, entries: entries))
        }
        VelumPlatformBridge.dnsTableBuilder = { entries, onCreateRule in
            AnyView(
                ZStack {
                    MacDnsTableView(entries: entries, onCreateRule: onCreateRule)
                    if entries.isEmpty {
                        ContentUnavailableView(
                            "No Cached DNS Records",
                            systemImage: "globe"
                        )
                        .allowsHitTesting(false)
                    }
                }
            )
        }
        VelumPlatformBridge.rawConfEditorBuilder = { store, navigation in
            AnyView(MacConfTextView(store: store, navigation: navigation))
        }
        VelumPlatformBridge.detachedConfEditorBuilder = { textBinding, onSave in
            AnyView(MacConfTextView(text: textBinding, onSave: onSave))
        }
    }
}

// MARK: - Shared AppKit Table Helpers

@MainActor
private func policyColor(for policy: String) -> NSColor {
    let upper = policy.uppercased()
    if upper == "REJECT" || upper.hasPrefix("REJECT-") {
        return .systemRed
    }
    if upper == "DIRECT" {
        return .systemTeal
    }
    return .labelColor
}

@MainActor
private func makeBaseScrollView(documentView: NSView) -> NSScrollView {
    let scrollView = NSScrollView()
    scrollView.automaticallyAdjustsContentInsets = false
    scrollView.contentInsets = NSEdgeInsetsZero
    scrollView.hasVerticalScroller = true
    scrollView.hasHorizontalScroller = false
    scrollView.autohidesScrollers = true
    scrollView.borderType = .noBorder
    scrollView.drawsBackground = false
    scrollView.documentView = documentView
    return scrollView
}

@MainActor
private func configureDenseTableView(_ tableView: NSTableView, rowHeight: CGFloat) {
    tableView.rowHeight = rowHeight
    tableView.usesAlternatingRowBackgroundColors = true
    tableView.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    tableView.intercellSpacing = NSSize(width: 8, height: 0)
    tableView.allowsMultipleSelection = false
    tableView.allowsEmptySelection = true
    tableView.style = .plain
    tableView.gridStyleMask = []
    tableView.focusRingType = .none
    tableView.headerView = NSTableHeaderView()
}

@MainActor
private func makeColumn(
    id: String,
    title: String,
    width: CGFloat,
    minWidth: CGFloat,
    maxWidth: CGFloat,
    alignment: NSTextAlignment = .left,
    sortKey: String? = nil,
    ascending: Bool = true
) -> NSTableColumn {
    let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
    col.title = title
    col.width = width
    col.minWidth = minWidth
    col.maxWidth = maxWidth
    col.headerCell.alignment = alignment
    if let sortKey {
        col.sortDescriptorPrototype = NSSortDescriptor(key: sortKey, ascending: ascending)
    }
    return col
}

@MainActor
private func reusableTextCell(
    in tableView: NSTableView,
    id: NSUserInterfaceItemIdentifier,
    font: NSFont,
    alignment: NSTextAlignment = .left,
    lineBreakMode: NSLineBreakMode = .byTruncatingTail
) -> NSTableCellView {
    if let existing = tableView.makeView(withIdentifier: id, owner: nil) as? NSTableCellView {
        return existing
    }
    let cell = NSTableCellView()
    cell.identifier = id
    let field = NSTextField(labelWithString: "")
    field.translatesAutoresizingMaskIntoConstraints = false
    field.font = font
    field.alignment = alignment
    field.lineBreakMode = lineBreakMode
    field.cell?.truncatesLastVisibleLine = true
    cell.addSubview(field)
    cell.textField = field
    NSLayoutConstraint.activate([
        field.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
        field.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
        field.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
    ])
    return cell
}

// MARK: - 1. High-Density Requests NSTableView (V008)

/// Subclass intercepting Space to pause/resume live request stream updates and Escape to clear
/// selection and dismiss the trailing inspector without interfering with arrow navigation (`V008`,
/// `V011`).
@MainActor
private final class RequestsKeyHandlingTableView: NSTableView {
    var onSpacePressed: (() -> Void)?
    var onEscapePressed: (() -> Void)?

    override func keyDown(with event: NSEvent) {
        let disallowed: NSEvent.ModifierFlags = [.command, .control, .option]
        if event.charactersIgnoringModifiers == " ",
           event.modifierFlags.intersection(disallowed).isEmpty
        {
            onSpacePressed?()
            return
        }
        if event.keyCode == 53,
           event.modifierFlags.intersection(disallowed).isEmpty
        {
            onEscapePressed?()
            return
        }
        super.keyDown(with: event)
    }
}

/// Pure AppKit `NSTableView` backing the `Requests` inspector with 1 Hz scroll/selection stability,
/// header sorting, Space pause toggle, and native right-click rule creation (`V008`).
public struct MacRequestsTableView: NSViewRepresentable {
    public let store: VelumStore
    public let navigation: VelumNavigationState
    public let rows: [ConnectionSnapshot]

    public init(store: VelumStore, navigation: VelumNavigationState, rows: [ConnectionSnapshot]) {
        self.store = store
        self.navigation = navigation
        self.rows = rows
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(store: store, navigation: navigation)
    }

    public func makeNSView(context: Context) -> NSScrollView {
        let tableView = RequestsKeyHandlingTableView()
        configureDenseTableView(tableView, rowHeight: 23)
        // Proportional column autoresizing keeps all 9 columns (including Up, Down, and Traffic)
        // visible simultaneously across window widths without horizontal clipping (`V011`).
        tableView.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        tableView.intercellSpacing = NSSize(width: 6, height: 0)
        tableView.dataSource = context.coordinator
        tableView.delegate = context.coordinator
        tableView.onSpacePressed = { [weak coordinator = context.coordinator] in
            coordinator?.togglePause()
        }
        tableView.onEscapePressed = { [weak coordinator = context.coordinator] in
            coordinator?.clearSelection()
        }

        let columns: [NSTableColumn] = [
            makeColumn(
                id: "id",
                title: "ID",
                width: 50,
                minWidth: 46,
                maxWidth: 68,
                sortKey: "flowId",
                ascending: false
            ),
            makeColumn(
                id: "client",
                title: "Client",
                width: 104,
                minWidth: 82,
                maxWidth: 185,
                sortKey: "client",
                ascending: true
            ),
            makeColumn(
                id: "target",
                title: "Target",
                width: 188,
                minWidth: 126,
                maxWidth: 640,
                sortKey: "target",
                ascending: true
            ),
            makeColumn(
                id: "proto",
                title: "Proto",
                width: 44,
                minWidth: 40,
                maxWidth: 54
            ),
            makeColumn(
                id: "policy",
                title: "Policy",
                width: 88,
                minWidth: 68,
                maxWidth: 165,
                sortKey: "policy",
                ascending: true
            ),
            makeColumn(
                id: "rule",
                title: "Rule",
                width: 128,
                minWidth: 90,
                maxWidth: 360
            ),
            makeColumn(
                id: "up_rate",
                title: "Up",
                width: 72,
                minWidth: 60,
                maxWidth: 98,
                alignment: .right,
                sortKey: "upRate",
                ascending: false
            ),
            makeColumn(
                id: "down_rate",
                title: "Down",
                width: 72,
                minWidth: 60,
                maxWidth: 98,
                alignment: .right,
                sortKey: "downRate",
                ascending: false
            ),
            makeColumn(
                id: "traffic",
                title: "Traffic",
                width: 74,
                minWidth: 66,
                maxWidth: 116,
                alignment: .right,
                sortKey: "traffic",
                ascending: false
            ),
        ]
        for col in columns {
            tableView.addTableColumn(col)
        }

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = context.coordinator
        tableView.menu = menu

        let scrollView = makeBaseScrollView(documentView: tableView)
        context.coordinator.tableView = tableView
        context.coordinator.scrollView = scrollView
        context.coordinator.update(rows: rows, selectedFlowId: store.selectedFlowId)
        return scrollView
    }

    public func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.store = store
        context.coordinator.navigation = navigation
        context.coordinator.update(rows: rows, selectedFlowId: store.selectedFlowId)
    }

    @MainActor
    public final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate,
        NSMenuDelegate
    {
        var store: VelumStore
        var navigation: VelumNavigationState
        weak var tableView: NSTableView?
        weak var scrollView: NSScrollView?

        private var rawRows: [ConnectionSnapshot] = []
        private var displayedRows: [ConnectionSnapshot] = []
        private var activeSortDescriptors: [NSSortDescriptor] = []
        private var lastFlowRates: [UInt64: FlowRateSample] = [:]
        private var lastAppearanceName: NSAppearance.Name? = nil
        private var hasLoadedOnce: Bool = false
        private var isApplyingProgrammaticSelection = false
        private var contextConnection: ConnectionSnapshot?

        private let monoRegular = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        private let monoDigit = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
        private let regularFont = NSFont.systemFont(ofSize: 12, weight: .regular)
        private let mediumFont = NSFont.systemFont(ofSize: 12, weight: .medium)

        init(store: VelumStore, navigation: VelumNavigationState) {
            self.store = store
            self.navigation = navigation
        }

        func togglePause() {
            store.isRequestsPaused.toggle()
        }

        func clearSelection() {
            store.selectedFlowId = nil
        }

        func update(rows: [ConnectionSnapshot], selectedFlowId: UInt64?) {
            let rates = store.displayedFlowRates
            let nextDisplayed = sortedRows(from: rows, rates: rates)
            let currentAppearance = tableView?.effectiveAppearance.bestMatch(
                from: [.darkAqua, .aqua]
            )
            let needsReload =
                !hasLoadedOnce
                || nextDisplayed != displayedRows
                || rates != lastFlowRates
                || currentAppearance != lastAppearanceName

            rawRows = rows
            displayedRows = nextDisplayed
            lastFlowRates = rates
            lastAppearanceName = currentAppearance
            hasLoadedOnce = true

            if needsReload {
                reloadPreservingScrollAndSelection(selectedFlowId: selectedFlowId)
            } else {
                syncSelectionIfNeeded(selectedFlowId: selectedFlowId)
            }
        }

        private func sortedRows(
            from source: [ConnectionSnapshot],
            rates: [UInt64: FlowRateSample]
        ) -> [ConnectionSnapshot] {
            guard let descriptor = activeSortDescriptors.first, let key = descriptor.key else {
                return source
            }
            let asc = descriptor.ascending
            return source.sorted { lhs, rhs in
                if lhs.flowId == rhs.flowId { return false }
                let (a, b) = asc ? (lhs, rhs) : (rhs, lhs)
                switch key {
                case "flowId":
                    return a.flowId < b.flowId
                case "client":
                    let aName = a.clientDisplayName
                    let bName = b.clientDisplayName
                    let cmp = aName.localizedCaseInsensitiveCompare(bName)
                    return cmp == .orderedSame ? lhs.flowId > rhs.flowId : cmp == .orderedAscending
                case "target":
                    let aTarget = "\(a.targetHost):\(a.targetPort)"
                    let bTarget = "\(b.targetHost):\(b.targetPort)"
                    let cmp = aTarget.localizedCaseInsensitiveCompare(bTarget)
                    return cmp == .orderedSame ? lhs.flowId > rhs.flowId : cmp == .orderedAscending
                case "policy":
                    let cmp = a.ruleAction.localizedCaseInsensitiveCompare(b.ruleAction)
                    return cmp == .orderedSame ? lhs.flowId > rhs.flowId : cmp == .orderedAscending
                case "upRate":
                    let aRate = rates[a.flowId]?.txBps ?? 0
                    let bRate = rates[b.flowId]?.txBps ?? 0
                    return aRate == bRate ? lhs.flowId > rhs.flowId : aRate < bRate
                case "downRate":
                    let aRate = rates[a.flowId]?.rxBps ?? 0
                    let bRate = rates[b.flowId]?.rxBps ?? 0
                    return aRate == bRate ? lhs.flowId > rhs.flowId : aRate < bRate
                case "rate":
                    let aRate = rates[a.flowId]?.totalBps ?? 0
                    let bRate = rates[b.flowId]?.totalBps ?? 0
                    return aRate == bRate ? lhs.flowId > rhs.flowId : aRate < bRate
                case "traffic":
                    let aBytes = a.txBytes &+ a.rxBytes
                    let bBytes = b.txBytes &+ b.rxBytes
                    return aBytes == bBytes ? lhs.flowId > rhs.flowId : aBytes < bBytes
                default:
                    return a.flowId < b.flowId
                }
            }
        }

        private func syncSelectionIfNeeded(selectedFlowId: UInt64?) {
            guard let tableView else { return }
            let currentSelectedFlowId: UInt64? = {
                let idx = tableView.selectedRow
                return displayedRows.indices.contains(idx) ? displayedRows[idx].flowId : nil
            }()
            guard currentSelectedFlowId != selectedFlowId else { return }
            isApplyingProgrammaticSelection = true
            if let selectedFlowId,
               let idx = displayedRows.firstIndex(where: { $0.flowId == selectedFlowId })
            {
                tableView.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
            } else {
                tableView.deselectAll(nil)
            }
            isApplyingProgrammaticSelection = false
        }

        private func reloadPreservingScrollAndSelection(selectedFlowId: UInt64?) {
            guard let tableView else { return }
            let savedOrigin = scrollView?.contentView.bounds.origin

            // Guard selection updates so programmatic reload never triggers feedback loops into
            // `VelumStore.selectedFlowId` or jumps the user's scroll position at 1 Hz (V008).
            isApplyingProgrammaticSelection = true
            tableView.reloadData()
            if let selectedFlowId,
               let idx = displayedRows.firstIndex(where: { $0.flowId == selectedFlowId })
            {
                tableView.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
            } else {
                tableView.deselectAll(nil)
            }
            if let savedOrigin, let clipView = scrollView?.contentView {
                clipView.scroll(to: savedOrigin)
                scrollView?.reflectScrolledClipView(clipView)
            }
            isApplyingProgrammaticSelection = false
        }

        // MARK: NSTableViewDataSource

        public func numberOfRows(in tableView: NSTableView) -> Int {
            displayedRows.count
        }

        public func tableView(
            _ tableView: NSTableView,
            sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]
        ) {
            activeSortDescriptors = tableView.sortDescriptors
            let rates = store.displayedFlowRates
            displayedRows = sortedRows(from: rawRows, rates: rates)
            lastFlowRates = rates
            reloadPreservingScrollAndSelection(selectedFlowId: store.selectedFlowId)
        }

        // MARK: NSTableViewDelegate

        public func tableViewSelectionDidChange(_ notification: Notification) {
            guard !isApplyingProgrammaticSelection, let tableView else { return }
            let row = tableView.selectedRow
            if displayedRows.indices.contains(row) {
                store.selectedFlowId = displayedRows[row].flowId
            } else {
                store.selectedFlowId = nil
            }
        }

        public func tableView(
            _ tableView: NSTableView,
            viewFor tableColumn: NSTableColumn?,
            row: Int
        ) -> NSView? {
            guard let colId = tableColumn?.identifier, displayedRows.indices.contains(row) else {
                return nil
            }
            let conn = displayedRows[row]
            switch colId.rawValue {
            case "id":
                return makeIdCell(in: tableView, conn: conn)
            case "client":
                return makeClientCell(in: tableView, conn: conn)
            case "target":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoRegular,
                    lineBreakMode: .byTruncatingMiddle
                )
                let target = "\(conn.targetHost):\(conn.targetPort)"
                cell.textField?.stringValue = target
                cell.textField?.textColor = .labelColor
                cell.toolTip = target
                return cell
            case "proto":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                cell.textField?.stringValue = conn.protocolKind.displayName
                cell.textField?.textColor = .secondaryLabelColor
                return cell
            case "policy":
                let cell = reusableTextCell(in: tableView, id: colId, font: mediumFont)
                cell.textField?.stringValue = conn.ruleAction
                cell.textField?.textColor = policyColor(for: conn.ruleAction)
                cell.toolTip = conn.outboundChain.isEmpty
                    ? conn.ruleAction
                    : conn.outboundChain.joined(separator: " -> ")
                return cell
            case "rule":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                cell.textField?.stringValue = conn.ruleSummary
                cell.textField?.textColor = .secondaryLabelColor
                cell.toolTip = conn.ruleSummary
                return cell
            case "up_rate":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoDigit,
                    alignment: .right
                )
                let upBps = store.displayedFlowRates[conn.flowId]?.txBps ?? 0
                if upBps > 0 {
                    cell.textField?.stringValue = VelumFormatters.compactRate(upBps)
                    cell.textField?.textColor = .labelColor
                } else {
                    cell.textField?.stringValue = "-"
                    cell.textField?.textColor = .tertiaryLabelColor
                }
                cell.toolTip = "Upload: \(VelumFormatters.rate(upBps))"
                return cell
            case "down_rate":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoDigit,
                    alignment: .right
                )
                let downBps = store.displayedFlowRates[conn.flowId]?.rxBps ?? 0
                if downBps > 0 {
                    cell.textField?.stringValue = VelumFormatters.compactRate(downBps)
                    cell.textField?.textColor = .labelColor
                } else {
                    cell.textField?.stringValue = "-"
                    cell.textField?.textColor = .tertiaryLabelColor
                }
                cell.toolTip = "Download: \(VelumFormatters.rate(downBps))"
                return cell
            case "traffic":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoDigit,
                    alignment: .right
                )
                let total = conn.txBytes &+ conn.rxBytes
                cell.textField?.stringValue = VelumFormatters.bytes(total)
                cell.textField?.textColor = .labelColor
                cell.toolTip =
                    "Up: \(VelumFormatters.bytes(conn.txBytes)) / Down: \(VelumFormatters.bytes(conn.rxBytes))"
                return cell
            default:
                return nil
            }
        }

        private func makeIdCell(in tableView: NSTableView, conn: ConnectionSnapshot) -> NSView {
            let id = NSUserInterfaceItemIdentifier("requests.id.cell")
            let cell: NSTableCellView
            if let existing = tableView.makeView(withIdentifier: id, owner: nil) as? NSTableCellView
            {
                cell = existing
            } else {
                cell = NSTableCellView()
                cell.identifier = id

                let dot = NSView()
                dot.translatesAutoresizingMaskIntoConstraints = false
                dot.wantsLayer = true
                dot.layer?.cornerRadius = 3.5
                dot.identifier = NSUserInterfaceItemIdentifier("dot")

                let label = NSTextField(labelWithString: "")
                label.translatesAutoresizingMaskIntoConstraints = false
                label.font = monoDigit
                label.lineBreakMode = .byTruncatingTail

                cell.addSubview(dot)
                cell.addSubview(label)
                cell.textField = label

                NSLayoutConstraint.activate([
                    dot.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
                    dot.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                    dot.widthAnchor.constraint(equalToConstant: 7),
                    dot.heightAnchor.constraint(equalToConstant: 7),
                    label.leadingAnchor.constraint(equalTo: dot.trailingAnchor, constant: 5),
                    label.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -2),
                    label.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                ])
            }
            if let dot = cell.subviews.first(where: { $0.identifier?.rawValue == "dot" }) {
                tableView.effectiveAppearance.performAsCurrentDrawingAppearance {
                    dot.layer?.backgroundColor =
                        (conn.active ? NSColor.systemGreen : NSColor.tertiaryLabelColor).cgColor
                }
            }
            cell.textField?.stringValue = "\(conn.flowId)"
            cell.textField?.textColor = conn.active ? .labelColor : .secondaryLabelColor
            cell.toolTip = "Flow #\(conn.flowId) (\(conn.active ? "Active" : "Closed"))"
            return cell
        }

        private func makeClientCell(in tableView: NSTableView, conn: ConnectionSnapshot) -> NSView {
            let id = NSUserInterfaceItemIdentifier("requests.client.cell")
            let cell: NSTableCellView
            if let existing = tableView.makeView(withIdentifier: id, owner: nil) as? NSTableCellView
            {
                cell = existing
            } else {
                cell = NSTableCellView()
                cell.identifier = id

                let imageView = NSImageView()
                imageView.translatesAutoresizingMaskIntoConstraints = false
                imageView.imageScaling = .scaleProportionallyDown

                let label = NSTextField(labelWithString: "")
                label.translatesAutoresizingMaskIntoConstraints = false
                label.font = regularFont
                label.lineBreakMode = .byTruncatingTail

                cell.addSubview(imageView)
                cell.addSubview(label)
                cell.imageView = imageView
                cell.textField = label

                NSLayoutConstraint.activate([
                    imageView.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                    imageView.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                    imageView.widthAnchor.constraint(equalToConstant: 16),
                    imageView.heightAnchor.constraint(equalToConstant: 16),
                    label.leadingAnchor.constraint(equalTo: imageView.trailingAnchor, constant: 6),
                    label.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
                    label.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                ])
            }
            cell.imageView?.image = MacAppIconCache.shared.icon(
                processName: conn.processName,
                processPath: conn.processPath,
                pointSize: 16
            )
            let name = conn.clientDisplayName
            cell.textField?.stringValue = name
            cell.textField?.textColor = .labelColor
            if let path = conn.processPath, !path.isEmpty {
                cell.toolTip = "\(name)\n\(path)"
            } else {
                cell.toolTip = name
            }
            return cell
        }

        // MARK: NSMenuDelegate

        public func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let tableView else { return }
            let targetRow = tableView.clickedRow >= 0 ? tableView.clickedRow : tableView.selectedRow
            guard displayedRows.indices.contains(targetRow) else {
                contextConnection = nil
                return
            }
            let conn = displayedRows[targetRow]
            contextConnection = conn

            let hostKind = HostLiteralClassifier.classify(conn.targetHost)
            let isIp = hostKind != .domain

            let suffixItem = NSMenuItem(
                title: "New DOMAIN-SUFFIX Rule...",
                action: #selector(createDomainSuffixRule),
                keyEquivalent: ""
            )
            suffixItem.target = self
            suffixItem.isEnabled = !isIp
            menu.addItem(suffixItem)

            let exactItem = NSMenuItem(
                title: "New Exact DOMAIN / IP Rule...",
                action: #selector(createExactHostRule),
                keyEquivalent: ""
            )
            exactItem.target = self
            menu.addItem(exactItem)

            let processRuleItem = NSMenuItem(
                title: "New PROCESS-NAME Rule...",
                action: #selector(createProcessNameRule),
                keyEquivalent: ""
            )
            processRuleItem.target = self
            processRuleItem.isEnabled = conn.processName != nil
            menu.addItem(processRuleItem)

            let tempItem = NSMenuItem(
                title: "Add Ephemeral Temporary Rule...",
                action: #selector(createTemporaryRule),
                keyEquivalent: ""
            )
            tempItem.target = self
            menu.addItem(tempItem)

            menu.addItem(.separator())

            let clientName = conn.clientDisplayName
            let filterItem = NSMenuItem(
                title: "Filter by Client \"\(clientName)\"",
                action: #selector(filterByClient),
                keyEquivalent: ""
            )
            filterItem.target = self
            filterItem.isEnabled = conn.processName != nil
            menu.addItem(filterItem)

            let copyTargetItem = NSMenuItem(
                title: "Copy Target (host:port)",
                action: #selector(copyTargetHostPort),
                keyEquivalent: ""
            )
            copyTargetItem.target = self
            menu.addItem(copyTargetItem)

            let copyHostItem = NSMenuItem(
                title: "Copy Host",
                action: #selector(copyHostOnly),
                keyEquivalent: ""
            )
            copyHostItem.target = self
            menu.addItem(copyHostItem)

            let revealItem = NSMenuItem(
                title: "Reveal Process Binary in Finder",
                action: #selector(revealBinaryInFinder),
                keyEquivalent: ""
            )
            revealItem.target = self
            revealItem.isEnabled = conn.processPath != nil
            menu.addItem(revealItem)

            menu.addItem(.separator())

            let terminateItem = NSMenuItem(
                title: "Terminate Flow",
                action: #selector(terminateFlow),
                keyEquivalent: ""
            )
            terminateItem.target = self
            terminateItem.isEnabled = conn.active
            menu.addItem(terminateItem)

            let drainItem = NSMenuItem(
                title: "Drain Policy \"\(conn.ruleAction)\"",
                action: #selector(drainPolicy),
                keyEquivalent: ""
            )
            drainItem.target = self
            menu.addItem(drainItem)
        }

        @objc private func createDomainSuffixRule() {
            guard let conn = contextConnection else { return }
            let suffix = HostLiteralClassifier.suggestedSuffix(for: conn.targetHost)
            navigation.presentRuleCreator(
                RuleCreationSeed(
                    kind: .domainSuffix,
                    pattern: suffix,
                    suggestedPolicy: conn.ruleAction
                )
            )
        }

        @objc private func createExactHostRule() {
            guard let conn = contextConnection else { return }
            let hostKind = HostLiteralClassifier.classify(conn.targetHost)
            let seed: RuleCreationSeed
            switch hostKind {
            case .ipv4:
                seed = RuleCreationSeed(
                    kind: .ipCidr,
                    pattern: "\(conn.targetHost)/32",
                    suggestedPolicy: conn.ruleAction,
                    noResolve: true
                )
            case .ipv6:
                seed = RuleCreationSeed(
                    kind: .ipCidr6,
                    pattern: "\(conn.targetHost)/128",
                    suggestedPolicy: conn.ruleAction,
                    noResolve: true
                )
            case .domain:
                seed = RuleCreationSeed(
                    kind: .domain,
                    pattern: conn.targetHost,
                    suggestedPolicy: conn.ruleAction
                )
            }
            navigation.presentRuleCreator(seed)
        }

        @objc private func createProcessNameRule() {
            guard let conn = contextConnection, let processName = conn.processName else { return }
            navigation.presentRuleCreator(
                RuleCreationSeed(
                    kind: .processName,
                    pattern: processName,
                    suggestedPolicy: conn.ruleAction
                )
            )
        }

        @objc private func createTemporaryRule() {
            guard let conn = contextConnection else { return }
            let hostKind = HostLiteralClassifier.classify(conn.targetHost)
            let kind: RuleKind
            let pattern: String
            switch hostKind {
            case .ipv4:
                kind = .ipCidr
                pattern = "\(conn.targetHost)/32"
            case .ipv6:
                kind = .ipCidr6
                pattern = "\(conn.targetHost)/128"
            case .domain:
                kind = .domainSuffix
                pattern = HostLiteralClassifier.suggestedSuffix(for: conn.targetHost)
            }
            navigation.presentRuleCreator(
                RuleCreationSeed(
                    kind: kind,
                    pattern: pattern,
                    suggestedPolicy: conn.ruleAction,
                    noResolve: hostKind != .domain,
                    temporary: true
                )
            )
        }

        @objc private func filterByClient() {
            guard let name = contextConnection?.processName else { return }
            navigation.openRequests(client: name)
        }

        @objc private func copyTargetHostPort() {
            guard let conn = contextConnection else { return }
            VelumClipboard.copy("\(conn.targetHost):\(conn.targetPort)")
        }

        @objc private func copyHostOnly() {
            guard let conn = contextConnection else { return }
            VelumClipboard.copy(conn.targetHost)
        }

        @objc private func revealBinaryInFinder() {
            guard let path = contextConnection?.processPath else { return }
            VelumPlatformBridge.revealProcessInFinder?(path)
        }

        @objc private func terminateFlow() {
            guard let conn = contextConnection, conn.active else { return }
            Task { await store.killConnection(flowId: conn.flowId) }
        }

        @objc private func drainPolicy() {
            guard let conn = contextConnection else { return }
            let policy = conn.ruleAction
            Task { await store.drainPolicy(policy) }
        }
    }
}

// MARK: - 2. High-Density Compiled Rules NSTableView (V008)

/// Pure AppKit `NSTableView` rendering compiled `[Rule]` rows with inline enable checkboxes,
/// hit counters, column sorting, and CST-safe right-click reorder and delete actions (`V008`).
public struct MacRulesTableView: NSViewRepresentable {
    public let store: VelumStore
    public let navigation: VelumNavigationState
    public let rows: [CompiledRuleTableRow]

    public init(store: VelumStore, navigation: VelumNavigationState, rows: [CompiledRuleTableRow]) {
        self.store = store
        self.navigation = navigation
        self.rows = rows
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(store: store, navigation: navigation)
    }

    public func makeNSView(context: Context) -> NSScrollView {
        let tableView = NSTableView()
        configureDenseTableView(tableView, rowHeight: 23)
        tableView.dataSource = context.coordinator
        tableView.delegate = context.coordinator

        let columns: [NSTableColumn] = [
            makeColumn(id: "on", title: "On", width: 34, minWidth: 30, maxWidth: 40, alignment: .center),
            makeColumn(
                id: "order",
                title: "#",
                width: 44,
                minWidth: 36,
                maxWidth: 64,
                alignment: .right,
                sortKey: "order",
                ascending: true
            ),
            makeColumn(
                id: "type",
                title: "Type",
                width: 122,
                minWidth: 90,
                maxWidth: 180,
                sortKey: "type",
                ascending: true
            ),
            makeColumn(id: "match", title: "Match", width: 250, minWidth: 140, maxWidth: 960),
            makeColumn(
                id: "policy",
                title: "Policy",
                width: 115,
                minWidth: 80,
                maxWidth: 200,
                sortKey: "policy",
                ascending: true
            ),
            makeColumn(
                id: "options",
                title: "Options / Source",
                width: 135,
                minWidth: 96,
                maxWidth: 260
            ),
            makeColumn(
                id: "hits",
                title: "Hits",
                width: 68,
                minWidth: 52,
                maxWidth: 96,
                alignment: .right,
                sortKey: "hits",
                ascending: false
            ),
        ]
        for col in columns {
            tableView.addTableColumn(col)
        }

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = context.coordinator
        tableView.menu = menu
        tableView.target = context.coordinator
        tableView.doubleAction = #selector(Coordinator.handleDoubleClick)

        let scrollView = makeBaseScrollView(documentView: tableView)
        context.coordinator.tableView = tableView
        context.coordinator.scrollView = scrollView
        context.coordinator.update(rows: rows)
        return scrollView
    }

    public func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.store = store
        context.coordinator.navigation = navigation
        context.coordinator.update(rows: rows)
    }

    @MainActor
    public final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate,
        NSMenuDelegate
    {
        var store: VelumStore
        var navigation: VelumNavigationState
        weak var tableView: NSTableView?
        weak var scrollView: NSScrollView?

        private var rawRows: [CompiledRuleTableRow] = []
        private var displayedRows: [CompiledRuleTableRow] = []
        private var activeSortDescriptors: [NSSortDescriptor] = []
        private var lastAppearanceName: NSAppearance.Name? = nil
        private var hasLoadedOnce: Bool = false
        private var contextRow: CompiledRuleTableRow?

        private let monoRegular = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        private let monoSemibold = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .semibold)
        private let monoDigit = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
        private let monoDigitSemibold = NSFont.monospacedDigitSystemFont(
            ofSize: 11.5,
            weight: .semibold
        )
        private let mediumFont = NSFont.systemFont(ofSize: 12, weight: .medium)

        init(store: VelumStore, navigation: VelumNavigationState) {
            self.store = store
            self.navigation = navigation
        }

        private var isCanonicalOrder: Bool {
            guard let first = activeSortDescriptors.first else { return true }
            return first.key == "order" && first.ascending
        }

        func update(rows: [CompiledRuleTableRow]) {
            let nextDisplayed = sortedRows(from: rows)
            let currentAppearance = tableView?.effectiveAppearance.bestMatch(
                from: [.darkAqua, .aqua]
            )
            let needsReload =
                !hasLoadedOnce
                || nextDisplayed != displayedRows
                || currentAppearance != lastAppearanceName
            rawRows = rows
            guard needsReload else { return }

            let previousSelectedId: String? = {
                guard let tableView else { return nil }
                let idx = tableView.selectedRow
                return displayedRows.indices.contains(idx) ? displayedRows[idx].id : nil
            }()
            displayedRows = nextDisplayed
            lastAppearanceName = currentAppearance
            hasLoadedOnce = true
            guard let tableView else { return }
            let savedOrigin = scrollView?.contentView.bounds.origin
            tableView.reloadData()
            if let previousSelectedId,
               let idx = displayedRows.firstIndex(where: { $0.id == previousSelectedId })
            {
                tableView.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
            }
            if let savedOrigin, let clipView = scrollView?.contentView {
                clipView.scroll(to: savedOrigin)
                scrollView?.reflectScrolledClipView(clipView)
            }
        }

        private func sortedRows(from source: [CompiledRuleTableRow]) -> [CompiledRuleTableRow] {
            guard let descriptor = activeSortDescriptors.first, let key = descriptor.key else {
                return source
            }
            let asc = descriptor.ascending
            return source.sorted { lhs, rhs in
                if lhs.orderNumber == rhs.orderNumber && lhs.id == rhs.id { return false }
                let (a, b) = asc ? (lhs, rhs) : (rhs, lhs)
                switch key {
                case "order":
                    return a.orderNumber < b.orderNumber
                case "type":
                    let cmp = a.typeLabel.localizedCaseInsensitiveCompare(b.typeLabel)
                    return cmp == .orderedSame
                        ? lhs.orderNumber < rhs.orderNumber
                        : cmp == .orderedAscending
                case "policy":
                    let cmp = a.policy.localizedCaseInsensitiveCompare(b.policy)
                    return cmp == .orderedSame
                        ? lhs.orderNumber < rhs.orderNumber
                        : cmp == .orderedAscending
                case "hits":
                    return a.hits == b.hits ? lhs.orderNumber < rhs.orderNumber : a.hits < b.hits
                default:
                    return a.orderNumber < b.orderNumber
                }
            }
        }

        // MARK: NSTableViewDataSource

        public func numberOfRows(in tableView: NSTableView) -> Int {
            displayedRows.count
        }

        public func tableView(
            _ tableView: NSTableView,
            sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]
        ) {
            let selectedId: String? = {
                let idx = tableView.selectedRow
                return displayedRows.indices.contains(idx) ? displayedRows[idx].id : nil
            }()
            activeSortDescriptors = tableView.sortDescriptors
            displayedRows = sortedRows(from: rawRows)
            tableView.reloadData()
            if let selectedId,
               let idx = displayedRows.firstIndex(where: { $0.id == selectedId })
            {
                tableView.selectRowIndexes(IndexSet(integer: idx), byExtendingSelection: false)
            }
        }

        // MARK: NSTableViewDelegate

        public func tableView(
            _ tableView: NSTableView,
            viewFor tableColumn: NSTableColumn?,
            row: Int
        ) -> NSView? {
            guard let colId = tableColumn?.identifier, displayedRows.indices.contains(row) else {
                return nil
            }
            let item = displayedRows[row]
            switch colId.rawValue {
            case "on":
                return makeCheckboxCell(in: tableView, item: item)
            case "order":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoDigit,
                    alignment: .right
                )
                cell.textField?.stringValue = "\(item.orderNumber)"
                cell.textField?.textColor = .secondaryLabelColor
                return cell
            case "type":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoSemibold)
                cell.textField?.stringValue = item.typeLabel
                cell.textField?.textColor = item.enabled ? .labelColor : .tertiaryLabelColor
                cell.toolTip = item.typeLabel
                return cell
            case "match":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoRegular,
                    lineBreakMode: .byTruncatingMiddle
                )
                if item.enabled {
                    cell.textField?.attributedStringValue = NSAttributedString(
                        string: item.matchLabel,
                        attributes: [
                            .font: monoRegular,
                            .foregroundColor: NSColor.labelColor,
                        ]
                    )
                } else {
                    cell.textField?.attributedStringValue = NSAttributedString(
                        string: item.matchLabel,
                        attributes: [
                            .font: monoRegular,
                            .foregroundColor: NSColor.tertiaryLabelColor,
                            .strikethroughStyle: NSUnderlineStyle.single.rawValue,
                        ]
                    )
                }
                cell.toolTip = item.parsed.renderedRuleLine
                return cell
            case "policy":
                let cell = reusableTextCell(in: tableView, id: colId, font: mediumFont)
                cell.textField?.stringValue = item.policy
                cell.textField?.textColor = item.enabled
                    ? policyColor(for: item.policy)
                    : .tertiaryLabelColor
                cell.toolTip = item.policy
                return cell
            case "options":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                var parts: [String] = []
                if !item.optionsLabel.isEmpty {
                    parts.append(item.optionsLabel)
                }
                if item.isModuleRule {
                    let modName = item.parsed.sourceModule ?? item.sourceLabel
                    parts.append("module:\(modName)")
                }
                let joined = parts.joined(separator: " ")
                cell.textField?.stringValue = parts.isEmpty ? "-" : joined
                cell.textField?.textColor = parts.isEmpty
                    ? .tertiaryLabelColor
                    : .secondaryLabelColor
                cell.toolTip = parts.isEmpty ? nil : joined
                return cell
            case "hits":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: item.hits > 0 ? monoDigitSemibold : monoDigit,
                    alignment: .right
                )
                cell.textField?.stringValue = "\(item.hits)"
                cell.textField?.textColor = item.hits > 0 ? .labelColor : .tertiaryLabelColor
                return cell
            default:
                return nil
            }
        }

        private func makeCheckboxCell(
            in tableView: NSTableView,
            item: CompiledRuleTableRow
        ) -> NSView {
            let id = NSUserInterfaceItemIdentifier("rules.checkbox.cell")
            let cell: NSTableCellView
            let checkbox: NSButton
            if let existing = tableView.makeView(withIdentifier: id, owner: nil) as? NSTableCellView,
               let btn = existing.subviews.compactMap({ $0 as? NSButton }).first
            {
                cell = existing
                checkbox = btn
            } else {
                cell = NSTableCellView()
                cell.identifier = id
                checkbox = NSButton(
                    checkboxWithTitle: "",
                    target: self,
                    action: #selector(handleCheckboxToggle(_:))
                )
                checkbox.translatesAutoresizingMaskIntoConstraints = false
                checkbox.controlSize = .small
                cell.addSubview(checkbox)
                NSLayoutConstraint.activate([
                    checkbox.centerXAnchor.constraint(equalTo: cell.centerXAnchor),
                    checkbox.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                ])
            }
            checkbox.state = item.enabled ? .on : .off
            checkbox.isEnabled = !item.isModuleRule
            checkbox.toolTip = item.isModuleRule
                ? "Read-only rule injected by module \(item.parsed.sourceModule ?? item.sourceLabel)"
                : (item.enabled ? "Disable rule" : "Enable rule")
            return cell
        }

        @objc private func handleCheckboxToggle(_ sender: NSButton) {
            guard let tableView else { return }
            let row = tableView.row(for: sender)
            guard displayedRows.indices.contains(row) else { return }
            let item = displayedRows[row]
            guard !item.isModuleRule else { return }
            let nextEnabled = sender.state == .on
            Task { _ = await store.setRuleEnabled(item.parsed, enabled: nextEnabled) }
        }

        // MARK: NSMenuDelegate

        public func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let tableView else { return }
            let targetRow = tableView.clickedRow >= 0 ? tableView.clickedRow : tableView.selectedRow
            guard displayedRows.indices.contains(targetRow) else {
                contextRow = nil
                return
            }
            let item = displayedRows[targetRow]
            contextRow = item

            let editItem = NSMenuItem(
                title: "Edit Rule...",
                action: #selector(editRule),
                keyEquivalent: ""
            )
            editItem.target = self
            editItem.isEnabled = !item.isModuleRule
            menu.addItem(editItem)

            let toggleItem = NSMenuItem(
                title: item.enabled ? "Disable Rule" : "Enable Rule",
                action: #selector(toggleRuleEnabled),
                keyEquivalent: ""
            )
            toggleItem.target = self
            toggleItem.isEnabled = !item.isModuleRule
            menu.addItem(toggleItem)

            let moveUpItem = NSMenuItem(
                title: "Move Rule Up",
                action: #selector(moveRuleUp),
                keyEquivalent: ""
            )
            moveUpItem.target = self
            moveUpItem.isEnabled = !item.isModuleRule && isCanonicalOrder
            menu.addItem(moveUpItem)

            let moveDownItem = NSMenuItem(
                title: "Move Rule Down",
                action: #selector(moveRuleDown),
                keyEquivalent: ""
            )
            moveDownItem.target = self
            moveDownItem.isEnabled = !item.isModuleRule && isCanonicalOrder
            menu.addItem(moveDownItem)

            let duplicateItem = NSMenuItem(
                title: "Duplicate into Rule Editor...",
                action: #selector(duplicateIntoEditor),
                keyEquivalent: ""
            )
            duplicateItem.target = self
            menu.addItem(duplicateItem)

            let copyItem = NSMenuItem(
                title: "Copy Rule Line",
                action: #selector(copyRuleLine),
                keyEquivalent: ""
            )
            copyItem.target = self
            menu.addItem(copyItem)

            menu.addItem(.separator())

            let deleteItem = NSMenuItem(
                title: "Delete Rule",
                action: #selector(deleteRule),
                keyEquivalent: ""
            )
            deleteItem.target = self
            deleteItem.isEnabled = !item.isModuleRule
            menu.addItem(deleteItem)
        }

        @objc func handleDoubleClick() {
            guard let tableView else { return }
            let row = tableView.clickedRow
            guard displayedRows.indices.contains(row) else { return }
            let item = displayedRows[row]
            guard !item.isModuleRule else { return }
            presentRuleEditor(for: item, editing: true)
        }

        @objc private func editRule() {
            guard let item = contextRow, !item.isModuleRule else { return }
            presentRuleEditor(for: item, editing: true)
        }

        @objc private func toggleRuleEnabled() {
            guard let item = contextRow, !item.isModuleRule else { return }
            Task { _ = await store.setRuleEnabled(item.parsed, enabled: !item.enabled) }
        }

        @objc private func moveRuleUp() {
            guard let item = contextRow, !item.isModuleRule, isCanonicalOrder else { return }
            Task { _ = await store.reorderCompiledRule(at: item.compiledIndex, delta: -1) }
        }

        @objc private func moveRuleDown() {
            guard let item = contextRow, !item.isModuleRule, isCanonicalOrder else { return }
            Task { _ = await store.reorderCompiledRule(at: item.compiledIndex, delta: 1) }
        }

        @objc private func duplicateIntoEditor() {
            guard let item = contextRow else { return }
            presentRuleEditor(for: item, editing: false)
        }

        private func presentRuleEditor(for item: CompiledRuleTableRow, editing: Bool) {
            let kind: RuleKind
            let pattern: String
            if case let .leaf(leafKind, leafPattern, _) = item.parsed.expr {
                kind = leafKind
                pattern = leafPattern ?? ""
            } else {
                kind = .domainSuffix
                pattern = item.matchLabel
            }
            navigation.presentRuleCreator(
                RuleCreationSeed(
                    kind: kind,
                    pattern: pattern,
                    suggestedPolicy: item.policy,
                    noResolve: item.parsed.options.noResolve,
                    temporary: false,
                    editingCstIndex: editing ? item.parsed.cstIndex : nil,
                    rawRuleLine: item.parsed.renderedRuleLine,
                    preMatching: item.parsed.options.preMatching,
                    dnsFailed: item.parsed.options.dnsFailed
                )
            )
        }

        @objc private func copyRuleLine() {
            guard let item = contextRow else { return }
            VelumClipboard.copy(item.parsed.renderedRuleLine)
        }

        @objc private func deleteRule() {
            guard let item = contextRow, !item.isModuleRule else { return }
            Task { _ = await store.removeRule(item.parsed) }
        }
    }
}

// MARK: - 3. High-Density Chronological Logbook NSTableView with Auto-Tail Lock (V008)

/// Pure AppKit `NSTableView` rendering chronological daemon logs (oldest top, newest bottom) with
/// smart auto-tail scroll locking so users reading older entries are never yanked back down (`V008`).
public struct MacLogsTableView: NSViewRepresentable {
    public let store: VelumStore
    public let entries: [LogEntry]

    public init(store: VelumStore, entries: [LogEntry]) {
        self.store = store
        self.entries = entries
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(store: store)
    }

    public func makeNSView(context: Context) -> NSScrollView {
        let tableView = NSTableView()
        configureDenseTableView(tableView, rowHeight: 22)
        tableView.dataSource = context.coordinator
        tableView.delegate = context.coordinator

        let columns: [NSTableColumn] = [
            makeColumn(id: "time", title: "Time", width: 86, minWidth: 76, maxWidth: 102),
            makeColumn(id: "level", title: "Level", width: 54, minWidth: 46, maxWidth: 66),
            makeColumn(id: "subsystem", title: "Subsystem", width: 125, minWidth: 88, maxWidth: 210),
            makeColumn(id: "message", title: "Message", width: 420, minWidth: 200, maxWidth: 2400),
        ]
        for col in columns {
            tableView.addTableColumn(col)
        }

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = context.coordinator
        tableView.menu = menu

        let scrollView = makeBaseScrollView(documentView: tableView)
        context.coordinator.tableView = tableView
        context.coordinator.scrollView = scrollView
        context.coordinator.update(entries: entries)
        return scrollView
    }

    public func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.store = store
        context.coordinator.update(entries: entries)
    }

    @MainActor
    public final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate,
        NSMenuDelegate
    {
        var store: VelumStore
        weak var tableView: NSTableView?
        weak var scrollView: NSScrollView?

        private var displayedEntries: [LogEntry] = []
        private var lastAppearanceName: NSAppearance.Name? = nil
        private var hasPerformedInitialTail = false
        private var contextEntry: LogEntry?

        private let monoRegular = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        private let monoSemibold = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .semibold)
        private let monoDigit = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)

        init(store: VelumStore) {
            self.store = store
        }

        func update(entries: [LogEntry]) {
            let chronological = entries.sorted { $0.seq < $1.seq }
            let currentAppearance = tableView?.effectiveAppearance.bestMatch(
                from: [.darkAqua, .aqua]
            )
            let changed =
                chronological != displayedEntries
                || currentAppearance != lastAppearanceName
            guard changed || !hasPerformedInitialTail else { return }

            let shouldAutoTail: Bool = {
                guard let scrollView, let docView = scrollView.documentView else { return true }
                if !hasPerformedInitialTail {
                    return true
                }
                let docHeight = docView.bounds.height
                let visibleHeight = scrollView.contentView.bounds.height
                if docHeight <= visibleHeight {
                    return true
                }
                return scrollView.documentVisibleRect.maxY >= docHeight - 36
            }()
            let savedOrigin = scrollView?.contentView.bounds.origin

            displayedEntries = chronological
            lastAppearanceName = currentAppearance
            guard let tableView else { return }
            tableView.reloadData()

            if shouldAutoTail, !displayedEntries.isEmpty {
                hasPerformedInitialTail = true
                tableView.scrollRowToVisible(displayedEntries.count - 1)
            } else if let savedOrigin, let clipView = scrollView?.contentView {
                clipView.scroll(to: savedOrigin)
                scrollView?.reflectScrolledClipView(clipView)
            }
        }

        // MARK: NSTableViewDataSource

        public func numberOfRows(in tableView: NSTableView) -> Int {
            displayedEntries.count
        }

        // MARK: NSTableViewDelegate

        public func tableView(
            _ tableView: NSTableView,
            viewFor tableColumn: NSTableColumn?,
            row: Int
        ) -> NSView? {
            guard let colId = tableColumn?.identifier, displayedEntries.indices.contains(row) else {
                return nil
            }
            let entry = displayedEntries[row]
            switch colId.rawValue {
            case "time":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoDigit)
                cell.textField?.stringValue = VelumFormatters.logTimestamp(entry.timestampUnixMs)
                cell.textField?.textColor = .secondaryLabelColor
                return cell
            case "level":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoSemibold)
                cell.textField?.stringValue = entry.level.displayName
                cell.textField?.textColor = levelColor(for: entry.level)
                return cell
            case "subsystem":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                cell.textField?.stringValue = entry.subsystem
                cell.textField?.textColor = .secondaryLabelColor
                cell.toolTip = entry.subsystem
                return cell
            case "message":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                cell.textField?.stringValue = entry.message
                cell.textField?.textColor = .labelColor
                cell.toolTip = entry.message
                return cell
            default:
                return nil
            }
        }

        private func levelColor(for level: LogLevel) -> NSColor {
            switch level {
            case .error: return .systemRed
            case .warn: return .systemOrange
            case .info: return .systemBlue
            case .debug: return .secondaryLabelColor
            case .trace: return .tertiaryLabelColor
            }
        }

        // MARK: NSMenuDelegate

        public func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let tableView else { return }
            let targetRow = tableView.clickedRow >= 0 ? tableView.clickedRow : tableView.selectedRow
            guard displayedEntries.indices.contains(targetRow) else {
                contextEntry = nil
                return
            }
            let entry = displayedEntries[targetRow]
            contextEntry = entry

            let copyMessageItem = NSMenuItem(
                title: "Copy Message",
                action: #selector(copyMessage),
                keyEquivalent: ""
            )
            copyMessageItem.target = self
            menu.addItem(copyMessageItem)

            let copyFullItem = NSMenuItem(
                title: "Copy Full Log Line",
                action: #selector(copyFullLogLine),
                keyEquivalent: ""
            )
            copyFullItem.target = self
            menu.addItem(copyFullItem)

            menu.addItem(.separator())

            let filterSubItem = NSMenuItem(
                title: "Filter by Subsystem \"\(entry.subsystem)\"",
                action: #selector(filterBySubsystem),
                keyEquivalent: ""
            )
            filterSubItem.target = self
            menu.addItem(filterSubItem)

            let clearFilterItem = NSMenuItem(
                title: "Clear Filter",
                action: #selector(clearLogFilter),
                keyEquivalent: ""
            )
            clearFilterItem.target = self
            menu.addItem(clearFilterItem)
        }

        @objc private func copyMessage() {
            guard let entry = contextEntry else { return }
            VelumClipboard.copy(entry.message)
        }

        @objc private func copyFullLogLine() {
            guard let entry = contextEntry else { return }
            let ts = VelumFormatters.logTimestamp(entry.timestampUnixMs)
            VelumClipboard.copy("\(ts) [\(entry.level.displayName)] \(entry.subsystem): \(entry.message)")
        }

        @objc private func filterBySubsystem() {
            guard let entry = contextEntry else { return }
            store.logSubsystemFilter = entry.subsystem
            Task { await store.refreshLogs(reset: true) }
        }

        @objc private func clearLogFilter() {
            store.logSubsystemFilter = ""
            store.logLevelFilter = nil
            Task { await store.refreshLogs(reset: true) }
        }
    }
}

// MARK: - 4. High-Density DNS Cache & Fake-IP NSTableView (V011)

/// Pure AppKit `NSTableView` backing `Velum Dashboard -> DNS` with answering server and real
/// resolved results placed strictly ahead of Fake-IP, multi-line hover tooltips, native context
/// actions, and dirty-checked 3s refresh stability (`V011`).
public struct MacDnsTableView: NSViewRepresentable {
    public let entries: [FakeIpEntry]
    public let onCreateRule: @MainActor (RuleCreationSeed) -> Void

    public init(
        entries: [FakeIpEntry],
        onCreateRule: @escaping @MainActor (RuleCreationSeed) -> Void
    ) {
        self.entries = entries
        self.onCreateRule = onCreateRule
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(onCreateRule: onCreateRule)
    }

    public func makeNSView(context: Context) -> NSScrollView {
        let tableView = NSTableView()
        configureDenseTableView(tableView, rowHeight: 23)
        tableView.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        tableView.dataSource = context.coordinator
        tableView.delegate = context.coordinator

        let columns: [NSTableColumn] = [
            makeColumn(id: "domain", title: "Domain", width: 215, minWidth: 140, maxWidth: 440),
            makeColumn(id: "type", title: "Type", width: 54, minWidth: 46, maxWidth: 72),
            makeColumn(id: "server", title: "Server", width: 185, minWidth: 120, maxWidth: 340),
            makeColumn(
                id: "resolved",
                title: "Resolved Result",
                width: 235,
                minWidth: 150,
                maxWidth: 520
            ),
            makeColumn(id: "fake_ip", title: "Fake-IP", width: 116, minWidth: 96, maxWidth: 150),
            makeColumn(
                id: "ttl",
                title: "TTL",
                width: 64,
                minWidth: 50,
                maxWidth: 90,
                alignment: .right
            ),
        ]
        for col in columns {
            tableView.addTableColumn(col)
        }

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = context.coordinator
        tableView.menu = menu

        let scrollView = makeBaseScrollView(documentView: tableView)
        context.coordinator.tableView = tableView
        context.coordinator.scrollView = scrollView
        context.coordinator.update(entries: entries)
        return scrollView
    }

    public func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.onCreateRule = onCreateRule
        context.coordinator.update(entries: entries)
    }

    @MainActor
    public final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate,
        NSMenuDelegate
    {
        var onCreateRule: @MainActor (RuleCreationSeed) -> Void
        weak var tableView: NSTableView?
        weak var scrollView: NSScrollView?

        private var displayedEntries: [FakeIpEntry] = []
        private var lastAppearanceName: NSAppearance.Name? = nil
        private var contextEntry: FakeIpEntry?

        private let systemRegular = NSFont.systemFont(ofSize: 11.5, weight: .regular)
        private let monoRegular = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        private let monoSemibold = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .semibold)
        private let monoDigit = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)

        init(onCreateRule: @escaping @MainActor (RuleCreationSeed) -> Void) {
            self.onCreateRule = onCreateRule
        }

        func update(entries: [FakeIpEntry]) {
            let currentAppearance = tableView?.effectiveAppearance.bestMatch(
                from: [.darkAqua, .aqua]
            )
            let changed = entries != displayedEntries || currentAppearance != lastAppearanceName
            guard changed else { return }

            let selectedId: String? = {
                guard let tableView,
                      tableView.selectedRow >= 0,
                      displayedEntries.indices.contains(tableView.selectedRow)
                else { return nil }
                return displayedEntries[tableView.selectedRow].id
            }()
            let savedOrigin = scrollView?.contentView.bounds.origin

            displayedEntries = entries
            lastAppearanceName = currentAppearance
            guard let tableView else { return }
            tableView.reloadData()

            if let selectedId,
               let nextIndex = displayedEntries.firstIndex(where: { $0.id == selectedId })
            {
                tableView.selectRowIndexes(IndexSet(integer: nextIndex), byExtendingSelection: false)
            }
            if let savedOrigin, let clipView = scrollView?.contentView {
                clipView.scroll(to: savedOrigin)
                scrollView?.reflectScrolledClipView(clipView)
            }
        }

        // MARK: NSTableViewDataSource

        public func numberOfRows(in tableView: NSTableView) -> Int {
            displayedEntries.count
        }

        // MARK: NSTableViewDelegate

        public func tableView(
            _ tableView: NSTableView,
            viewFor tableColumn: NSTableColumn?,
            row: Int
        ) -> NSView? {
            guard let colId = tableColumn?.identifier, displayedEntries.indices.contains(row) else {
                return nil
            }
            let entry = displayedEntries[row]
            let tooltip = Self.rowTooltip(for: entry)

            switch colId.rawValue {
            case "domain":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoRegular,
                    lineBreakMode: .byTruncatingMiddle
                )
                configureField(
                    cell,
                    text: entry.domain,
                    font: monoRegular,
                    color: .labelColor,
                    lineBreakMode: .byTruncatingMiddle,
                    tooltip: tooltip
                )
                return cell

            case "type":
                let cell = reusableTextCell(in: tableView, id: colId, font: monoSemibold)
                configureField(
                    cell,
                    text: entry.recordType,
                    font: monoSemibold,
                    color: Self.recordTypeColor(entry.recordType),
                    lineBreakMode: .byTruncatingTail,
                    tooltip: tooltip
                )
                return cell

            case "server":
                let isExplicitServer = !entry.server.isEmpty
                let display = isExplicitServer
                    ? entry.server
                    : (entry.kind == "Fake-IP" ? "Remote Proxy" : entry.source)
                let color: NSColor = display == "Remote Proxy"
                    ? .tertiaryLabelColor
                    : .secondaryLabelColor
                let font = isExplicitServer ? monoRegular : systemRegular
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: font,
                    lineBreakMode: .byTruncatingMiddle
                )
                configureField(
                    cell,
                    text: display,
                    font: font,
                    color: color,
                    lineBreakMode: .byTruncatingMiddle,
                    tooltip: tooltip
                )
                return cell

            case "resolved":
                let hasResolved = !(entry.resolvedResult ?? "").isEmpty
                let display = hasResolved ? (entry.resolvedResult ?? "") : "Resolved on Proxy"
                let font = hasResolved ? monoRegular : systemRegular
                let color: NSColor = hasResolved ? .labelColor : .tertiaryLabelColor
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: font,
                    lineBreakMode: .byTruncatingTail
                )
                configureField(
                    cell,
                    text: display,
                    font: font,
                    color: color,
                    lineBreakMode: .byTruncatingTail,
                    tooltip: tooltip
                )
                return cell

            case "fake_ip":
                let hasFakeIp = !(entry.fakeIp ?? "").isEmpty
                let display = hasFakeIp ? (entry.fakeIp ?? "") : "--"
                let color: NSColor = hasFakeIp ? .secondaryLabelColor : .tertiaryLabelColor
                let cell = reusableTextCell(in: tableView, id: colId, font: monoRegular)
                configureField(
                    cell,
                    text: display,
                    font: monoRegular,
                    color: color,
                    lineBreakMode: .byTruncatingTail,
                    tooltip: tooltip
                )
                return cell

            case "ttl":
                let cell = reusableTextCell(
                    in: tableView,
                    id: colId,
                    font: monoDigit,
                    alignment: .right
                )
                configureField(
                    cell,
                    text: Self.ttlLabel(for: entry),
                    font: monoDigit,
                    color: .secondaryLabelColor,
                    lineBreakMode: .byTruncatingTail,
                    tooltip: tooltip
                )
                return cell

            default:
                return nil
            }
        }

        private func configureField(
            _ cell: NSTableCellView,
            text: String,
            font: NSFont,
            color: NSColor,
            lineBreakMode: NSLineBreakMode,
            tooltip: String
        ) {
            if let field = cell.textField {
                field.stringValue = text
                field.font = font
                field.textColor = color
                field.lineBreakMode = lineBreakMode
                field.allowsExpansionToolTips = true
                field.toolTip = tooltip
            }
            cell.toolTip = tooltip
        }

        private static func recordTypeColor(_ recordType: String) -> NSColor {
            switch recordType.uppercased() {
            case "A": return .systemBlue
            case "AAAA": return .systemPurple
            case "HOST": return .systemTeal
            default: return .secondaryLabelColor
            }
        }

        private static func ttlLabel(for entry: FakeIpEntry) -> String {
            if let ttl = entry.ttlSecs {
                return "\(ttl)s"
            }
            return entry.kind == "Static [Host]" ? "Static" : "Pool"
        }

        private static func rowTooltip(for entry: FakeIpEntry) -> String {
            let serverDisplay = entry.server.isEmpty
                ? (entry.kind == "Fake-IP" ? "Remote Proxy" : entry.source)
                : entry.server
            let serverLine: String = {
                if !entry.source.isEmpty && entry.source != serverDisplay {
                    return "Server: \(serverDisplay) (\(entry.source))"
                }
                return "Server: \(serverDisplay)"
            }()

            let resolvedLine: String = {
                guard let resolved = entry.resolvedResult, !resolved.isEmpty else {
                    return "Resolved Result: Resolved on Proxy"
                }
                let parts = resolved
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                if parts.count > 1 {
                    return "Resolved Result:\n" + parts.map { "  \($0)" }.joined(separator: "\n")
                }
                return "Resolved Result: \(resolved)"
            }()

            let fakeIpDisplay = (entry.fakeIp?.isEmpty == false) ? (entry.fakeIp ?? "--") : "--"
            return [
                "Domain: \(entry.domain)",
                "Type: \(entry.recordType)",
                serverLine,
                resolvedLine,
                "Fake-IP: \(fakeIpDisplay)",
                "TTL: \(ttlLabel(for: entry))",
            ].joined(separator: "\n")
        }

        // MARK: NSMenuDelegate

        public func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let tableView else { return }
            let targetRow = tableView.clickedRow >= 0 ? tableView.clickedRow : tableView.selectedRow
            guard displayedEntries.indices.contains(targetRow) else {
                contextEntry = nil
                return
            }
            let entry = displayedEntries[targetRow]
            contextEntry = entry

            let copyDomainItem = NSMenuItem(
                title: "Copy Domain",
                action: #selector(copyDomain),
                keyEquivalent: ""
            )
            copyDomainItem.target = self
            menu.addItem(copyDomainItem)

            let copyResolvedItem = NSMenuItem(
                title: "Copy Resolved Result",
                action: #selector(copyResolvedResult),
                keyEquivalent: ""
            )
            copyResolvedItem.target = self
            copyResolvedItem.isEnabled = !(entry.resolvedResult ?? "").isEmpty
            menu.addItem(copyResolvedItem)

            let copyFakeIpItem = NSMenuItem(
                title: "Copy Fake-IP",
                action: #selector(copyFakeIp),
                keyEquivalent: ""
            )
            copyFakeIpItem.target = self
            copyFakeIpItem.isEnabled = !(entry.fakeIp ?? "").isEmpty
            menu.addItem(copyFakeIpItem)

            let copyServerItem = NSMenuItem(
                title: "Copy DNS Server",
                action: #selector(copyDnsServer),
                keyEquivalent: ""
            )
            copyServerItem.target = self
            copyServerItem.isEnabled = !entry.server.isEmpty
            menu.addItem(copyServerItem)

            menu.addItem(.separator())

            let newRuleItem = NSMenuItem(
                title: "New Rule...",
                action: #selector(createRuleForDomain),
                keyEquivalent: ""
            )
            newRuleItem.target = self
            menu.addItem(newRuleItem)
        }

        @objc private func copyDomain() {
            guard let entry = contextEntry else { return }
            VelumClipboard.copy(entry.domain)
        }

        @objc private func copyResolvedResult() {
            guard let resolved = contextEntry?.resolvedResult, !resolved.isEmpty else { return }
            VelumClipboard.copy(resolved)
        }

        @objc private func copyFakeIp() {
            guard let fakeIp = contextEntry?.fakeIp, !fakeIp.isEmpty else { return }
            VelumClipboard.copy(fakeIp)
        }

        @objc private func copyDnsServer() {
            guard let server = contextEntry?.server, !server.isEmpty else { return }
            VelumClipboard.copy(server)
        }

        @objc private func createRuleForDomain() {
            guard let entry = contextEntry else { return }
            onCreateRule(
                HostLiteralClassifier.suggestedDomainRuleSeed(
                    host: entry.domain,
                    suggestedPolicy: "DIRECT"
                )
            )
        }
    }
}
#endif
