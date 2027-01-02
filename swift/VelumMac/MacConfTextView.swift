#if os(macOS)
import AppKit
import SharedUI
import SwiftUI

/// Native AppKit `NSTextView` `.conf` code editor with a vertical line-number ruler gutter, Surge
/// syntax highlighting, `Cmd+S` save interception, and jump-to-line navigation (`V008`).
public struct MacConfTextView: NSViewRepresentable {
    public let store: VelumStore?
    public let navigation: VelumNavigationState?
    public let textBinding: Binding<String>?
    public let onSave: (@MainActor () -> Void)?

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
        self.textBinding = nil
        self.onSave = nil
    }

    public init(text: Binding<String>, onSave: @escaping @MainActor () -> Void) {
        self.store = nil
        self.navigation = nil
        self.textBinding = text
        self.onSave = onSave
    }

    private var currentText: String {
        textBinding?.wrappedValue ?? store?.rawProfileText ?? ""
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(
            store: store,
            navigation: navigation,
            textBinding: textBinding,
            onSave: onSave
        )
    }

    public func makeNSView(context: Context) -> ConfEditorContainerView {
        let scrollView = NSScrollView()
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.automaticallyAdjustsContentInsets = false
        scrollView.contentInsets = NSEdgeInsetsZero
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = true
        scrollView.autohidesScrollers = true
        scrollView.borderType = .noBorder
        scrollView.drawsBackground = true
        scrollView.backgroundColor = .textBackgroundColor

        let textStorage = NSTextStorage()
        let layoutManager = NSLayoutManager()
        textStorage.addLayoutManager(layoutManager)
        let textContainer = NSTextContainer(
            size: NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        )
        textContainer.widthTracksTextView = false
        textContainer.lineFragmentPadding = 0
        layoutManager.addTextContainer(textContainer)

        let textView = ConfEditorTextView(frame: .zero, textContainer: textContainer)
        // Disable macOS prose autocorrections that silently corrupt `.conf` quotes and hyphens.
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.isRichText = false
        textView.importsGraphics = false
        textView.allowsUndo = true
        textView.usesFindBar = true
        textView.isIncrementalSearchingEnabled = true
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = true
        textView.minSize = NSSize(width: 0, height: 0)
        textView.maxSize = NSSize(
            width: CGFloat.greatestFiniteMagnitude,
            height: CGFloat.greatestFiniteMagnitude
        )
        textView.autoresizingMask = [.width]
        textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        textView.textColor = .labelColor
        textView.backgroundColor = .textBackgroundColor
        textView.insertionPointColor = .controlAccentColor
        textView.textContainerInset = NSSize(width: 10, height: 8)
        textView.delegate = context.coordinator
        textView.onSaveShortcut = { [weak coordinator = context.coordinator] in
            coordinator?.saveFromShortcut()
        }

        scrollView.documentView = textView

        let gutter = ConfLineNumberGutterView(scrollView: scrollView, textView: textView)
        gutter.translatesAutoresizingMaskIntoConstraints = false

        let container = ConfEditorContainerView(gutterView: gutter, scrollView: scrollView)

        context.coordinator.textView = textView
        context.coordinator.gutterView = gutter
        context.coordinator.syncTextFromStore(currentText)
        context.coordinator.jumpToTargetLineIfNeeded(navigation?.rawEditorTargetLine)
        return container
    }

    public func updateNSView(_ nsView: ConfEditorContainerView, context: Context) {
        context.coordinator.store = store
        context.coordinator.navigation = navigation
        context.coordinator.textBinding = textBinding
        context.coordinator.onSave = onSave
        context.coordinator.syncTextFromStore(currentText)
        context.coordinator.jumpToTargetLineIfNeeded(navigation?.rawEditorTargetLine)
    }

    public static func dismantleNSView(_ nsView: ConfEditorContainerView, coordinator: Coordinator) {
        coordinator.flushPendingDraftSync()
    }

    @MainActor
    public final class Coordinator: NSObject, NSTextViewDelegate {
        var store: VelumStore?
        var navigation: VelumNavigationState?
        var textBinding: Binding<String>?
        var onSave: (@MainActor () -> Void)?
        weak var textView: ConfEditorTextView?
        weak var gutterView: ConfLineNumberGutterView?

        private var isApplyingProgrammaticUpdate = false
        private var lastSyncedLineCount: Int = 0
        private var draftSyncTask: Task<Void, Never>?
        private let regularFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        private let mediumFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        private let boldFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .bold)

        init(
            store: VelumStore?,
            navigation: VelumNavigationState?,
            textBinding: Binding<String>?,
            onSave: (@MainActor () -> Void)?
        ) {
            self.store = store
            self.navigation = navigation
            self.textBinding = textBinding
            self.onSave = onSave
        }

        func flushPendingDraftSync() {
            draftSyncTask?.cancel()
            draftSyncTask = nil
            guard let textView else { return }
            let current = textView.string
            if let textBinding {
                if textBinding.wrappedValue != current {
                    textBinding.wrappedValue = current
                }
            } else if let store, store.rawProfileText != current {
                store.updateRawProfileDraft(current)
            }
        }

        func saveFromShortcut() {
            flushPendingDraftSync()
            if let onSave {
                onSave()
                return
            }
            guard let targetStore = store else { return }
            Task { @MainActor in
                _ = await targetStore.saveRawProfile()
            }
        }

        func syncTextFromStore(_ text: String) {
            guard let textView else { return }
            // Do not overwrite live user edits while a debounced draft sync is pending.
            if draftSyncTask != nil { return }
            guard textView.string != text else { return }
            let wasEmpty = textView.string.isEmpty
            let savedRanges = textView.selectedRanges
            isApplyingProgrammaticUpdate = true
            textView.string = text
            lastSyncedLineCount = Self.lineCount(of: text)
            applySyntaxHighlighting(to: textView, in: nil)
            if wasEmpty {
                textView.setSelectedRange(NSRange(location: 0, length: 0))
                if let scrollView = textView.enclosingScrollView {
                    scrollView.contentView.scroll(to: .zero)
                    scrollView.reflectScrolledClipView(scrollView.contentView)
                }
            } else {
                let maxLen = (text as NSString).length
                let clampedRanges: [NSValue] = savedRanges.compactMap { val in
                    let range = val.rangeValue
                    let loc = min(range.location, maxLen)
                    let len = min(range.length, maxLen - loc)
                    return NSValue(range: NSRange(location: loc, length: len))
                }
                if !clampedRanges.isEmpty {
                    textView.selectedRanges = clampedRanges
                }
            }
            gutterView?.needsDisplay = true
            isApplyingProgrammaticUpdate = false
        }

        func jumpToTargetLineIfNeeded(_ targetLine: Int?) {
            guard let targetLine, targetLine > 0, let textView else { return }
            let nsString = textView.string as NSString
            let totalLen = nsString.length
            var currentLine = 1
            var lineStart = 0
            while currentLine < targetLine, lineStart < totalLen {
                let lineRange = nsString.lineRange(for: NSRange(location: lineStart, length: 0))
                lineStart = NSMaxRange(lineRange)
                currentLine += 1
            }
            let clampedStart = min(lineStart, totalLen)
            let targetRange = nsString.lineRange(for: NSRange(location: clampedStart, length: 0))
            textView.scrollRangeToVisible(targetRange)
            textView.setSelectedRange(targetRange)
            textView.window?.makeFirstResponder(textView)
            gutterView?.needsDisplay = true

            // Clear the one-shot target line asynchronously so SwiftUI layout never mutates state
            // synchronously inside `updateNSView`.
            let nav = navigation
            Task { @MainActor in
                if nav?.rawEditorTargetLine == targetLine {
                    nav?.rawEditorTargetLine = nil
                }
            }
        }

        public func textDidChange(_ notification: Notification) {
            guard !isApplyingProgrammaticUpdate, let textView else { return }
            let updatedText = textView.string
            let newLineCount = Self.lineCount(of: updatedText)
            let isSingleLineEdit = abs(newLineCount - lastSyncedLineCount) <= 1
            lastSyncedLineCount = newLineCount

            isApplyingProgrammaticUpdate = true
            if isSingleLineEdit {
                let nsString = updatedText as NSString
                let selLoc = min(textView.selectedRange().location, nsString.length)
                let editedLineRange = nsString.lineRange(for: NSRange(location: selLoc, length: 0))
                applySyntaxHighlighting(to: textView, in: editedLineRange)
            } else {
                applySyntaxHighlighting(to: textView, in: nil)
            }
            isApplyingProgrammaticUpdate = false
            gutterView?.needsDisplay = true

            if let store, textBinding == nil {
                store.rawProfileDirty = true
            }
            draftSyncTask?.cancel()
            draftSyncTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .milliseconds(120))
                guard !Task.isCancelled, let self, let tv = self.textView else { return }
                self.draftSyncTask = nil
                let text = tv.string
                if let textBinding = self.textBinding {
                    textBinding.wrappedValue = text
                } else {
                    self.store?.updateRawProfileDraft(text)
                }
            }
        }

        private static func lineCount(of text: String) -> Int {
            var count = 1
            for byte in text.utf8 where byte == 10 {
                count += 1
            }
            return count
        }

        /// Applies Surge `.conf` syntax attributes directly to `NSTextStorage` (either to one
        /// edited paragraph range on single-line typing or the full document on load/multi-line
        /// paste) without altering characters or resetting `selectedRanges` (`V008`, `V011`).
        private func applySyntaxHighlighting(to textView: NSTextView, in targetRange: NSRange?) {
            guard let storage = textView.textStorage else { return }
            let nsString = storage.string as NSString
            let fullRange = NSRange(location: 0, length: nsString.length)
            guard fullRange.length > 0 else { return }
            let highlightRange = targetRange.map { NSIntersectionRange($0, fullRange) } ?? fullRange
            guard highlightRange.length > 0 else { return }
            let highlightEnd = NSMaxRange(highlightRange)

            storage.beginEditing()
            storage.setAttributes(
                [
                    .font: regularFont,
                    .foregroundColor: NSColor.labelColor,
                ],
                range: highlightRange
            )

            var cursor = highlightRange.location
            while cursor < highlightEnd {
                let lineRange = nsString.lineRange(for: NSRange(location: cursor, length: 0))
                cursor = NSMaxRange(lineRange)
                let lineText = nsString.substring(with: lineRange)
                let trimmed = lineText.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    continue
                }

                if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") && trimmed.count >= 2 {
                    storage.addAttributes(
                        [
                            .font: boldFont,
                            .foregroundColor: NSColor.controlAccentColor,
                        ],
                        range: lineRange
                    )
                    continue
                }

                if trimmed.hasPrefix("#!") {
                    storage.addAttribute(
                        .foregroundColor,
                        value: NSColor.systemTeal,
                        range: lineRange
                    )
                    continue
                }

                if trimmed.hasPrefix("#") || trimmed.hasPrefix(";") || trimmed.hasPrefix("//") {
                    storage.addAttribute(
                        .foregroundColor,
                        value: NSColor.secondaryLabelColor,
                        range: lineRange
                    )
                    continue
                }

                let eqRange = nsString.range(of: "=", options: [], range: lineRange)
                if eqRange.location != NSNotFound {
                    let keyLen = eqRange.location - lineRange.location
                    if keyLen > 0 {
                        storage.addAttributes(
                            [
                                .font: mediumFont,
                                .foregroundColor: NSColor.labelColor,
                            ],
                            range: NSRange(location: lineRange.location, length: keyLen)
                        )
                    }
                }

                highlightKeywords(in: storage, nsString: nsString, lineRange: lineRange)
            }
            storage.endEditing()
        }

        private func highlightKeywords(
            in storage: NSTextStorage,
            nsString: NSString,
            lineRange: NSRange
        ) {
            let keywords: [(token: String, color: NSColor)] = [
                ("DIRECT", .systemTeal),
                ("REJECT", .systemRed),
                ("FINAL", .systemOrange),
                ("bauta", .systemPurple),
                ("masque", .systemBlue),
                ("ss", .systemIndigo),
                ("select", .systemBlue),
                ("smart", .systemGreen),
            ]
            let lineEnd = NSMaxRange(lineRange)
            for (token, color) in keywords {
                var searchLoc = lineRange.location
                while searchLoc < lineEnd {
                    let remaining = NSRange(location: searchLoc, length: lineEnd - searchLoc)
                    let match = nsString.range(of: token, options: [], range: remaining)
                    guard match.location != NSNotFound else { break }
                    let beforeOk: Bool = {
                        guard match.location > lineRange.location else { return true }
                        let ch = nsString.character(at: match.location - 1)
                        return isTokenDelimiter(ch)
                    }()
                    let afterLoc = NSMaxRange(match)
                    let afterOk: Bool = {
                        guard afterLoc < lineEnd else { return true }
                        let ch = nsString.character(at: afterLoc)
                        return isTokenDelimiter(ch)
                    }()
                    if beforeOk && afterOk {
                        storage.addAttributes(
                            [
                                .font: mediumFont,
                                .foregroundColor: color,
                            ],
                            range: match
                        )
                    }
                    searchLoc = afterLoc
                }
            }
        }

        private func isTokenDelimiter(_ codeUnit: unichar) -> Bool {
            switch codeUnit {
            case 9, 10, 13, 32, 44, 61, 40, 41:
                // Tab, LF, CR, Space, ',', '=', '(', ')'
                return true
            default:
                return false
            }
        }
    }
}

/// Custom `NSTextView` subclass intercepting `Cmd+S` to save and reload the active profile directly
/// from the raw `.conf` editor (`V008`).
@MainActor
public final class ConfEditorTextView: NSTextView {
    var onSaveShortcut: (() -> Void)?

    public override func performKeyEquivalent(with event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        if flags == .command, event.charactersIgnoringModifiers?.lowercased() == "s" {
            onSaveShortcut?()
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
}

/// Side-by-side Auto-Layout host pairing a non-overlapping `ConfLineNumberGutterView` (`44 pt`)
/// with an adjacent `NSScrollView` (`automaticallyAdjustsContentInsets = false`) so SwiftUI
/// `NavigationSplitView` safe-area insets never float the line-number separator over leading code
/// characters or above the top divider (`V011`).
@MainActor
public final class ConfEditorContainerView: NSView {
    private static let gutterWidth: CGFloat = 44

    init(gutterView: ConfLineNumberGutterView, scrollView: NSScrollView) {
        super.init(frame: .zero)
        self.wantsLayer = true
        self.clipsToBounds = true

        addSubview(gutterView)
        addSubview(scrollView)

        NSLayoutConstraint.activate([
            gutterView.leadingAnchor.constraint(equalTo: leadingAnchor),
            gutterView.topAnchor.constraint(equalTo: topAnchor),
            gutterView.bottomAnchor.constraint(equalTo: bottomAnchor),
            gutterView.widthAnchor.constraint(equalToConstant: Self.gutterWidth),

            scrollView.leadingAnchor.constraint(equalTo: gutterView.trailingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: trailingAnchor),
            scrollView.topAnchor.constraint(equalTo: topAnchor),
            scrollView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }
}

/// Flipped vertical line-number gutter placed strictly to the left of `NSScrollView` so code
/// glyphs start `10 pt` past the `1 pt` vertical separator without `NSRulerView` overlap (`V011`).
@MainActor
public final class ConfLineNumberGutterView: NSView {
    private weak var scrollView: NSScrollView?
    private weak var textView: NSTextView?
    private let numberFont = NSFont.monospacedDigitSystemFont(ofSize: 10.5, weight: .regular)

    public override var isFlipped: Bool { true }

    init(scrollView: NSScrollView, textView: NSTextView) {
        self.scrollView = scrollView
        self.textView = textView
        super.init(frame: .zero)
        self.wantsLayer = true
        self.clipsToBounds = true

        scrollView.contentView.postsBoundsChangedNotifications = true
        scrollView.contentView.postsFrameChangedNotifications = true
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScrollOrResize(_:)),
            name: NSView.boundsDidChangeNotification,
            object: scrollView.contentView
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScrollOrResize(_:)),
            name: NSView.frameDidChangeNotification,
            object: scrollView.contentView
        )
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    @objc private func handleScrollOrResize(_ notification: Notification) {
        needsDisplay = true
    }

    public override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)

        NSColor.textBackgroundColor.setFill()
        bounds.fill()
        NSColor.labelColor.withAlphaComponent(0.03).setFill()
        bounds.fill()

        NSColor.separatorColor.setFill()
        NSRect(x: bounds.maxX - 1, y: 0, width: 1, height: bounds.height).fill()

        guard let textView,
              let layoutManager = textView.layoutManager,
              let textContainer = textView.textContainer
        else {
            return
        }

        let visibleRect = scrollView?.documentVisibleRect ?? textView.visibleRect
        let textOriginY = textView.textContainerOrigin.y
        let attrs: [NSAttributedString.Key: Any] = [
            .font: numberFont,
            .foregroundColor: NSColor.tertiaryLabelColor,
        ]

        let nsString = textView.string as NSString
        let totalLength = nsString.length
        if totalLength == 0 {
            let defaultLineHeight = layoutManager.defaultLineHeight(for: textView.font ?? numberFont)
            drawLineNumber(
                1,
                lineTopY: textOriginY - visibleRect.origin.y,
                lineHeight: defaultLineHeight,
                attributes: attrs
            )
            return
        }

        let containerVisibleRect = NSRect(
            x: 0,
            y: max(visibleRect.minY - textOriginY, 0),
            width: textContainer.containerSize.width,
            height: visibleRect.height + textOriginY * 2
        )
        let glyphRange = layoutManager.glyphRange(
            forBoundingRect: containerVisibleRect,
            in: textContainer
        )
        let firstCharIndex = glyphRange.length > 0
            ? layoutManager.characterIndexForGlyph(at: glyphRange.location)
            : 0

        var lineNumber = 1
        var scanIndex = 0
        while scanIndex < firstCharIndex {
            let lineRange = nsString.lineRange(for: NSRange(location: scanIndex, length: 0))
            scanIndex = NSMaxRange(lineRange)
            lineNumber += 1
        }

        var charIndex = firstCharIndex
        let endCharIndex = glyphRange.length > 0
            ? min(
                NSMaxRange(
                    layoutManager.characterRange(
                        forGlyphRange: glyphRange,
                        actualGlyphRange: nil
                    )
                ),
                totalLength
            )
            : totalLength

        while charIndex < endCharIndex {
            let lineRange = nsString.lineRange(for: NSRange(location: charIndex, length: 0))
            let glyphIndex = layoutManager.glyphIndexForCharacter(at: lineRange.location)
            let lineRect = layoutManager.lineFragmentRect(
                forGlyphAt: glyphIndex,
                effectiveRange: nil
            )
            let lineTopY = lineRect.minY + textOriginY - visibleRect.origin.y
            drawLineNumber(
                lineNumber,
                lineTopY: lineTopY,
                lineHeight: lineRect.height,
                attributes: attrs
            )
            lineNumber += 1
            charIndex = NSMaxRange(lineRange)
        }

        // Render trailing empty line number when the file ends with a newline character.
        if totalLength > 0,
           nsString.character(at: totalLength - 1) == 10,
           charIndex >= totalLength
        {
            let extraRect = layoutManager.extraLineFragmentRect
            if extraRect.height > 0 {
                let lineTopY = extraRect.minY + textOriginY - visibleRect.origin.y
                if lineTopY < bounds.height {
                    drawLineNumber(
                        lineNumber,
                        lineTopY: lineTopY,
                        lineHeight: extraRect.height,
                        attributes: attrs
                    )
                }
            }
        }
    }

    private func drawLineNumber(
        _ number: Int,
        lineTopY: CGFloat,
        lineHeight: CGFloat,
        attributes: [NSAttributedString.Key: Any]
    ) {
        let str = "\(number)" as NSString
        let size = str.size(withAttributes: attributes)
        let y = round(lineTopY + (lineHeight - size.height) / 2.0)
        guard y + size.height >= 0, y <= bounds.height else { return }
        let drawPoint = NSPoint(x: bounds.width - size.width - 8, y: y)
        str.draw(at: drawPoint, withAttributes: attributes)
    }
}
#endif
