#if os(macOS)
import AppKit
import SharedUI
import SwiftUI

/// Native AppKit `NSTextView` `.conf` code editor with a vertical line-number ruler gutter, Surge
/// syntax highlighting, `Cmd+S` save interception, and jump-to-line navigation (`V008`).
public struct MacConfTextView: NSViewRepresentable {
    public let store: VelumStore
    public let navigation: VelumNavigationState

    public init(store: VelumStore, navigation: VelumNavigationState) {
        self.store = store
        self.navigation = navigation
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(store: store, navigation: navigation)
    }

    public func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSScrollView()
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
        textView.textContainerInset = NSSize(width: 8, height: 8)
        textView.delegate = context.coordinator
        textView.onSaveShortcut = { [weak coordinator = context.coordinator] in
            coordinator?.saveFromShortcut()
        }

        scrollView.documentView = textView

        let ruler = ConfLineNumberRulerView(scrollView: scrollView, textView: textView)
        scrollView.verticalRulerView = ruler
        scrollView.hasVerticalRuler = true
        scrollView.rulersVisible = true

        context.coordinator.textView = textView
        context.coordinator.rulerView = ruler
        context.coordinator.syncTextFromStore(store.rawProfileText)
        context.coordinator.jumpToTargetLineIfNeeded(navigation.rawEditorTargetLine)
        return scrollView
    }

    public func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.store = store
        context.coordinator.navigation = navigation
        context.coordinator.syncTextFromStore(store.rawProfileText)
        context.coordinator.jumpToTargetLineIfNeeded(navigation.rawEditorTargetLine)
    }

    @MainActor
    public final class Coordinator: NSObject, NSTextViewDelegate {
        var store: VelumStore
        var navigation: VelumNavigationState
        weak var textView: ConfEditorTextView?
        weak var rulerView: ConfLineNumberRulerView?

        private var isApplyingProgrammaticUpdate = false
        private let regularFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        private let mediumFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        private let boldFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .bold)

        init(store: VelumStore, navigation: VelumNavigationState) {
            self.store = store
            self.navigation = navigation
        }

        func saveFromShortcut() {
            let targetStore = store
            Task { @MainActor in
                _ = await targetStore.saveRawProfile()
            }
        }

        func syncTextFromStore(_ text: String) {
            guard let textView, textView.string != text else { return }
            let savedRanges = textView.selectedRanges
            isApplyingProgrammaticUpdate = true
            textView.string = text
            applySyntaxHighlighting(to: textView)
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
            rulerView?.needsDisplay = true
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
            rulerView?.needsDisplay = true

            // Clear the one-shot target line asynchronously so SwiftUI layout never mutates state
            // synchronously inside `updateNSView`.
            let nav = navigation
            Task { @MainActor in
                if nav.rawEditorTargetLine == targetLine {
                    nav.rawEditorTargetLine = nil
                }
            }
        }

        public func textDidChange(_ notification: Notification) {
            guard !isApplyingProgrammaticUpdate, let textView else { return }
            let updatedText = textView.string
            isApplyingProgrammaticUpdate = true
            applySyntaxHighlighting(to: textView)
            isApplyingProgrammaticUpdate = false
            rulerView?.needsDisplay = true
            store.updateRawProfileDraft(updatedText)
        }

        /// Applies Surge `.conf` syntax attributes directly to `NSTextStorage` without altering
        /// characters or resetting `selectedRanges` (`V008`).
        private func applySyntaxHighlighting(to textView: NSTextView) {
            guard let storage = textView.textStorage else { return }
            let nsString = storage.string as NSString
            let fullRange = NSRange(location: 0, length: nsString.length)
            guard fullRange.length > 0 else { return }

            storage.beginEditing()
            storage.setAttributes(
                [
                    .font: regularFont,
                    .foregroundColor: NSColor.labelColor,
                ],
                range: fullRange
            )

            var cursor = 0
            while cursor < fullRange.length {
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

/// Lightweight vertical `NSRulerView` gutter rendering 1-based monospaced line numbers aligned to
/// visible glyph lines in `ConfEditorTextView` (`V008`).
@MainActor
public final class ConfLineNumberRulerView: NSRulerView {
    private weak var textView: NSTextView?
    private let numberFont = NSFont.monospacedDigitSystemFont(ofSize: 10.5, weight: .regular)

    init(scrollView: NSScrollView, textView: NSTextView) {
        self.textView = textView
        super.init(scrollView: scrollView, orientation: .verticalRuler)
        self.clientView = textView
        self.ruleThickness = 38
        scrollView.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleContentBoundsDidChange(_:)),
            name: NSView.boundsDidChangeNotification,
            object: scrollView.contentView
        )
    }

    @available(*, unavailable)
    required init(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    @objc private func handleContentBoundsDidChange(_ notification: Notification) {
        needsDisplay = true
    }

    public override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let textView,
              let layoutManager = textView.layoutManager,
              let textContainer = textView.textContainer
        else {
            return
        }

        NSColor.controlBackgroundColor.withAlphaComponent(0.55).setFill()
        rect.fill()

        NSColor.separatorColor.setFill()
        NSRect(x: bounds.maxX - 1, y: rect.minY, width: 1, height: rect.height).fill()

        let visibleRect = scrollView?.documentVisibleRect ?? textView.visibleRect
        let textInsetY = textView.textContainerInset.height
        let glyphRange = layoutManager.glyphRange(
            forBoundingRect: visibleRect,
            in: textContainer
        )
        let nsString = textView.string as NSString
        let totalLength = nsString.length

        let attrs: [NSAttributedString.Key: Any] = [
            .font: numberFont,
            .foregroundColor: NSColor.tertiaryLabelColor,
        ]

        if totalLength == 0 {
            drawLineNumber(1, y: textInsetY - visibleRect.origin.y + 1, attributes: attrs)
            return
        }

        let firstCharIndex = layoutManager.characterIndexForGlyph(at: glyphRange.location)
        var lineNumber = 1
        var scanIndex = 0
        while scanIndex < firstCharIndex {
            let lineRange = nsString.lineRange(for: NSRange(location: scanIndex, length: 0))
            scanIndex = NSMaxRange(lineRange)
            lineNumber += 1
        }

        var charIndex = firstCharIndex
        let endCharIndex = min(
            NSMaxRange(layoutManager.characterRange(forGlyphRange: glyphRange, actualGlyphRange: nil)),
            totalLength
        )

        while charIndex < endCharIndex {
            let lineRange = nsString.lineRange(for: NSRange(location: charIndex, length: 0))
            let glyphIndex = layoutManager.glyphIndexForCharacter(at: lineRange.location)
            let lineRect = layoutManager.lineFragmentRect(
                forGlyphAt: glyphIndex,
                effectiveRange: nil
            )
            let yPos = lineRect.minY + textInsetY - visibleRect.origin.y
            drawLineNumber(lineNumber, y: yPos, attributes: attrs)
            lineNumber += 1
            charIndex = NSMaxRange(lineRange)
        }
    }

    private func drawLineNumber(
        _ number: Int,
        y: CGFloat,
        attributes: [NSAttributedString.Key: Any]
    ) {
        let str = "\(number)" as NSString
        let size = str.size(withAttributes: attributes)
        let drawPoint = NSPoint(x: ruleThickness - size.width - 7, y: y + 1)
        str.draw(at: drawPoint, withAttributes: attributes)
    }
}
#endif
