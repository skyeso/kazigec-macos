import Cocoa
import UniformTypeIdentifiers

// MARK: - Models

enum RemnantCategory: String {
    case appBundle = "Uygulama"
    case library = "Kütüphane"
    case service = "Servis / Arka Plan"
    case receipt = "Kurulum Kaydı"
    case systemRecord = "Sistem Kaydı"

    var badgeColor: NSColor {
        switch self {
        case .appBundle: return .systemRed
        case .library: return .systemBlue
        case .service: return .systemOrange
        case .receipt: return .systemPurple
        case .systemRecord: return .systemTeal
        }
    }

    var sortOrder: Int {
        switch self {
        case .appBundle: return 0
        case .service: return 1
        case .library: return 2
        case .receipt: return 3
        case .systemRecord: return 4
        }
    }
}

enum SystemAction {
    case resetTCC(String)
    case deleteDefaults(String)
}

struct RemnantItem {
    let category: RemnantCategory
    let displayPath: String
    let filePath: String?
    let systemAction: SystemAction?
    let sizeBytes: Int64
    let requiresRootHint: Bool
    var isSelected: Bool
}

struct AppMetadata {
    let appURL: URL
    let bundleID: String
    let bundleName: String
    let displayName: String
    let privilegedHelpers: [String]

    var title: String {
        if !displayName.isEmpty { return displayName }
        if !bundleName.isEmpty { return bundleName }
        return appURL.deletingPathExtension().lastPathComponent
    }
}

// MARK: - Deep Scanner (5 Layers)

enum DeepScanner {
    private static let genericTokens: Set<String> = [
        "app", "mac", "macos", "osx", "the", "pro", "lite", "free",
        "helper", "agent", "daemon", "service", "updater", "installer",
        "uninstaller", "launcher", "client", "desktop", "application", "main"
    ]

    static func hasFullDiskAccess() -> Bool {
        let fm = FileManager.default
        let userTCC = (NSHomeDirectory() as NSString).appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db")
        if fm.fileExists(atPath: userTCC) {
            return fm.isReadableFile(atPath: userTCC)
        }
        return fm.isReadableFile(atPath: "/Library/Application Support/com.apple.TCC/TCC.db")
    }

    enum ScanError: LocalizedError {
        case notAnApp
        case protectedSystemApp
        case missingInfoPlist

        var errorDescription: String? {
            switch self {
            case .notAnApp:
                return "Lütfen geçerli bir macOS uygulama paketi (.app) seçin."
            case .protectedSystemApp:
                return "Güvenlik nedeniyle macOS sistem uygulamaları (/System) kaldırılamaz."
            case .missingInfoPlist:
                return "Seçilen uygulamanın Info.plist dosyası okunamadı."
            }
        }
    }

    static func readMetadata(for appURL: URL) throws -> AppMetadata {
        guard appURL.pathExtension.lowercased() == "app" else {
            throw ScanError.notAnApp
        }
        let rawPath = appURL.path
        let resolvedPath = appURL.resolvingSymlinksInPath().path
        if rawPath.hasPrefix("/System/") || resolvedPath.hasPrefix("/System/") {
            throw ScanError.protectedSystemApp
        }

        let plistURL = appURL.appendingPathComponent("Contents/Info.plist")
        guard let dict = NSDictionary(contentsOf: plistURL) as? [String: Any] else {
            throw ScanError.missingInfoPlist
        }

        let bundleID = (dict["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if bundleID.lowercased().hasPrefix("com.apple.") && (rawPath.hasPrefix("/System") || resolvedPath.hasPrefix("/System")) {
            throw ScanError.protectedSystemApp
        }

        let bundleName = (dict["CFBundleName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let displayName = (dict["CFBundleDisplayName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let smDict = dict["SMPrivilegedExecutables"] as? [String: Any]
        let helpers = smDict.map { Array($0.keys) } ?? []

        return AppMetadata(
            appURL: appURL,
            bundleID: bundleID,
            bundleName: bundleName,
            displayName: displayName,
            privilegedHelpers: helpers
        )
    }

    static func scan(metadata: AppMetadata) -> [RemnantItem] {
        let fm = FileManager.default
        let home = NSHomeDirectory()
        var seenCanonical = Set<String>()
        var results: [RemnantItem] = []

        let lowerID = metadata.bundleID.lowercased()
        let hasValidBundleID = lowerID.count >= 3
        let helperIDs = Set(metadata.privilegedHelpers.map { $0.lowercased() }.filter { $0.count >= 3 })

        // Valid name tokens (strictly >= 3 chars and non-generic)
        let rawNames = [
            metadata.bundleName,
            metadata.displayName,
            metadata.appURL.deletingPathExtension().lastPathComponent
        ]
        var exactNames = Set<String>()
        var compactNames = Set<String>()
        for raw in rawNames {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard trimmed.count >= 3, !genericTokens.contains(trimmed) else { continue }
            exactNames.insert(trimmed)
            let compact = trimmed.replacingOccurrences(of: " ", with: "")
            if compact.count >= 4 && !genericTokens.contains(compact) {
                compactNames.insert(compact)
            }
        }

        func stripKnownExtensions(_ name: String) -> String {
            let suffixes = [
                ".savedstate", ".binarycookies", ".prefpane", ".app",
                ".plist", ".bom", ".cache", ".cookies", ".log", ".crash"
            ]
            var current = name
            for s in suffixes where current.hasSuffix(s) && current.count > s.count {
                current.removeLast(s.count)
            }
            return current
        }

        func matchesName(_ itemName: String) -> Bool {
            let lower = itemName.lowercased()
            if helperIDs.contains(lower) || helperIDs.contains(stripKnownExtensions(lower)) {
                return true
            }
            if hasValidBundleID {
                if lower == lowerID
                    || lower.hasPrefix(lowerID + ".")
                    || lower.hasPrefix(lowerID + "-")
                    || lower.hasPrefix(lowerID + "_")
                    || lower.hasPrefix(lowerID + " ")
                    || lower.hasSuffix("." + lowerID)
                    || lower.contains("." + lowerID + ".") {
                    return true
                }
            }
            let base = stripKnownExtensions(lower)
            for name in exactNames {
                if base == name { return true }
                if name.count >= 4 {
                    if base.hasPrefix(name + " ")
                        || base.hasPrefix(name + ".")
                        || base.hasPrefix(name + "-")
                        || base.hasPrefix(name + "_") {
                        return true
                    }
                }
            }
            for compact in compactNames {
                if base == compact { return true }
            }
            return false
        }

        func canonicalKey(for path: String) -> String {
            let url = URL(fileURLWithPath: path)
            let parent = url.deletingLastPathComponent().resolvingSymlinksInPath()
            return parent.appendingPathComponent(url.lastPathComponent).path
        }

        func addFileItem(path: String, category: RemnantCategory) {
            let key = canonicalKey(for: path)
            guard !seenCanonical.contains(key) else { return }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: path, isDirectory: &isDir) || (try? fm.attributesOfItem(atPath: path)) != nil else {
                return
            }
            seenCanonical.insert(key)
            let size = calculateSize(atPath: path)
            let needsRoot = !path.hasPrefix(home + "/") && !fm.isDeletableFile(atPath: path)
                || path.hasPrefix("/Library/")
                || path.hasPrefix("/var/db/receipts/")
                || path.hasPrefix("/private/var/db/receipts/")
            results.append(RemnantItem(
                category: category,
                displayPath: path,
                filePath: path,
                systemAction: nil,
                sizeBytes: size,
                requiresRootHint: needsRoot,
                isSelected: true
            ))
        }

        func scanDirectory(_ dirPath: String, category: RemnantCategory, inspectLaunchPlist: Bool = false) {
            guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { return }
            let appResolvedPath = metadata.appURL.resolvingSymlinksInPath().path.lowercased()
            let appRawPath = metadata.appURL.path.lowercased()

            for entry in entries where entry != ".DS_Store" {
                let fullPath = (dirPath as NSString).appendingPathComponent(entry)
                if matchesName(entry) {
                    addFileItem(path: fullPath, category: category)
                    continue
                }
                if inspectLaunchPlist && entry.lowercased().hasSuffix(".plist") {
                    if plistReferencesApp(atPath: fullPath, lowerID: hasValidBundleID ? lowerID : nil, helperIDs: helperIDs, appRawPath: appRawPath, appResolvedPath: appResolvedPath) {
                        addFileItem(path: fullPath, category: category)
                    }
                }
            }
        }

        // LAYER 1: App Bundle
        addFileItem(path: metadata.appURL.path, category: .appBundle)

        // LAYER 2: User & System Libraries + /private/var/folders
        let librarySubfolders = [
            "Application Support",
            "Caches",
            "Preferences",
            "Preferences/ByHost",
            "Containers",
            "Group Containers",
            "HTTPStorages",
            "Saved Application State",
            "Logs",
            "WebKit",
            "Cookies",
            "Application Scripts",
            "PreferencePanes"
        ]
        for root in [home + "/Library", "/Library"] {
            for sub in librarySubfolders {
                scanDirectory((root as NSString).appendingPathComponent(sub), category: .library)
            }
        }
        scanVarFolders(matchesName: matchesName, addFileItem: { addFileItem(path: $0, category: .library) })

        // LAYER 3: Background Services & Privileged Helpers
        let launchDirs = [
            (home + "/Library/LaunchAgents", true),
            ("/Library/LaunchAgents", true),
            ("/Library/LaunchDaemons", true),
            ("/Library/PrivilegedHelperTools", false)
        ]
        for (dir, isPlistDir) in launchDirs {
            scanDirectory(dir, category: .service, inspectLaunchPlist: isPlistDir)
        }

        // LAYER 4: Installation Receipts (/var/db/receipts)
        if let receiptEntries = try? fm.contentsOfDirectory(atPath: "/var/db/receipts") {
            for entry in receiptEntries {
                let lower = entry.lowercased()
                guard lower.hasSuffix(".bom") || lower.hasSuffix(".plist") else { continue }
                if matchesName(entry) {
                    addFileItem(path: "/var/db/receipts/" + entry, category: .receipt)
                }
            }
        }

        // Sort filesystem remnants cleanly before appending Layer 5
        results.sort {
            if $0.category.sortOrder != $1.category.sortOrder {
                return $0.category.sortOrder < $1.category.sortOrder
            }
            return $0.displayPath.localizedStandardCompare($1.displayPath) == .orderedAscending
        }

        // LAYER 5: System Records (TCC & cfprefsd)
        if hasValidBundleID {
            results.append(RemnantItem(
                category: .systemRecord,
                displayPath: "Gizlilik & Güvenlik (TCC) İzinlerini Sıfırla (tccutil reset All \(metadata.bundleID))",
                filePath: nil,
                systemAction: .resetTCC(metadata.bundleID),
                sizeBytes: 0,
                requiresRootHint: false,
                isSelected: true
            ))
            results.append(RemnantItem(
                category: .systemRecord,
                displayPath: "Ayar Önbelleğini (cfprefsd) Temizle (defaults delete \(metadata.bundleID))",
                filePath: nil,
                systemAction: .deleteDefaults(metadata.bundleID),
                sizeBytes: 0,
                requiresRootHint: false,
                isSelected: true
            ))
        }

        return results
    }

    private static func plistReferencesApp(
        atPath plistPath: String,
        lowerID: String?,
        helperIDs: Set<String>,
        appRawPath: String,
        appResolvedPath: String
    ) -> Bool {
        guard let dict = NSDictionary(contentsOfFile: plistPath) as? [String: Any] else { return false }
        if let label = (dict["Label"] as? String)?.lowercased() {
            if let id = lowerID, (label == id || label.hasPrefix(id + ".")) { return true }
            if helperIDs.contains(label) { return true }
        }
        if let assoc = dict["AssociatedBundleIdentifiers"] {
            let ids: [String]
            if let single = assoc as? String { ids = [single] }
            else if let arr = assoc as? [String] { ids = arr }
            else { ids = [] }
            if let id = lowerID, ids.contains(where: { $0.lowercased() == id }) { return true }
        }
        var args: [String] = []
        if let prog = dict["Program"] as? String { args.append(prog) }
        if let progArgs = dict["ProgramArguments"] as? [String] { args.append(contentsOf: progArgs) }
        for arg in args {
            let l = arg.lowercased()
            if l.contains(appRawPath) || l.contains(appResolvedPath) { return true }
            for helper in helperIDs where l.hasSuffix("/" + helper) { return true }
        }
        return false
    }

    private static func scanVarFolders(matchesName: (String) -> Bool, addFileItem: (String) -> Void) {
        let fm = FileManager.default
        let base = "/private/var/folders"
        guard let buckets = try? fm.contentsOfDirectory(atPath: base) else { return }
        for b in buckets where !b.hasPrefix(".") {
            let bPath = (base as NSString).appendingPathComponent(b)
            guard let hashes = try? fm.contentsOfDirectory(atPath: bPath) else { continue }
            for h in hashes where !h.hasPrefix(".") {
                let hPath = (bPath as NSString).appendingPathComponent(h)
                for sub in ["C", "T", "0"] {
                    let targetDir = (hPath as NSString).appendingPathComponent(sub)
                    guard let items = try? fm.contentsOfDirectory(atPath: targetDir) else { continue }
                    for item in items where item != ".DS_Store" {
                        if matchesName(item) {
                            addFileItem((targetDir as NSString).appendingPathComponent(item))
                        }
                    }
                }
            }
        }
    }

    static func calculateSize(atPath path: String) -> Int64 {
        let fm = FileManager.default
        let url = URL(fileURLWithPath: path)
        let keys: [URLResourceKey] = [.isRegularFileKey, .isSymbolicLinkKey, .totalFileAllocatedSizeKey, .fileAllocatedSizeKey, .fileSizeKey]

        if let vals = try? url.resourceValues(forKeys: Set(keys)) {
            if vals.isSymbolicLink == true { return 0 }
            if vals.isRegularFile == true {
                return Int64(vals.totalFileAllocatedSize ?? vals.fileAllocatedSize ?? vals.fileSize ?? 0)
            }
        }

        guard let enumerator = fm.enumerator(at: url, includingPropertiesForKeys: keys, options: [], errorHandler: { _, _ in true }) else {
            return 0
        }

        var total: Int64 = 0
        for case let fileURL as URL in enumerator {
            guard let vals = try? fileURL.resourceValues(forKeys: Set(keys)),
                  vals.isSymbolicLink != true,
                  vals.isRegularFile == true else { continue }
            total += Int64(vals.totalFileAllocatedSize ?? vals.fileAllocatedSize ?? vals.fileSize ?? 0)
        }
        return total
    }
}

// MARK: - Complete Removal Engine

enum RemovalEngine {
    struct Result {
        let deletedCount: Int
        let freedBytes: Int64
        let errors: [String]
    }

    private static let forbiddenExactPaths: Set<String> = [
        "", "/", "/Applications", "/Library", "/System", "/Users", "/var", "/private", "/private/var",
        NSHomeDirectory(), (NSHomeDirectory() as NSString).appendingPathComponent("Library")
    ]

    private static func isSafeToDelete(_ path: String) -> Bool {
        let trimmed = (path as NSString).standardizingPath
        if forbiddenExactPaths.contains(trimmed) { return false }
        if trimmed.hasPrefix("/System/") { return false }
        let comps = trimmed.split(separator: "/")
        return comps.count >= 2
    }

    private static func shellQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    @discardableResult
    private static func runProcess(_ launchPath: String, _ arguments: [String]) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: launchPath)
        proc.arguments = arguments
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return (proc.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    static func execute(metadata: AppMetadata, items: [RemnantItem]) -> Result {
        let selected = items.filter { $0.isSelected }
        guard !selected.isEmpty else { return Result(deletedCount: 0, freedBytes: 0, errors: []) }

        let fm = FileManager.default
        let home = NSHomeDirectory()
        let uid = getuid()
        var deletedCount = 0
        var freedBytes: Int64 = 0
        var errors: [String] = []

        // 1. Terminate running target application
        terminateRunningApp(metadata: metadata)

        var rootShellParts: [String] = []
        var rootQueuedFiles: [(path: String, size: Int64)] = []

        // 2. Stop selected LaunchAgents / LaunchDaemons
        for item in selected where item.category == .service {
            guard let path = item.filePath, path.lowercased().hasSuffix(".plist") else { continue }
            if path.hasPrefix(home + "/") {
                _ = runProcess("/bin/launchctl", ["bootout", "gui/\(uid)", path])
            } else if path.hasPrefix("/Library/LaunchAgents/") {
                _ = runProcess("/bin/launchctl", ["bootout", "gui/\(uid)", path])
                rootShellParts.append("/bin/launchctl bootout system \(shellQuote(path)) 2>/dev/null || true")
            } else if path.hasPrefix("/Library/LaunchDaemons/") {
                rootShellParts.append("/bin/launchctl bootout system \(shellQuote(path)) 2>/dev/null || true")
            }
        }

        // 3. Delete user-writable files directly, queue root files
        for item in selected {
            guard let path = item.filePath else { continue }
            guard isSafeToDelete(path) else {
                errors.append("Güvenlik engeli: \(path)")
                continue
            }

            if item.requiresRootHint {
                rootQueuedFiles.append((path, item.sizeBytes))
                continue
            }

            do {
                try fm.removeItem(atPath: path)
                deletedCount += 1
                freedBytes += item.sizeBytes
            } catch {
                rootQueuedFiles.append((path, item.sizeBytes))
            }
        }

        // 4. Single elevated root command via osascript (Touch ID / Password once)
        if !rootQueuedFiles.isEmpty {
            let quotedPaths = rootQueuedFiles.map { shellQuote($0.path) }.joined(separator: " ")
            rootShellParts.append("/bin/rm -rf -- \(quotedPaths)")
        }

        if !rootShellParts.isEmpty {
            let fullShellCmd = rootShellParts.joined(separator: " ; ")
            let escapedForAppleScript = fullShellCmd
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let script = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"
            let (status, output) = runProcess("/usr/bin/osascript", ["-e", script])

            for entry in rootQueuedFiles {
                if !fm.fileExists(atPath: entry.path) && (try? fm.attributesOfItem(atPath: entry.path)) == nil {
                    deletedCount += 1
                    freedBytes += entry.size
                }
            }
            if status != 0 && rootQueuedFiles.contains(where: { fm.fileExists(atPath: $0.path) }) {
                let cleanErr = output.trimmingCharacters(in: .whitespacesAndNewlines)
                errors.append(cleanErr.isEmpty ? "Yönetici yetkisi verilmedi, sistem dosyaları atlandı." : cleanErr)
            }
        }

        // 5. System Records (tccutil & defaults)
        for item in selected {
            guard let action = item.systemAction else { continue }
            switch action {
            case .resetTCC(let bid):
                let (code, _) = runProcess("/usr/bin/tccutil", ["reset", "All", bid])
                if code == 0 { deletedCount += 1 }
            case .deleteDefaults(let bid):
                _ = runProcess("/usr/bin/defaults", ["delete", bid])
                CFPreferencesAppSynchronize(bid as CFString)
                deletedCount += 1
            }
        }

        return Result(deletedCount: deletedCount, freedBytes: freedBytes, errors: errors)
    }

    private static func terminateRunningApp(metadata: AppMetadata) {
        var targets: [NSRunningApplication] = []
        if !metadata.bundleID.isEmpty {
            targets.append(contentsOf: NSRunningApplication.runningApplications(withBundleIdentifier: metadata.bundleID))
        }
        let targetAppResolved = metadata.appURL.resolvingSymlinksInPath().path
        for app in NSWorkspace.shared.runningApplications {
            if let bURL = app.bundleURL, bURL.resolvingSymlinksInPath().path == targetAppResolved {
                if !targets.contains(where: { $0.processIdentifier == app.processIdentifier }) {
                    targets.append(app)
                }
            } else if let eURL = app.executableURL, eURL.resolvingSymlinksInPath().path.hasPrefix(targetAppResolved + "/") {
                if !targets.contains(where: { $0.processIdentifier == app.processIdentifier }) {
                    targets.append(app)
                }
            }
        }

        guard !targets.isEmpty else { return }
        for app in targets where !app.isTerminated {
            app.terminate()
        }
        for _ in 0..<10 {
            if targets.allSatisfy({ $0.isTerminated }) { break }
            usleep(100_000)
        }
        for app in targets where !app.isTerminated {
            app.forceTerminate()
        }
        usleep(100_000)
    }
}

// MARK: - Drag & Drop Zone View

final class DropZoneView: NSView {
    var onAppDropped: ((URL) -> Void)?
    var onChooseClicked: (() -> Void)?

    private var isHighlighted = false {
        didSet { needsDisplay = true }
    }

    private let iconView = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "Uygulamayı (.app) buraya sürükleyip bırakın")
    private let subtitleLabel = NSTextField(labelWithString: "Tüm kalıntılar, arka plan servisleri ve gizlilik izinleri taranır")
    private let chooseButton = NSButton(title: "Uygulama Seç…", target: nil, action: nil)

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setup()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func setup() {
        registerForDraggedTypes([.fileURL])
        wantsLayer = true

        iconView.translatesAutoresizingMaskIntoConstraints = false
        if let img = NSImage(systemSymbolName: "trash.slash", accessibilityDescription: nil) {
            iconView.image = img
            iconView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 24, weight: .medium)
        }
        iconView.contentTintColor = .secondaryLabelColor

        titleLabel.font = .systemFont(ofSize: 14, weight: .semibold)
        titleLabel.textColor = .labelColor
        titleLabel.lineBreakMode = .byTruncatingMiddle

        subtitleLabel.font = .systemFont(ofSize: 12)
        subtitleLabel.textColor = .secondaryLabelColor
        subtitleLabel.lineBreakMode = .byTruncatingTail

        let textStack = NSStackView(views: [titleLabel, subtitleLabel])
        textStack.orientation = .vertical
        textStack.alignment = .leading
        textStack.spacing = 2

        chooseButton.bezelStyle = .rounded
        chooseButton.controlSize = .regular
        chooseButton.target = self
        chooseButton.action = #selector(chooseTapped)

        let hStack = NSStackView(views: [iconView, textStack, NSView(), chooseButton])
        hStack.orientation = .horizontal
        hStack.alignment = .centerY
        hStack.spacing = 12
        hStack.translatesAutoresizingMaskIntoConstraints = false

        addSubview(hStack)
        NSLayoutConstraint.activate([
            iconView.widthAnchor.constraint(equalToConstant: 36),
            iconView.heightAnchor.constraint(equalToConstant: 36),
            hStack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 18),
            hStack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -18),
            hStack.centerYAnchor.constraint(equalTo: centerYAnchor)
        ])
    }

    func updateSelectedApp(_ metadata: AppMetadata?) {
        if let meta = metadata {
            iconView.image = NSWorkspace.shared.icon(forFile: meta.appURL.path)
            iconView.symbolConfiguration = nil
            titleLabel.stringValue = "\(meta.title)  (\(meta.bundleID.isEmpty ? "Bundle ID Yok" : meta.bundleID))"
            subtitleLabel.stringValue = meta.appURL.path
        } else {
            iconView.image = NSImage(systemSymbolName: "arrow.down.app", accessibilityDescription: nil)
            iconView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 26, weight: .medium)
            iconView.contentTintColor = .controlAccentColor
            titleLabel.stringValue = "Uygulamayı (.app) buraya sürükleyip bırakın"
            subtitleLabel.stringValue = "Tüm kalıntılar, arka plan servisleri ve gizlilik izinleri derinlemesine taranır"
        }
    }

    func setEnabled(_ enabled: Bool) {
        chooseButton.isEnabled = enabled
    }

    @objc private func chooseTapped() {
        onChooseClicked?()
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        let inset = bounds.insetBy(dx: 1.5, dy: 1.5)
        let path = NSBezierPath(roundedRect: inset, xRadius: 10, yRadius: 10)

        let fill = isHighlighted
            ? NSColor.controlAccentColor.withAlphaComponent(0.12)
            : NSColor.controlBackgroundColor.withAlphaComponent(0.55)
        fill.setFill()
        path.fill()

        let stroke = isHighlighted ? NSColor.controlAccentColor : NSColor.separatorColor
        stroke.setStroke()
        path.lineWidth = isHighlighted ? 2.0 : 1.2
        let pattern: [CGFloat] = [6, 4]
        path.setLineDash(pattern, count: pattern.count, phase: 0)
        path.stroke()
    }

    private func extractAppURL(from info: NSDraggingInfo) -> URL? {
        guard let urls = info.draggingPasteboard.readObjects(
            forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]
        ) as? [URL] else { return nil }
        return urls.first(where: { $0.pathExtension.lowercased() == "app" })
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard extractAppURL(from: sender) != nil else { return [] }
        isHighlighted = true
        return .copy
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        isHighlighted = false
    }

    override func draggingEnded(_ sender: NSDraggingInfo) {
        isHighlighted = false
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        isHighlighted = false
        guard let appURL = extractAppURL(from: sender) else { return false }
        onAppDropped?(appURL)
        return true
    }
}

// MARK: - Main Window Controller & App Delegate

final class AppDelegate: NSObject, NSApplicationDelegate, NSTableViewDataSource, NSTableViewDelegate {
    private var window: NSWindow!
    private let fdaBanner = NSView()
    private let dropZone = DropZoneView()
    private let tableView = NSTableView()
    private let toggleAllCheckbox = NSButton(checkboxWithTitle: "Tümünü Seç", target: nil, action: nil)
    private let countLabel = NSTextField(labelWithString: "Henüz uygulama seçilmedi")
    private let totalSizeLabel = NSTextField(labelWithString: "Seçili Boyut: 0 KB")
    private let cleanButton = NSButton(title: "Temizle (Kökten Kazı)", target: nil, action: nil)
    private let spinner = NSProgressIndicator()

    private let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .file
        return f
    }()

    private var currentMetadata: AppMetadata?
    private var items: [RemnantItem] = []
    private var isBusy = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupWindow()
        refreshFDABanner()
        dropZone.updateSelectedApp(nil)
        updateFooter()
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        refreshFDABanner()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    // MARK: UI Construction

    private func setupMainMenu() {
        let mainMenu = NSMenu()
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)

        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Kazıgeç Hakkında", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Uygulama Seç…", action: #selector(openAppPicker), keyEquivalent: "o")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Kazıgeç'ten Çık", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Düzen")
        editMenu.addItem(withTitle: "Kopyala", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Tümünü Seç", action: #selector(NSResponder.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        NSApp.mainMenu = mainMenu
    }

    private func setupWindow() {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 820, height: 560),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Kazıgeç v0.1"
        window.minSize = NSSize(width: 680, height: 440)
        window.center()

        let contentView = NSView()
        window.contentView = contentView

        // 1. FDA Warning Bar
        fdaBanner.wantsLayer = true
        fdaBanner.layer?.backgroundColor = NSColor.systemOrange.withAlphaComponent(0.16).cgColor
        fdaBanner.layer?.cornerRadius = 7
        fdaBanner.layer?.borderWidth = 1
        fdaBanner.layer?.borderColor = NSColor.systemOrange.withAlphaComponent(0.4).cgColor

        let warnIcon = NSImageView()
        warnIcon.image = NSImage(systemSymbolName: "exclamationmark.shield.fill", accessibilityDescription: nil)
        warnIcon.contentTintColor = .systemOrange

        let warnLabel = NSTextField(labelWithString: "Tam Disk Erişimi kapalı. Tüm sistem ve Safari/TCC/Container kalıntılarını taramak için izin verin.")
        warnLabel.font = .systemFont(ofSize: 12, weight: .medium)
        warnLabel.textColor = .labelColor
        warnLabel.lineBreakMode = .byTruncatingTail

        let grantButton = NSButton(title: "İzin Ver", target: self, action: #selector(openFullDiskAccessSettings))
        grantButton.bezelStyle = .rounded
        grantButton.controlSize = .small

        let bannerStack = NSStackView(views: [warnIcon, warnLabel, NSView(), grantButton])
        bannerStack.orientation = .horizontal
        bannerStack.alignment = .centerY
        bannerStack.spacing = 8
        bannerStack.translatesAutoresizingMaskIntoConstraints = false
        fdaBanner.addSubview(bannerStack)

        NSLayoutConstraint.activate([
            fdaBanner.heightAnchor.constraint(equalToConstant: 34),
            bannerStack.leadingAnchor.constraint(equalTo: fdaBanner.leadingAnchor, constant: 12),
            bannerStack.trailingAnchor.constraint(equalTo: fdaBanner.trailingAnchor, constant: -10),
            bannerStack.centerYAnchor.constraint(equalTo: fdaBanner.centerYAnchor)
        ])

        // 2. Drop Zone
        dropZone.translatesAutoresizingMaskIntoConstraints = false
        dropZone.heightAnchor.constraint(equalToConstant: 78).isActive = true
        dropZone.onChooseClicked = { [weak self] in self?.openAppPicker() }
        dropZone.onAppDropped = { [weak self] url in self?.startScan(for: url) }

        // 3. Toolbar Row (Select All + Item count + Spinner)
        toggleAllCheckbox.target = self
        toggleAllCheckbox.action = #selector(toggleAllChanged)
        toggleAllCheckbox.font = .systemFont(ofSize: 12, weight: .medium)
        toggleAllCheckbox.isEnabled = false

        countLabel.font = .systemFont(ofSize: 12)
        countLabel.textColor = .secondaryLabelColor

        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false

        let listHeaderStack = NSStackView(views: [toggleAllCheckbox, spinner, NSView(), countLabel])
        listHeaderStack.orientation = .horizontal
        listHeaderStack.alignment = .centerY
        listHeaderStack.spacing = 10

        // 4. Table View inside ScrollView
        let colCheck = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("check"))
        colCheck.title = ""
        colCheck.width = 28
        colCheck.minWidth = 28
        colCheck.maxWidth = 28

        let colCat = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("category"))
        colCat.title = "Kategori"
        colCat.width = 135
        colCat.minWidth = 115
        colCat.maxWidth = 165

        let colPath = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("path"))
        colPath.title = "Dosya Yolu / İşlem"
        colPath.width = 490
        colPath.minWidth = 260
        colPath.resizingMask = .autoresizingMask

        let colSize = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("size"))
        colSize.title = "Boyut"
        colSize.width = 95
        colSize.minWidth = 80
        colSize.maxWidth = 120

        tableView.addTableColumn(colCheck)
        tableView.addTableColumn(colCat)
        tableView.addTableColumn(colPath)
        tableView.addTableColumn(colSize)
        tableView.rowHeight = 28
        tableView.usesAlternatingRowBackgroundColors = true
        tableView.columnAutoresizingStyle = .sequentialColumnAutoresizingStyle
        tableView.style = .inset
        tableView.dataSource = self
        tableView.delegate = self
        tableView.target = self
        tableView.doubleAction = #selector(tableDoubleClicked)

        let scrollView = NSScrollView()
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.borderType = .bezelBorder

        // 5. Footer (Total Size + Clean Button)
        totalSizeLabel.font = .monospacedDigitSystemFont(ofSize: 13, weight: .semibold)
        totalSizeLabel.textColor = .labelColor

        cleanButton.bezelStyle = .rounded
        cleanButton.controlSize = .large
        cleanButton.hasDestructiveAction = true
        cleanButton.keyEquivalent = "\r"
        cleanButton.target = self
        cleanButton.action = #selector(cleanTapped)
        cleanButton.isEnabled = false

        let footerStack = NSStackView(views: [totalSizeLabel, NSView(), cleanButton])
        footerStack.orientation = .horizontal
        footerStack.alignment = .centerY
        footerStack.spacing = 12

        // Root vertical stack
        let mainStack = NSStackView(views: [fdaBanner, dropZone, listHeaderStack, scrollView, footerStack])
        mainStack.orientation = .vertical
        mainStack.alignment = .leading
        mainStack.spacing = 12
        mainStack.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(mainStack)

        NSLayoutConstraint.activate([
            mainStack.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 14),
            mainStack.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            mainStack.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            mainStack.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -14),

            fdaBanner.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
            dropZone.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
            listHeaderStack.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
            scrollView.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
            footerStack.widthAnchor.constraint(equalTo: mainStack.widthAnchor)
        ])

        window.makeKeyAndOrderFront(nil)
    }

    private func refreshFDABanner() {
        fdaBanner.isHidden = DeepScanner.hasFullDiskAccess()
    }

    // MARK: Actions

    @objc private func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func openAppPicker() {
        guard !isBusy else { return }
        let panel = NSOpenPanel()
        panel.title = "Kaldırılacak Uygulamayı Seçin"
        panel.prompt = "Tara"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)

        panel.beginSheetModal(for: window) { [weak self] response in
            guard response == .OK, let url = panel.url else { return }
            self?.startScan(for: url)
        }
    }

    private func startScan(for appURL: URL) {
        guard !isBusy else { return }
        do {
            let metadata = try DeepScanner.readMetadata(for: appURL)
            currentMetadata = metadata
            dropZone.updateSelectedApp(metadata)
            setBusy(true, statusText: "\"\(metadata.title)\" kalıntıları taranıyor…")
            items.removeAll()
            tableView.reloadData()
            updateFooter()

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let found = DeepScanner.scan(metadata: metadata)
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    self.items = found
                    self.setBusy(false, statusText: "\(found.count) öğe bulundu")
                    self.tableView.reloadData()
                    self.updateFooter()
                }
            }
        } catch {
            showAlert(style: .warning, title: "Uygulama Taranamadı", message: error.localizedDescription)
        }
    }

    @objc private func toggleAllChanged() {
        let shouldSelect = (toggleAllCheckbox.state == .on)
        for i in items.indices {
            items[i].isSelected = shouldSelect
        }
        tableView.reloadData()
        updateFooter()
    }

    @objc private func rowCheckboxToggled(_ sender: NSButton) {
        let row = sender.tag
        guard items.indices.contains(row) else { return }
        items[row].isSelected = (sender.state == .on)
        updateFooter()
    }

    @objc private func tableDoubleClicked() {
        let row = tableView.clickedRow
        guard items.indices.contains(row), let path = items[row].filePath else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    @objc private func cleanTapped() {
        guard !isBusy, let metadata = currentMetadata else { return }
        let selected = items.filter { $0.isSelected }
        guard !selected.isEmpty else { return }

        let totalBytes = selected.reduce(Int64(0)) { $0 + $1.sizeBytes }
        let sizeStr = byteFormatter.string(fromByteCount: totalBytes)

        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "\"\(metadata.title)\" kökten kazınsın mı?"
        alert.informativeText = "Seçili \(selected.count) öğe (\(sizeStr)) sistemden kalıcı olarak silinecek, açıksa uygulama kapatılacak ve seçili servis/izin kayıtları sıfırlanacak."
        let confirmBtn = alert.addButton(withTitle: "Kökten Kazı")
        confirmBtn.hasDestructiveAction = true
        alert.addButton(withTitle: "Vazgeç")

        alert.beginSheetModal(for: window) { [weak self] response in
            guard response == .alertFirstButtonReturn, let self = self else { return }
            self.performRemoval(metadata: metadata)
        }
    }

    private func performRemoval(metadata: AppMetadata) {
        let snapshot = items
        setBusy(true, statusText: "\"\(metadata.title)\" kaldırılıyor…")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let res = RemovalEngine.execute(metadata: metadata, items: snapshot)
            DispatchQueue.main.async {
                guard let self = self else { return }
                let fm = FileManager.default
                self.items.removeAll { item in
                    guard item.isSelected else { return false }
                    if let path = item.filePath {
                        return !fm.fileExists(atPath: path) && (try? fm.attributesOfItem(atPath: path)) == nil
                    }
                    return true
                }
                if self.items.isEmpty {
                    self.currentMetadata = nil
                    self.dropZone.updateSelectedApp(nil)
                }
                self.setBusy(false, statusText: self.items.isEmpty ? "Temizlik tamamlandı" : "\(self.items.count) kalan öğe")
                self.tableView.reloadData()
                self.updateFooter()

                let freedStr = self.byteFormatter.string(fromByteCount: res.freedBytes)
                var msg = "\(res.deletedCount) öğe kaldırıldı, toplam \(freedStr) alan açıldı."
                if !res.errors.isEmpty {
                    msg += "\n\nNot: \(res.errors.joined(separator: "\n"))"
                }
                self.showAlert(style: .informational, title: "Temizlik Tamamlandı", message: msg)
            }
        }
    }

    private func setBusy(_ busy: Bool, statusText: String) {
        isBusy = busy
        dropZone.setEnabled(!busy)
        countLabel.stringValue = statusText
        if busy {
            spinner.startAnimation(nil)
            cleanButton.isEnabled = false
            toggleAllCheckbox.isEnabled = false
        } else {
            spinner.stopAnimation(nil)
        }
    }

    private func updateFooter() {
        let selectedItems = items.filter { $0.isSelected }
        let totalBytes = selectedItems.reduce(Int64(0)) { $0 + $1.sizeBytes }
        totalSizeLabel.stringValue = "Seçili Boyut: \(byteFormatter.string(fromByteCount: totalBytes))  (\(selectedItems.count)/\(items.count) öğe)"

        toggleAllCheckbox.isEnabled = !items.isEmpty && !isBusy
        if items.isEmpty {
            toggleAllCheckbox.state = .off
        } else if selectedItems.count == items.count {
            toggleAllCheckbox.state = .on
        } else if selectedItems.isEmpty {
            toggleAllCheckbox.state = .off
        } else {
            toggleAllCheckbox.allowsMixedState = true
            toggleAllCheckbox.state = .mixed
        }
        if selectedItems.count == items.count || selectedItems.isEmpty {
            toggleAllCheckbox.allowsMixedState = false
        }

        cleanButton.isEnabled = !selectedItems.isEmpty && !isBusy
    }

    private func showAlert(style: NSAlert.Style, title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = style
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "Tamam")
        alert.beginSheetModal(for: window, completionHandler: nil)
    }

    // MARK: NSTableViewDataSource & Delegate

    func numberOfRows(in tableView: NSTableView) -> Int {
        return items.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard items.indices.contains(row), let colID = tableColumn?.identifier else { return nil }
        let item = items[row]

        switch colID.rawValue {
        case "check":
            let cell = NSTableCellView()
            let cb = NSButton(checkboxWithTitle: "", target: self, action: #selector(rowCheckboxToggled(_:)))
            cb.state = item.isSelected ? .on : .off
            cb.tag = row
            cb.isEnabled = !isBusy
            cb.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(cb)
            NSLayoutConstraint.activate([
                cb.centerXAnchor.constraint(equalTo: cell.centerXAnchor),
                cb.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
            ])
            return cell

        case "category":
            let cell = NSTableCellView()
            let badge = NSTextField(labelWithString: " \(item.category.rawValue) ")
            badge.font = .systemFont(ofSize: 11, weight: .semibold)
            badge.textColor = item.category.badgeColor
            badge.wantsLayer = true
            badge.layer?.backgroundColor = item.category.badgeColor.withAlphaComponent(0.14).cgColor
            badge.layer?.cornerRadius = 5
            badge.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(badge)
            NSLayoutConstraint.activate([
                badge.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                badge.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
            ])
            return cell

        case "path":
            let cell = NSTableCellView()
            let tf = NSTextField(labelWithString: item.displayPath)
            tf.font = item.filePath != nil
                ? .monospacedSystemFont(ofSize: 11.5, weight: .regular)
                : .systemFont(ofSize: 12, weight: .medium)
            tf.textColor = .labelColor
            tf.lineBreakMode = .byTruncatingMiddle
            tf.toolTip = item.displayPath
            tf.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(tf)
            NSLayoutConstraint.activate([
                tf.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                tf.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
                tf.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
            ])
            return cell

        case "size":
            let cell = NSTableCellView()
            let text = item.filePath != nil ? byteFormatter.string(fromByteCount: item.sizeBytes) : "—"
            let tf = NSTextField(labelWithString: text)
            tf.font = .monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
            tf.textColor = .secondaryLabelColor
            tf.alignment = .right
            tf.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(tf)
            NSLayoutConstraint.activate([
                tf.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                tf.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
                tf.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
            ])
            return cell

        default:
            return nil
        }
    }
}

// MARK: - Entry Point

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
