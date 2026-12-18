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
    case removeLogin(String)
    case cron(String)
}

struct RemnantItem {
    let category: RemnantCategory
    let displayPath: String
    let filePath: String?
    let systemAction: SystemAction?
    let sizeBytes: Int64
    let requiresRootHint: Bool
    var isSelected: Bool
    var active = false
    var orphan = false
    var support: String? = nil
    var extra: Int64 = 0
    var serviceLabel = ""
    var serviceApp = ""
    var linkedApp = false
    var missingFile = false
    var loginSource = ""
    var registration = ""
    var revealPath:String? = nil
    var protection:String? = nil
    var selectable:Bool { protection == nil && (filePath != nil || systemAction != nil) }
    var kind:String {
        if !serviceLabel.isEmpty && category != .service {return serviceLabel}
        guard category == .library, let p = filePath else {return category.rawValue}
        return (p as NSString).deletingLastPathComponent.split(separator:"/").reversed().compactMap {
            ["Application Support":"Destek","Caches":"Önbellek","Preferences":"Tercih","Logs":"Günlük","Containers":"Kapsayıcı","Group Containers":"Grup","WebKit":"Web verisi","Saved Application State":"Oturum","Application Scripts":"Betik"][String($0)]
        }.first ?? category.rawValue
    }
}

struct AppMetadata {
    let appURL: URL
    let bundleID: String
    let bundleName: String
    let displayName: String
    let executableName: String
    let productDirHint: String
    let copyrightHint: String
    let privilegedHelpers: [String]
    let embeddedBundleIDs: [String]

    var title: String {
        if !displayName.isEmpty { return displayName }
        if !bundleName.isEmpty { return bundleName }
        return appURL.deletingPathExtension().lastPathComponent
    }
}

// MARK: - Deep Scanner (v0.2 Universal Engine)

enum DeepScanner {
    private static let domainTLDs: Set<String> = [
        "com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "uk", "us",
        "eu", "de", "fr", "jp", "cn", "ru", "tr", "nl", "ch", "se", "no", "fi",
        "dk", "it", "es", "ca", "au", "nz", "br", "in", "kr", "tw", "sg", "hk",
        "me", "tv", "cc", "ai", "app", "dev", "xyz", "pro", "biz", "info", "name",
        "gg", "sh", "so", "to", "fm", "im", "is", "ly", "am", "at", "be", "cz",
        "pl", "pt", "gr", "hu", "ie", "il", "mx", "ar", "cl", "za", "ua", "ro"
    ]

    private static let genericTokens: Set<String> = {
        var s: Set<String> = [
            "app", "apps", "mac", "macos", "osx", "apple", "darwin", "cocoa",
            "helper", "helpers", "browser", "browsers", "agent", "daemon",
            "service", "services", "updater", "update", "updates", "installer",
            "uninstaller", "setup", "launcher", "client", "desktop", "application",
            "applications", "main", "core", "base", "common", "shared", "default",
            "user", "users", "data", "cache", "caches", "config", "configuration",
            "support", "preferences", "library", "system", "private", "public",
            "local", "global", "cloud", "web", "webkit", "chromium", "electron",
            "nwjs", "java", "javaapplicationstub", "python", "python3", "node",
            "ruby", "bash", "zsh", "applet", "droplet", "wrapper", "runner",
            "loader", "player", "viewer", "editor", "studio", "manager", "monitor",
            "server", "tool", "tools", "utility", "utilities", "plugin", "plugins",
            "extension", "extensions", "widget", "widgets", "framework", "frameworks",
            "bundle", "driver", "drivers", "audio", "video", "media", "music",
            "photo", "photos", "mail", "chat", "files", "file", "folder", "window",
            "finder", "safari", "xcode", "release", "debug", "beta", "alpha",
            "nightly", "canary", "insiders", "dev", "free", "lite", "plus", "mini",
            "pro", "max", "ultra", "the", "for", "and", "with", "company", "inc",
            "llc", "ltd", "corp", "corporation", "gmbh", "software", "technologies",
            "technology", "solutions", "systems", "digital", "labs", "lab", "group",
            "team", "project", "github", "gitlab", "bitbucket", "sourceforge",
            "pkg", "masreceipt", "appstore", "code cache", "gpucache", "shadercache",
            "crashpad", "local storage", "session storage", "indexeddb", "service worker"
        ]
        s.formUnion(domainTLDs)
        return s
    }()

    private static let releaseChannels: Set<String> = [
        "beta", "nightly", "canary", "insiders", "alpha", "dev"
    ]

    private static let knownStripExtensions: [String] = [
        ".savedstate", ".binarycookies", ".qlgenerator", ".mdimporter",
        ".systemextension", ".prefpane", ".component", ".workflow", ".service",
        ".plugin", ".bundle", ".driver", ".saver", ".appex", ".vst3", ".vst",
        ".kext", ".xpc", ".app", ".plist", ".bom", ".cache", ".cookies",
        ".ips", ".diag", ".spin", ".crash", ".log"
    ]

    private static let bundleExtensions: Set<String> = [
        "app", "appex", "framework", "bundle", "plugin", "kext",
        "systemextension", "prefpane", "qlgenerator", "mdimporter",
        "saver", "component", "vst", "vst3", "driver", "xpc", "service", "workflow"
    ]

    private static let ignoredEmbeddedPrefixes: [String] = [
        "org.sparkle-project.", "com.github.electron.", "com.electron.",
        "com.reactivecocoa.", "org.mantle.", "com.squirrel."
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
                return "Apple uygulamaları, çalışan Kazıgeç ve korunan konumlar kaldırılamaz."
            case .missingInfoPlist:
                return "Seçilen uygulamanın Info.plist dosyası okunamadı."
            }
        }
    }

    static func readMetadata(for appURL: URL) throws -> AppMetadata {
        guard appURL.pathExtension.lowercased() == "app" else {
            throw ScanError.notAnApp
        }
        let rawPath = (appURL.path as NSString).standardizingPath
        let resolvedPath = appURL.resolvingSymlinksInPath().path
        if rawPath == "/Applications" || resolvedPath == "/Applications"
            || rawPath == "/System" || rawPath.hasPrefix("/System/")
            || resolvedPath == "/System" || resolvedPath.hasPrefix("/System/")
            || rawPath.hasPrefix("/usr/bin/") || resolvedPath.hasPrefix("/usr/bin/") {
            throw ScanError.protectedSystemApp
        }

        let plistURL = appURL.appendingPathComponent("Contents/Info.plist")
        guard let dict = NSDictionary(contentsOf: plistURL) as? [String: Any] else {
            throw ScanError.missingInfoPlist
        }

        let bundleID = (dict["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if Guardrail.blocked(bundleID) || !Guardrail.safe(rawPath) || Integrations.isApple(appURL) || bundleID == Bundle.main.bundleIdentifier {
            throw ScanError.protectedSystemApp
        }

        let bundleName = (dict["CFBundleName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let displayName = (dict["CFBundleDisplayName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let executableName = (dict["CFBundleExecutable"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let productDirHint = (dict["CrProductDirName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let copyrightHint = (dict["NSHumanReadableCopyright"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let smDict = dict["SMPrivilegedExecutables"] as? [String: Any]
        let helpers = smDict.map { Array($0.keys) } ?? []
        let embeddedIDs = collectEmbeddedBundleIDs(in: appURL)

        return AppMetadata(
            appURL: appURL,
            bundleID: bundleID,
            bundleName: bundleName,
            displayName: displayName,
            executableName: executableName,
            productDirHint: productDirHint,
            copyrightHint: copyrightHint,
            privilegedHelpers: helpers,
            embeddedBundleIDs: embeddedIDs
        )
    }

    private static func collectEmbeddedBundleIDs(in appURL: URL) -> [String] {
        let fm = FileManager.default
        let subDirs = [
            "Contents/PlugIns",
            "Contents/XPCServices",
            "Contents/Helpers",
            "Contents/Library/LoginItems",
            "Contents/Library/SystemExtensions",
            "Contents/Library/QuickLook",
            "Contents/Library/Spotlight"
        ]
        var found: [String] = []
        for sub in subDirs {
            let dirURL = appURL.appendingPathComponent(sub)
            guard let items = try? fm.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else {
                continue
            }
            for item in items {
                let plist = item.appendingPathComponent("Contents/Info.plist")
                guard let d = NSDictionary(contentsOf: plist) as? [String: Any],
                      let bid = (d["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      bid.count >= 3 else { continue }
                let lower = bid.lowercased()
                if lower.hasPrefix("com.apple.") || ignoredEmbeddedPrefixes.contains(where: { lower.hasPrefix($0) }) {
                    continue
                }
                found.append(bid)
            }
        }
        return found
    }

    struct CodeSignInfo {
        let teamID: String
        let authorityDeveloper: String
    }

    private static func runCommandCapture(_ launchPath: String, _ arguments: [String]) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: launchPath)
        proc.arguments = arguments
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return (proc.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, "")
        }
    }

    static func extractCodeSignInfo(for appURL: URL) -> CodeSignInfo {
        let (_, output) = runCommandCapture("/usr/bin/codesign", ["-dv", "--verbose=2", appURL.path])
        var teamID = ""
        var authorityDev = ""

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("TeamIdentifier=") && teamID.isEmpty {
                let val = String(line.dropFirst("TeamIdentifier=".count)).trimmingCharacters(in: .whitespaces)
                if val != "not set", val.count >= 5, val.lowercased() != "apple",
                   val.allSatisfy({ $0.isLetter || $0.isNumber }) {
                    teamID = val
                }
            } else if line.hasPrefix("Authority=") && authorityDev.isEmpty {
                var val = String(line.dropFirst("Authority=".count)).trimmingCharacters(in: .whitespaces)
                if val.isEmpty || val == "(unavailable)"
                    || val.hasPrefix("Apple Root")
                    || val.hasPrefix("Apple Worldwide")
                    || val.hasPrefix("Developer ID Certification") {
                    continue
                }
                if let colonRange = val.range(of: ":") {
                    val = String(val[colonRange.upperBound...]).trimmingCharacters(in: .whitespaces)
                }
                if val.hasSuffix(")"), let parenRange = val.range(of: " (", options: .backwards) {
                    val = String(val[..<parenRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                }
                val = stripCorporateSuffixes(from: val)
                if val.count >= 3 {
                    authorityDev = val
                }
            }
        }
        return CodeSignInfo(teamID: teamID, authorityDeveloper: authorityDev)
    }

    private static func stripCorporateSuffixes(from raw: String) -> String {
        let suffixes = [
            "gmbh & co. kg", "incorporated", "corporation", "limited", "company",
            "holdings", "holding", "s.a.r.l.", "s.a.r.l", "s.r.o.", "s.r.o",
            "l.l.c.", "l.l.c", "inc.", "inc", "llc", "ltd.", "ltd",
            "corp.", "corp", "gmbh", "s.a.", "s.a", "b.v.", "b.v",
            "n.v.", "n.v", "plc", "pty", "pte", "aps", "ab", "ag", "oy", "co.", "co", "kg"
        ]
        var cur = raw.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: ",.")))
        var changed = true
        while changed {
            changed = false
            let lower = cur.lowercased()
            for suf in suffixes {
                for sep in [", ", " "] {
                    let tail = sep + suf
                    if lower.hasSuffix(tail) && cur.count > tail.count {
                        cur = String(cur.dropLast(tail.count))
                            .trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: ",.")))
                        changed = true
                        break
                    }
                }
                if changed { break }
            }
        }
        return cur
    }

    private static func extractCopyrightOwner(_ raw: String) -> String {
        guard !raw.isEmpty else { return "" }
        var text = raw
        if let r = text.range(of: "all rights reserved", options: .caseInsensitive) {
            text = String(text[..<r.lowerBound])
        }
        text = text.replacingOccurrences(of: "Copyright", with: " ", options: .caseInsensitive)
            .replacingOccurrences(of: "(c)", with: " ", options: .caseInsensitive)
            .replacingOccurrences(of: "©", with: " ")
        let tokens = text.split(whereSeparator: { $0.isWhitespace })
            .map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: ".,;:-–—()[]")) }
            .filter { tok in
                guard !tok.isEmpty else { return false }
                let stripped = tok.replacingOccurrences(of: "-", with: "")
                if stripped.allSatisfy({ $0.isNumber }) { return false }
                return true
            }
        let joined = stripCorporateSuffixes(from: tokens.joined(separator: " "))
        return (joined.count >= 3 && joined.count <= 40) ? joined : ""
    }

    private struct TokenProfile {
        let lowerID: String
        let hasValidBundleID: Bool
        let allBundleIDs: Set<String>
        let teamID: String
        let appTokens: Set<String>
        let vendorTokens: Set<String>
        let vendorScopedAppTokens: Set<String>
        let vendorDomainPrefix: String?
        let appOwnedDomainPrefix: String?
        let targetChannels: Set<String>
        let siblingBundleIDs: Set<String>
        let hasSiblingVendorApp: Bool

        private static func isValidToken(_ s: String) -> Bool {
            return s.count >= 3 && !DeepScanner.genericTokens.contains(s)
        }

        private static func splitWords(_ s: String) -> [String] {
            return s.lowercased()
                .components(separatedBy: CharacterSet(charactersIn: " \t-_./"))
                .map { $0.trimmingCharacters(in: .punctuationCharacters) }
                .filter { !$0.isEmpty }
        }

        private static func addVariants(_ raw: String, into set: inout Set<String>, extractCore: Bool) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard trimmed.count >= 3 else { return }
            if isValidToken(trimmed) {
                set.insert(trimmed)
            }
            let words = splitWords(trimmed)
            guard !words.isEmpty else { return }
            if words.count >= 2 {
                let spaced = words.joined(separator: " ")
                let compact = words.joined()
                let hyphen = words.joined(separator: "-")
                let under = words.joined(separator: "_")
                for v in [spaced, compact, hyphen, under] where isValidToken(v) {
                    set.insert(v)
                }
                if extractCore {
                    let core = words.filter { isValidToken($0) }
                    if !core.isEmpty && core.count < words.count {
                        if core.count == 1 {
                            if isValidToken(core[0]) { set.insert(core[0]) }
                        } else {
                            for v in [
                                core.joined(separator: " "),
                                core.joined(),
                                core.joined(separator: "-"),
                                core.joined(separator: "_")
                            ] where isValidToken(v) {
                                set.insert(v)
                            }
                        }
                    }
                }
            } else if isValidToken(words[0]) {
                set.insert(words[0])
            }
        }

        static func build(from metadata: AppMetadata, codeSign: CodeSignInfo) -> TokenProfile {
            let lowerID = metadata.bundleID.lowercased()
            let hasValidID = lowerID.count >= 3

            var allBundleIDs = Set<String>()
            if hasValidID { allBundleIDs.insert(lowerID) }
            for h in metadata.privilegedHelpers {
                let lh = h.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
                if lh.count >= 3 { allBundleIDs.insert(lh) }
            }
            for e in metadata.embeddedBundleIDs {
                let le = e.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
                if le.count >= 3 { allBundleIDs.insert(le) }
            }

            var appTokens = Set<String>()
            var vendorTokens = Set<String>()

            for bid in allBundleIDs where !bid.hasPrefix("com.apple.") {
                appTokens.insert(bid)
            }

            // Reverse-domain parts of CFBundleIdentifier
            var vendorDomainPrefix: String? = nil
            if hasValidID {
                let rawParts = lowerID.split(separator: ".").map(String.init)
                if rawParts.count >= 2 && rawParts[1] != "apple" && rawParts[1].count >= 3 {
                    vendorDomainPrefix = rawParts[0] + "." + rawParts[1] + "."
                }
                var idx = 0
                while idx < rawParts.count && (rawParts[idx].count < 3 || DeepScanner.domainTLDs.contains(rawParts[idx])) {
                    idx += 1
                }
                let remaining = Array(rawParts[idx...])
                let meaningful = remaining.filter { isValidToken($0) }
                if meaningful.count == 1 {
                    addVariants(meaningful[0], into: &appTokens, extractCore: false)
                    addVariants(meaningful[0], into: &vendorTokens, extractCore: false)
                } else if meaningful.count >= 2 {
                    addVariants(meaningful[0], into: &vendorTokens, extractCore: false)
                    for part in meaningful.dropFirst() {
                        addVariants(part, into: &appTokens, extractCore: true)
                    }
                    let joinedCompact = meaningful.joined()
                    let joinedHyphen = meaningful.joined(separator: "-")
                    if isValidToken(joinedCompact) { appTokens.insert(joinedCompact) }
                    if isValidToken(joinedHyphen) { appTokens.insert(joinedHyphen) }
                }
            }

            // App names (CFBundleName, CFBundleDisplayName, CFBundleExecutable, .app filename)
            let appFileName = metadata.appURL.deletingPathExtension().lastPathComponent
            let rawAppNames = [
                metadata.bundleName,
                metadata.displayName,
                metadata.executableName,
                appFileName
            ]
            for raw in rawAppNames {
                addVariants(raw, into: &appTokens, extractCore: true)
            }

            // CrProductDirName hint (e.g. "BraveSoftware/Brave-Browser", "Google/Chrome")
            if !metadata.productDirHint.isEmpty {
                let comps = metadata.productDirHint.split(separator: "/").map(String.init)
                if comps.count >= 2 {
                    addVariants(comps[0], into: &vendorTokens, extractCore: true)
                    for c in comps.dropFirst() {
                        addVariants(c, into: &appTokens, extractCore: true)
                    }
                } else if comps.count == 1 {
                    addVariants(comps[0], into: &appTokens, extractCore: true)
                }
            }

            // CodeSign Authority developer name (and copyright fallback)
            if !codeSign.authorityDeveloper.isEmpty {
                addVariants(codeSign.authorityDeveloper, into: &vendorTokens, extractCore: true)
            } else {
                let owner = DeepScanner.extractCopyrightOwner(metadata.copyrightHint)
                if !owner.isEmpty {
                    addVariants(owner, into: &vendorTokens, extractCore: true)
                }
            }

            // Vendor-scoped app tokens (strip leading vendor word from multi-word app names, e.g. "Microsoft Teams" -> "teams")
            var vendorScopedAppTokens = appTokens
            for raw in rawAppNames {
                let words = splitWords(raw)
                guard words.count >= 2 else { continue }
                if vendorTokens.contains(words[0]) {
                    let rest = Array(words.dropFirst()).joined(separator: " ")
                    addVariants(rest, into: &vendorScopedAppTokens, extractCore: true)
                }
            }

            // App-owned domain prefix (e.g. "us.zoom.", "com.brave.", "com.wireguard.") ONLY when vendor segment itself is an app token
            var appOwnedDomainPrefix: String? = nil
            if let vPrefix = vendorDomainPrefix {
                let segs = vPrefix.split(separator: ".").map(String.init)
                if segs.count == 2 && appTokens.contains(segs[1]) {
                    appOwnedDomainPrefix = vPrefix
                }
            }

            // Release channels explicitly present in target app
            var targetChannels = Set<String>()
            for raw in rawAppNames + [metadata.bundleID] {
                for w in splitWords(raw) where DeepScanner.releaseChannels.contains(w) {
                    targetChannels.insert(w)
                }
            }

            // Inspect sibling apps in /Applications to protect shared vendor/team containers
            var siblingBundleIDs = Set<String>()
            var hasSiblingVendorApp = false
            let targetResolved = metadata.appURL.resolvingSymlinksInPath().path
            if let appEntries = try? FileManager.default.contentsOfDirectory(atPath: "/Applications") {
                for entry in appEntries where entry.lowercased().hasSuffix(".app") {
                    let url = URL(fileURLWithPath: "/Applications").appendingPathComponent(entry)
                    if url.resolvingSymlinksInPath().path == targetResolved { continue }
                    let plist = url.appendingPathComponent("Contents/Info.plist")
                    guard let d = NSDictionary(contentsOf: plist) as? [String: Any],
                          let sbid = (d["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                          !sbid.isEmpty, sbid != lowerID else { continue }
                    siblingBundleIDs.insert(sbid)
                    if let vPrefix = vendorDomainPrefix, sbid.hasPrefix(vPrefix) {
                        hasSiblingVendorApp = true
                    }
                }
            }
            if appOwnedDomainPrefix != nil && hasSiblingVendorApp {
                appOwnedDomainPrefix = nil
            }

            return TokenProfile(
                lowerID: lowerID,
                hasValidBundleID: hasValidID,
                allBundleIDs: allBundleIDs,
                teamID: codeSign.teamID.lowercased(),
                appTokens: Set(rawAppNames.map{$0.lowercased()}.filter{isValidToken($0)}),

                vendorTokens: Set([vendorDomainPrefix?.split(separator:".").last.map(String.init) ?? "", DeepScanner.stripCorporateSuffixes(from:codeSign.authorityDeveloper.isEmpty ? DeepScanner.extractCopyrightOwner(metadata.copyrightHint) : codeSign.authorityDeveloper).lowercased()].filter{isValidToken($0) && !["github","gitlab","sourceforge"].contains($0)}),
                vendorScopedAppTokens: [],
                vendorDomainPrefix: vendorDomainPrefix,
                appOwnedDomainPrefix: appOwnedDomainPrefix,
                targetChannels: targetChannels,
                siblingBundleIDs: siblingBundleIDs,
                hasSiblingVendorApp: hasSiblingVendorApp
            )
        }

        static func stripExtensions(_ lowerName: String) -> String {
            var cur = lowerName.hasSuffix(".localized") ? String(lowerName.dropLast(10)) : lowerName
            var changed = true
            while changed {
                changed = false
                for ext in DeepScanner.knownStripExtensions where cur.hasSuffix(ext) && cur.count > ext.count {
                    cur.removeLast(ext.count)
                    changed = true
                    break
                }
            }
            return cur
        }

        private func hasConflictingChannel(_ candidateLower: String) -> Bool {
            let words = TokenProfile.splitWords(candidateLower)
            for w in words where DeepScanner.releaseChannels.contains(w) {
                if !targetChannels.contains(w) {
                    return true
                }
            }
            return false
        }

        private func matchesTokenSet(_ rawLower: String, tokens: Set<String>) -> Bool {
            if siblingBundleIDs.contains(rawLower) || siblingBundleIDs.contains(TokenProfile.stripExtensions(rawLower)) {
                return false
            }

            for bid in allBundleIDs {
                if rawLower == bid
                    || rawLower.hasPrefix(bid + ".")
                    || rawLower.hasPrefix(bid + "-")
                    || rawLower.hasPrefix(bid + "_")
                    || rawLower.hasPrefix(bid + " ")
                    || rawLower.hasSuffix("." + bid)
                    || rawLower.contains("." + bid + ".") {
                    return !hasConflictingChannel(rawLower)
                }
            }

            let base = TokenProfile.stripExtensions(rawLower)
            return tokens.contains(base) || tokens.contains(rawLower)
        }

        func vendorKey(_ raw:String)->Bool {
            guard !hasSiblingVendorApp else {return false}
            let key = TokenProfile.stripExtensions(raw.lowercased())
            return vendorTokens.contains(key) || vendorTokens.contains(where:{key.hasPrefix("com."+$0+".") || key.hasPrefix("net."+$0+".") || key.hasPrefix("org."+$0+".")}) ||
                (vendorDomainPrefix.map{key.hasPrefix($0) && vendorTokens.contains(String($0.split(separator:".").last ?? ""))} ?? false)
        }

        func matchesApp(_ itemName: String) -> Bool {
            let lower = itemName.lowercased()
            if matchesTokenSet(lower, tokens: appTokens) { return true }
            if lower.hasPrefix("group.") {
                let sub = String(lower.dropFirst("group.".count))
                if matchesTokenSet(sub, tokens: appTokens) { return true }
            }
            if !teamID.isEmpty && lower.hasPrefix(teamID + ".") {
                var sub = String(lower.dropFirst(teamID.count + 1))
                if sub.hasPrefix("group.") {
                    sub = String(sub.dropFirst("group.".count))
                }
                if matchesTokenSet(sub, tokens: appTokens) { return true }
            }
            return false
        }

        func matchesAppInsideVendor(_ itemName: String) -> Bool {
            let lower = itemName.lowercased()
            if matchesApp(itemName) { return true }
            return matchesTokenSet(lower, tokens: vendorScopedAppTokens)
        }

        func matchesVendor(_ dirName: String) -> Bool {
            let lower = dirName.lowercased()
            let base = TokenProfile.stripExtensions(lower)
            if vendorTokens.contains(lower) || vendorTokens.contains(base) {
                return true
            }
            let corpTails = ["software", "labs", "inc", "corp", "llc", "ltd", "studio", "studios", "systems", "technologies"]
            for v in vendorTokens where v.count >= 4 {
                for tail in corpTails {
                    if base == v + tail || base == v + "-" + tail || base == v + " " + tail {
                        return true
                    }
                }
            }
            return false
        }

        func matchesGroupContainer(_ itemName: String) -> Bool {
            if matchesApp(itemName) { return true }
            let lower = itemName.lowercased()
            guard !teamID.isEmpty else { return false }
            if lower == teamID || lower.hasPrefix(teamID + ".") {
                let rem = lower == teamID ? "" : String(lower.dropFirst(teamID.count + 1))
                if siblingBundleIDs.contains(where: { rem == $0 || rem.hasPrefix($0 + ".") }) {
                    return false
                }
                if rem.isEmpty || !hasSiblingVendorApp || matchesAppInsideVendor(rem) {
                    return true
                }
            }
            return false
        }

        func matchesCrashReport(_ fileName: String) -> Bool {
            let lower = fileName.lowercased()
            guard lower.hasSuffix(".ips") || lower.hasSuffix(".crash") || lower.hasSuffix(".spin") || lower.hasSuffix(".diag") else {
                return false
            }
            if matchesApp(fileName) { return true }
            // Format: <ProcessName>-2026-12-10-... or <ProcessName>_2026-12-10-...
            for sep in ["-20", "_20"] {
                if let r = lower.range(of: sep) {
                    let prefix = String(lower[..<r.lowerBound])
                    if prefix.count >= 3 && matchesApp(prefix) {
                        return true
                    }
                }
            }
            return false
        }
    }

    private static func isSafeTargetPath(_ path: String, home: String, protectedContainers: Set<String>) -> Bool {
        guard path.hasPrefix("/") else { return false }
        let std = (path as NSString).standardizingPath
        let resolvedParent: String = {
            let u = URL(fileURLWithPath: std)
            return u.deletingLastPathComponent().resolvingSymlinksInPath().appendingPathComponent(u.lastPathComponent).path
        }()

        for candidate in [std, resolvedParent] {
            if protectedContainers.contains(candidate) { return false }
            if candidate == "/" || candidate == "/Applications" || candidate == "/Applications/Utilities"
                || candidate == "/System" || candidate.hasPrefix("/System/")
                || candidate == "/usr" || candidate == "/usr/bin" || candidate.hasPrefix("/usr/bin/")
                || candidate == "/usr/sbin" || candidate.hasPrefix("/usr/sbin/")
                || candidate == "/usr/lib" || candidate.hasPrefix("/usr/lib/")
                || candidate == "/bin" || candidate.hasPrefix("/bin/")
                || candidate == "/sbin" || candidate.hasPrefix("/sbin/")
                || candidate == "/Library" || candidate == "/Users"
                || candidate == "/var" || candidate == "/private" || candidate == "/private/var"
                || candidate == "/etc" || candidate == "/private/etc"
                || candidate == "/tmp" || candidate == "/private/tmp"
                || candidate == "/usr/local" || candidate == "/usr/local/bin"
                || candidate == "/usr/local/lib" || candidate == "/usr/local/share"
                || candidate == "/usr/local/include" || candidate == "/opt"
                || candidate == "/opt/homebrew" || candidate == "/opt/homebrew/bin"
                || candidate == home || candidate == home + "/Library"
                || candidate == home + "/Applications" || candidate == home + "/Desktop"
                || candidate == home + "/Documents" || candidate == home + "/Downloads" {
                return false
            }
            if candidate.split(separator: "/").count < 2 {
                return false
            }
        }
        return true
    }

    static func scan(metadata: AppMetadata, signature: CodeSignInfo? = nil) -> [RemnantItem] {
        let fm = FileManager.default
        let home = NSHomeDirectory()
        let codeSign = signature ?? extractCodeSignInfo(for: metadata.appURL)
        let profile = TokenProfile.build(from: metadata, codeSign: codeSign)

        let twoLevelSubfolders = [
            "Application Support",
            "Caches",
            "Logs"
        ]
        let singleLevelSubfolders = [
            "Preferences",
            "Preferences/ByHost",
            "Containers",
            "HTTPStorages",
            "Saved Application State",
            "WebKit",
            "Cookies"
        ]
        let pluginSubfolders = [
            "PreferencePanes",
            "QuickLook",
            "Spotlight",
            "Services",
            "Contextual Menu Items",
            "Input Methods",
            "Internet Plug-Ins",
            "Screen Savers"
        ]
        let serviceSubfolders: [(String, Bool)] = [
            ("LaunchAgents", true),
            ("LaunchDaemons", true),
            ("PrivilegedHelperTools", false)
        ]

        // Build protected container roots so a container directory itself can never be targeted
        var protectedContainers: Set<String> = [
            "/var/db", "/var/db/receipts", "/private/var/db", "/private/var/db/receipts",
            "/var/folders", "/private/var/folders", "/Library/Frameworks", home + "/Library/Frameworks"
        ]
        let allKnownRelatives = twoLevelSubfolders + singleLevelSubfolders + pluginSubfolders
            + ["Group Containers", "Application Scripts", "Audio", "Audio/Plug-Ins", "Logs/DiagnosticReports"]
            + serviceSubfolders.map { $0.0 }
        for root in [home + "/Library", "/Library"] {
            protectedContainers.insert(root)
            for rel in allKnownRelatives {
                let p = (root as NSString).appendingPathComponent(rel)
                protectedContainers.insert((p as NSString).standardizingPath)
            }
            let audioRoot = (root as NSString).appendingPathComponent("Audio/Plug-Ins")
            if let audioSubs = try? fm.contentsOfDirectory(atPath: audioRoot) {
                for s in audioSubs where !s.hasPrefix(".") {
                    protectedContainers.insert(((audioRoot as NSString).appendingPathComponent(s) as NSString).standardizingPath)
                }
            }
        }

        var seenCanonical = Set<String>()
        var capturedDirectories = Set<String>()
        var results: [RemnantItem] = []

        func canonicalKey(for path: String) -> String {
            let std = (path as NSString).standardizingPath
            let url = URL(fileURLWithPath: std)
            let parent = url.deletingLastPathComponent().resolvingSymlinksInPath()
            return parent.appendingPathComponent(url.lastPathComponent).path
        }

        func isCoveredByCapturedDir(_ canonicalPath: String) -> Bool {
            for dir in capturedDirectories {
                if canonicalPath == dir || canonicalPath.hasPrefix(dir + "/") {
                    return true
                }
            }
            return false
        }

        let appRoot = canonicalKey(for:metadata.appURL.path)
        func addFileItem(path: String, category: RemnantCategory) {
            if category != .appBundle && appRoot.hasPrefix(canonicalKey(for:path)+"/") {return}
            guard Guardrail.treeSafe(path), isSafeTargetPath(path, home: home, protectedContainers: protectedContainers) else { return }
            let key = canonicalKey(for: path)
            guard !seenCanonical.contains(key), !isCoveredByCapturedDir(key) else { return }

            var isDir: ObjCBool = false
            let exists = fm.fileExists(atPath: path, isDirectory: &isDir)
            let isSymlinkOrAttr = !exists && ((try? fm.attributesOfItem(atPath: path)) != nil)
            guard exists || isSymlinkOrAttr else { return }

            if isDir.boolValue && !isSymlinkOrAttr {
                // Remove any already-added descendant items so parent + child are never duplicated
                let prefix = key + "/"
                results.removeAll { existing in
                    guard let ep = existing.filePath else { return false }
                    let ek = canonicalKey(for: ep)
                    if ek.hasPrefix(prefix) {
                        seenCanonical.remove(ek)
                        capturedDirectories.remove(ek)
                        return true
                    }
                    return false
                }
                capturedDirectories.insert(key)
            }

            seenCanonical.insert(key)
            let size = calculateSize(atPath: path)
            let needsRoot = (!path.hasPrefix(home + "/") && !fm.isDeletableFile(atPath: path))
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

        func bundlePlistMatchesApp(atPath bundlePath: String) -> Bool {
            let infoPlist = (bundlePath as NSString).appendingPathComponent("Contents/Info.plist")
            guard let dict = NSDictionary(contentsOfFile: infoPlist) as? [String: Any],
                  let bid = (dict["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !bid.isEmpty else {
                return false
            }
            return profile.matchesApp(bid)
        }

        func scanTwoLevelDirectory(_ dirPath: String, category: RemnantCategory) {
            guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { return }
            for entry in entries where entry != ".DS_Store" && entry != ".localized" {
                let fullPath = (dirPath as NSString).appendingPathComponent(entry)
                var isDir: ObjCBool = false
                let exists = fm.fileExists(atPath: fullPath, isDirectory: &isDir)
                guard exists || (try? fm.attributesOfItem(atPath: fullPath)) != nil else { continue }

                let isVendorMatch = isDir.boolValue && profile.matchesVendor(entry)
                let isAppMatch = profile.matchesApp(entry)

                if isVendorMatch && !profile.hasSiblingVendorApp && dirPath.hasSuffix("/Application Support") {
                    addFileItem(path: fullPath, category: category)
                    if let i = results.firstIndex(where:{$0.filePath == fullPath}) {results[i].isSelected = isAppMatch}
                    continue
                }
                if isVendorMatch {
                    let subEntries = ((try? fm.contentsOfDirectory(atPath: fullPath)) ?? [])
                        .filter { $0 != ".DS_Store" && $0 != ".localized" }
                    let matchedSubs = subEntries.filter { profile.matchesAppInsideVendor($0) }
                    if !matchedSubs.isEmpty {
                        if matchedSubs.count == subEntries.count {
                            addFileItem(path: fullPath, category: category)
                        } else {
                            for sub in matchedSubs {
                                addFileItem(path: (fullPath as NSString).appendingPathComponent(sub), category: category)
                            }
                        }
                        continue
                    }
                }

                if isAppMatch {
                    addFileItem(path: fullPath, category: category)
                }
            }
        }

        func scanSingleDirectory(
            _ dirPath: String,
            category: RemnantCategory,
            inspectPluginBundlePlist: Bool = false,
            useGroupContainerRule: Bool = false
        ) {
            guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { return }
            for entry in entries where entry != ".DS_Store" && entry != ".localized" {
                let fullPath = (dirPath as NSString).appendingPathComponent(entry)
                let matched = useGroupContainerRule ? profile.matchesGroupContainer(entry) : profile.matchesApp(entry)
                if matched || (dirPath.hasSuffix("/Preferences") && profile.vendorKey(entry)) {
                    addFileItem(path: fullPath, category: category)
                    continue
                }
                if inspectPluginBundlePlist && bundlePlistMatchesApp(atPath: fullPath) {
                    addFileItem(path: fullPath, category: category)
                }
            }
        }

        func scanAudioPlugIns(_ audioPlugInsPath: String) {
            guard let topEntries = try? fm.contentsOfDirectory(atPath: audioPlugInsPath) else { return }
            let standardAudioBuckets: Set<String> = [
                "components", "hal", "vst", "vst3", "mas", "digidesign", "wpapi", "ara"
            ]
            for entry in topEntries where entry != ".DS_Store" && entry != ".localized" {
                let fullPath = (audioPlugInsPath as NSString).appendingPathComponent(entry)
                if standardAudioBuckets.contains(entry.lowercased()) {
                    // Scan plugins inside Audio/Plug-Ins/<Bucket>, including 2-level vendor subfolders & plugin Info.plist
                    guard let plugins = try? fm.contentsOfDirectory(atPath: fullPath) else { continue }
                    for item in plugins where item != ".DS_Store" && item != ".localized" {
                        let itemPath = (fullPath as NSString).appendingPathComponent(item)
                        let ext = (item as NSString).pathExtension.lowercased()
                        var isDir: ObjCBool = false
                        _ = fm.fileExists(atPath: itemPath, isDirectory: &isDir)

                        if profile.matchesApp(item) || bundlePlistMatchesApp(atPath: itemPath) {
                            addFileItem(path: itemPath, category: .library)
                        } else if isDir.boolValue && !bundleExtensions.contains(ext) && profile.matchesVendor(item) {
                            let subPlugins = ((try? fm.contentsOfDirectory(atPath: itemPath)) ?? [])
                                .filter { $0 != ".DS_Store" && $0 != ".localized" }
                            let matchedSubs = subPlugins.filter {
                                profile.matchesAppInsideVendor($0)
                                    || bundlePlistMatchesApp(atPath: (itemPath as NSString).appendingPathComponent($0))
                            }
                            if !matchedSubs.isEmpty {
                                if matchedSubs.count == subPlugins.count {
                                    addFileItem(path: itemPath, category: .library)
                                } else {
                                    for s in matchedSubs {
                                        addFileItem(path: (itemPath as NSString).appendingPathComponent(s), category: .library)
                                    }
                                }
                            }
                        }
                    }
                } else if profile.matchesApp(entry) || bundlePlistMatchesApp(atPath: fullPath) {
                    addFileItem(path: fullPath, category: .library)
                }
            }
        }

        func scanDiagnosticReports(_ dirPath: String) {
            guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { return }
            for entry in entries where profile.matchesCrashReport(entry) {
                addFileItem(path: (dirPath as NSString).appendingPathComponent(entry), category: .library)
            }
        }

        // LAYER 1: App Bundle
        addFileItem(path: metadata.appURL.path, category: .appBundle)

        // LAYER 2: 2-Layer Deep Scan across ~/Library, /Library & /private/var/folders
        for root in [home + "/Library", "/Library"] {
            for sub in twoLevelSubfolders {
                scanTwoLevelDirectory((root as NSString).appendingPathComponent(sub), category: .library)
            }
            scanDiagnosticReports((root as NSString).appendingPathComponent("Logs/DiagnosticReports"))
            scanSingleDirectory(
                (root as NSString).appendingPathComponent("Group Containers"),
                category: .library,
                useGroupContainerRule: true
            )
            scanSingleDirectory(
                (root as NSString).appendingPathComponent("Application Scripts"),
                category: .library,
                useGroupContainerRule: true
            )
            for sub in singleLevelSubfolders {
                scanSingleDirectory((root as NSString).appendingPathComponent(sub), category: .library)
            }
            for sub in pluginSubfolders {
                scanSingleDirectory(
                    (root as NSString).appendingPathComponent(sub),
                    category: .library,
                    inspectPluginBundlePlist: true
                )
            }
            scanAudioPlugIns((root as NSString).appendingPathComponent("Audio/Plug-Ins"))
        }

        scanVarFolders(
            matchesItem: { profile.matchesGroupContainer($0) },
            addFileItem: { addFileItem(path: $0, category: .library) }
        )

        // LAYER 3: Background Services & Privileged Helpers (~/Library & /Library)
        let appResolvedLower = metadata.appURL.resolvingSymlinksInPath().path.lowercased()
        let appRawLower = metadata.appURL.path.lowercased()
        let capturedLowerDirs = capturedDirectories.map { $0.lowercased() }

        for root in [home + "/Library", "/Library"] {
            for (sub, isPlistDir) in serviceSubfolders {
                let dirPath = (root as NSString).appendingPathComponent(sub)
                guard let entries = try? fm.contentsOfDirectory(atPath: dirPath) else { continue }
                for entry in entries where entry != ".DS_Store" {
                    let fullPath = (dirPath as NSString).appendingPathComponent(entry)
                    if profile.matchesApp(entry) || profile.vendorKey(entry) {
                        addFileItem(path: fullPath, category: .service)
                        continue
                    }
                    if isPlistDir && entry.lowercased().hasSuffix(".plist") {
                        if plistReferencesApp(
                            atPath: fullPath,
                            profile: profile,
                            appRawLower: appRawLower,
                            appResolvedLower: appResolvedLower,
                            capturedLowerDirs: capturedLowerDirs
                        ) {
                            addFileItem(path: fullPath, category: .service)
                        }
                    }
                }
            }
        }

        // LAYER 4: Installation Receipts & Deep .pkg BOM Remnant Scan (/var/db/receipts)
        scanReceiptsAndBOM(
            metadata: metadata,
            profile: profile,
            home: home,
            protectedContainers: protectedContainers,
            canonicalKey: canonicalKey,
            isCoveredByCapturedDir: isCoveredByCapturedDir,
            addFileItem: addFileItem
        )

        // A scoped lookup never falls back to scanning unrelated orphan services.
        let direct = profile.appTokens.union([profile.lowerID]).map{ResidueSearch.key($0)}.filter{!$0.isEmpty}
        var search = Set(direct)
        search.formUnion(profile.allBundleIDs.filter{$0.contains(".") && !Guardrail.blocked($0)})
        if !profile.hasSiblingVendorApp {
            for token in profile.vendorTokens {
                search.formUnion(ResidueSearch.aliases(ResidueSearch.key(token)))
            }
        }
        let extra = ResidueSearch.scan(metadata.title,scopedKeys:search)
        for var match in extra {
            guard let path = match.filePath else {
                if match.category == .systemRecord {
                    results.append(RemnantItem(category:.systemRecord,displayPath:match.serviceApp+" · "+match.displayPath,filePath:nil,systemAction:nil,sizeBytes:0,requiresRootHint:false,isSelected:false,serviceLabel:"Salt okunur"))
                }
                continue
            }
            guard isSafeTargetPath(path,home:home,protectedContainers:protectedContainers) else {continue}
            let key = canonicalKey(for:path)
            if let temp = path.range(of:"/var/folders/"), path[temp.upperBound...].contains("/T/"),
               match.serviceLabel == "Günlük" || match.serviceLabel == "Geçici" {
                // Keep the safe log-only action even if the traditional scanner matched a parent.
                let parent = (key as NSString).deletingLastPathComponent
                if capturedDirectories.contains(parent), parent.hasSuffix("/T") == false {
                    results.removeAll{$0.filePath.map(canonicalKey(for:)) == parent && $0.category == .library}
                    capturedDirectories.remove(parent)
                    seenCanonical.remove(parent)
                }
            }
            if seenCanonical.contains(key) {
                // Preserve the specialized, nonrecursive deletion rule even for duplicates.
                if ["Geçici","Boş klasör","Günlük","Yardımcı"].contains(match.serviceLabel),
                   let index = results.firstIndex(where:{$0.filePath.map(canonicalKey(for:)) == key}),
                   results[index].category != .appBundle {
                    match.isSelected = results[index].isSelected || match.serviceLabel == "Boş klasör"
                    results[index] = match
                }
                continue
            }
            guard !isCoveredByCapturedDir(key), !seenCanonical.contains(where:{$0.hasPrefix(key+"/")}) else {continue}
            let leaf = (path as NSString).lastPathComponent
            let certain = profile.matchesApp(leaf) || profile.allBundleIDs.contains(ResidueSearch.key(leaf))
            match.isSelected = certain || (!profile.hasSiblingVendorApp && ["Geçici","Boş klasör","Günlük"].contains(match.serviceLabel))
            if match.serviceLabel == "Yardımcı" {
                let helper = AdditionalResidues.identity(path)
                let helperID = helper?.0 ?? ""
                match.isSelected = profile.allBundleIDs.contains(helperID.lowercased()) ||
                    (!profile.hasSiblingVendorApp && !profile.teamID.isEmpty && helper?.2.lowercased() == profile.teamID)
            }
            seenCanonical.insert(key)
            results.append(match)
        }

        // Sort filesystem remnants cleanly before appending Layer 5
        results.sort {
            if $0.category.sortOrder != $1.category.sortOrder {
                return $0.category.sortOrder < $1.category.sortOrder
            }
            return $0.displayPath.localizedStandardCompare($1.displayPath) == .orderedAscending
        }

        // LAYER 5: System Records (TCC & cfprefsd)
        if profile.hasValidBundleID && metadata.bundleID.contains(".") && !Guardrail.blocked(metadata.bundleID) {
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

        return Integrations.prepare(results,metadata)
    }

    private static func scanReceiptsAndBOM(
        metadata: AppMetadata,
        profile: TokenProfile,
        home: String,
        protectedContainers: Set<String>,
        canonicalKey: (String) -> String,
        isCoveredByCapturedDir: (String) -> Bool,
        addFileItem: (String, RemnantCategory) -> Void
    ) {
        let fm = FileManager.default
        let receiptsDir = "/var/db/receipts"
        guard let receiptEntries = try? fm.contentsOfDirectory(atPath: receiptsDir) else { return }

        let isAppleApp = profile.lowerID.hasPrefix("com.apple.")
        var matchedBaseNames = Set<String>()
        var vendorCandidateBOMs: [String] = []

        for entry in receiptEntries {
            let lower = entry.lowercased()
            if !isAppleApp && lower.hasPrefix("com.apple.") { continue }
            let isBOM = lower.hasSuffix(".bom")
            let isPlist = lower.hasSuffix(".plist")
            guard isBOM || isPlist else { continue }

            let baseName = (entry as NSString).deletingPathExtension
            if profile.matchesApp(entry) || profile.matchesApp(baseName) {
                matchedBaseNames.insert(baseName)
            } else if isBOM, let vPrefix = profile.vendorDomainPrefix, lower.hasPrefix(vPrefix) {
                vendorCandidateBOMs.append(baseName)
            }
        }

        let appCanon = canonicalKey(metadata.appURL.path)
        var bomOutputCache: [String: (prefix: String, lines: [String])] = [:]

        func readBOM(baseName: String) -> (prefix: String, lines: [String])? {
            if let cached = bomOutputCache[baseName] { return cached }
            let bomPath = (receiptsDir as NSString).appendingPathComponent(baseName + ".bom")
            guard fm.isReadableFile(atPath: bomPath) else { return nil }

            let plistPath = (receiptsDir as NSString).appendingPathComponent(baseName + ".plist")
            var installPrefix = "/"
            if let dict = NSDictionary(contentsOfFile: plistPath) as? [String: Any],
               let rawPref = dict["InstallPrefixPath"] as? String {
                let trimmed = rawPref.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
                installPrefix = trimmed.isEmpty ? "/" : "/" + trimmed
            }

            let (status, out) = runCommandCapture("/usr/bin/lsbom", ["-f", "-l", "-s", bomPath])
            guard status == 0 && !out.isEmpty else { return nil }
            let lines = out.split(whereSeparator: \.isNewline).map(String.init)
            let parsed = (installPrefix, lines)
            bomOutputCache[baseName] = parsed
            return parsed
        }

        func resolveBOMLine(_ rawLine: String, prefix: String) -> String? {
            var rel = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if rel.isEmpty || rel == "." { return nil }
            if rel.hasPrefix("./") {
                rel.removeFirst(2)
            } else if rel.hasPrefix("/") {
                rel.removeFirst()
            }
            guard !rel.isEmpty else { return nil }
            let joined = prefix == "/" ? ("/" + rel) : (prefix + "/" + rel)
            return (joined as NSString).standardizingPath
        }

        // Verify vendor-prefix candidate BOMs by checking if they actually installed the selected .app
        let appMarkerPrefix = appCanon + "/"
        for candidateBase in vendorCandidateBOMs where !matchedBaseNames.contains(candidateBase) {
            guard let bom = readBOM(baseName: candidateBase) else { continue }
            let installsTargetApp = bom.lines.contains { line in
                guard let resolved = resolveBOMLine(line, prefix: bom.prefix) else { return false }
                return resolved == metadata.appURL.path
                    || resolved.hasPrefix(metadata.appURL.path + "/")
                    || resolved.hasPrefix(appMarkerPrefix)
            }
            if installsTargetApp {
                matchedBaseNames.insert(candidateBase)
            }
        }

        for baseName in matchedBaseNames.sorted() {
            let bomPath = (receiptsDir as NSString).appendingPathComponent(baseName + ".bom")
            let plistPath = (receiptsDir as NSString).appendingPathComponent(baseName + ".plist")
            if fm.fileExists(atPath: bomPath) {
                addFileItem(bomPath, .receipt)
            }
            if fm.fileExists(atPath: plistPath) {
                addFileItem(plistPath, .receipt)
            }

            guard let bom = readBOM(baseName: baseName) else { continue }

            // Track which .app bundles have their root Contents/Info.plist inside this BOM
            var ownedAppsInBOM = Set<String>()
            var resolvedPaths: [String] = []
            resolvedPaths.reserveCapacity(bom.lines.count)

            for line in bom.lines {
                guard let full = resolveBOMLine(line, prefix: bom.prefix) else { continue }
                resolvedPaths.append(full)
                if full.hasSuffix(".app/Contents/Info.plist") {
                    let appRoot = String(full.dropLast("/Contents/Info.plist".count))
                    ownedAppsInBOM.insert(appRoot)
                }
            }

            for fullPath in resolvedPaths {
                // Quick skip if already under target app or already-captured directory
                if fullPath == metadata.appURL.path || fullPath.hasPrefix(metadata.appURL.path + "/") {
                    continue
                }
                let canon = canonicalKey(fullPath)
                if isCoveredByCapturedDir(canon) { continue }

                let targetPath = collapseBOMBundlePath(fullPath, ownedAppsInBOM: ownedAppsInBOM)
                guard isSafeTargetPath(targetPath, home: home, protectedContainers: protectedContainers) else {
                    continue
                }
                let targetCanon = canonicalKey(targetPath)
                if isCoveredByCapturedDir(targetCanon) { continue }

                if fm.fileExists(atPath: targetPath) || (try? fm.attributesOfItem(atPath: targetPath)) != nil {
                    let cat: RemnantCategory = (targetPath.contains("/LaunchAgents/")
                        || targetPath.contains("/LaunchDaemons/")
                        || targetPath.contains("/PrivilegedHelperTools/")) ? .service : .library
                    addFileItem(targetPath, cat)
                }
            }
        }
    }

    private static func collapseBOMBundlePath(_ fullPath: String, ownedAppsInBOM: Set<String>) -> String {
        let components = fullPath.split(separator: "/").map(String.init)
        var built = ""
        for comp in components {
            built += "/" + comp
            let ext = (comp as NSString).pathExtension.lowercased()
            guard bundleExtensions.contains(ext) else { continue }
            if ext == "app" {
                // Only collapse to a .app if this BOM actually installed that .app itself
                if ownedAppsInBOM.contains(built) {
                    return built
                }
                continue
            }
            return built
        }
        return fullPath
    }

    private static func plistReferencesApp(
        atPath plistPath: String,
        profile: TokenProfile,
        appRawLower: String,
        appResolvedLower: String,
        capturedLowerDirs: [String]
    ) -> Bool {
        guard let dict = NSDictionary(contentsOfFile: plistPath) as? [String: Any] else { return false }
        if let label = (dict["Label"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !label.isEmpty, profile.matchesApp(label) || profile.vendorKey(label) {
            return true
        }
        if let assoc = dict["AssociatedBundleIdentifiers"] {
            let ids: [String]
            if let single = assoc as? String { ids = [single] }
            else if let arr = assoc as? [String] { ids = arr }
            else { ids = [] }
            if ids.contains(where: { profile.matchesApp($0) }) { return true }
        }
        var execCandidates: [String] = []
        if let prog = dict["Program"] as? String { execCandidates.append(prog) }
        if let progArgs = dict["ProgramArguments"] as? [String] {
            for arg in progArgs {
                execCandidates.append(arg)
            }
        }
        for arg in execCandidates {
            let l = arg.lowercased()
            if l.split(separator:"/").contains(where:{profile.vendorKey(String($0)) || profile.matchesApp(String($0))}) { return true }
            if l.hasPrefix(appRawLower+"/") || l.hasPrefix(appResolvedLower+"/") { return true }
            for dir in capturedLowerDirs where l.hasPrefix(dir + "/") { return true }
            for bid in profile.allBundleIDs where l.hasSuffix("/" + bid) { return true }
        }
        return false
    }

    private static func scanVarFolders(matchesItem: (String) -> Bool, addFileItem: (String) -> Void) {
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
                        if sub == "T", matchesItem(item), let files = try? fm.contentsOfDirectory(atPath:targetDir+"/"+item),
                           files.contains(where:{$0.lowercased().hasSuffix(".log")}) {continue}
                        if matchesItem(item) {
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
        "", "/", "/Applications", "/Applications/Utilities", "/Library", "/System", "/Users",
        "/var", "/private", "/private/var", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib",
        "/usr/local", "/usr/local/bin", "/usr/local/lib", "/usr/local/share",
        "/bin", "/sbin", "/etc", "/private/etc", "/tmp", "/private/tmp", "/opt",
        NSHomeDirectory(), (NSHomeDirectory() as NSString).appendingPathComponent("Library"),
        (NSHomeDirectory() as NSString).appendingPathComponent("Applications")
    ]

    private static func isSafeToDelete(_ path: String) -> Bool {
        let trimmed = (path as NSString).standardizingPath
        if forbiddenExactPaths.contains(trimmed) { return false }
        if trimmed.hasPrefix("/System/")
            || trimmed.hasPrefix("/usr/bin/")
            || trimmed.hasPrefix("/usr/sbin/")
            || trimmed.hasPrefix("/usr/lib/")
            || trimmed.hasPrefix("/bin/")
            || trimmed.hasPrefix("/sbin/") {
            return false
        }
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
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return (proc.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    static func execute(metadata: AppMetadata?, items: [RemnantItem]) -> Result {
        let selected = items.filter { $0.isSelected && $0.selectable }
        guard !selected.isEmpty else { return Result(deletedCount: 0, freedBytes: 0, errors: []) }

        let fm = FileManager.default
        let home = NSHomeDirectory()
        let uid = getuid()
        var deletedCount = 0
        var freedBytes: Int64 = 0
        var errors: [String] = []

        // 1. Terminate running target application
        for item in selected {
            if let path = item.filePath, item.serviceLabel != "Boş klasör", item.category != .appBundle, Integrations.personal(path) {
                return Result(deletedCount:0,freedBytes:0,errors:["Kişisel veri içerebilecek konum korundu."])
            }
            if let path = item.filePath, !Guardrail.treeSafe(path) || !isSafeToDelete(path) {
                return Result(deletedCount:0,freedBytes:0,errors:["Güvenlik denetimi başarısız. Yeniden tarayın."])
            }
        }
        let deletingApp = selected.contains{$0.category == .appBundle}
        let cask = deletingApp ? metadata.flatMap{Integrations.cask($0)} : nil
        func failure(_ why:String)->Result {Result(deletedCount:deletedCount,freedBytes:freedBytes,errors:errors+[why])}
        if let app = metadata {
            if let cask = cask, !cask.safe {return failure("Homebrew kaldırma adımları güvenle doğrulanamadı.")}
            let duplicate = Integrations.otherCopy(app)
            for row in selected {
                if let reason = Integrations.reason(row,app:app,duplicate:duplicate) {return failure(reason)}
            }
            if deletingApp {
                guard let live = try? DeepScanner.readMetadata(for:app.appURL),live.bundleID == app.bundleID else {return failure("Uygulama değişti. Tekrar tarayın.")}
                guard terminateRunningApp(metadata:app) else {return failure("Uygulama kapanmadı. Çalışmanızı kaydedip uygulamayı kapatın.")}
            }
        }

        var rootShellParts: [String] = []
        var rootQueuedFiles: [(path: String, size: Int64)] = []

        // 2. Stop selected LaunchAgents / LaunchDaemons
        for item in selected {
            guard let path = item.filePath, path.hasSuffix(".plist"),
                  Background.roots.prefix(3).contains((path as NSString).deletingLastPathComponent),
                  let label = NSDictionary(contentsOfFile:path)?["Label"] as? String else {continue}
            let gui = "gui/\(uid)"
            if path.hasPrefix(home+"/") {
                let target = gui+"/"+label
                if runProcess("/bin/launchctl",["print",target]).0 == 0 &&
                    runProcess("/bin/launchctl",["bootout",gui,path]).0 != 0 &&
                    runProcess("/bin/launchctl",["print",target]).0 == 0 {
                    return Result(deletedCount:0,freedBytes:0,errors:["Servis durdurulamadı: "+label])
                }
            } else {
                for domain in path.contains("/LaunchAgents/") ? ["system",gui] : ["system"] {
                    let check = "/bin/launchctl print "+shellQuote(domain+"/"+label)+" >/dev/null 2>&1"
                    rootShellParts.append("if "+check+"; then /bin/launchctl bootout "+domain+" "+shellQuote(path)+" || exit 1; fi")
                }
            }
        }

        if let app = metadata, deletingApp {
            for (domain,id) in Integrations.loadedEmbedded(app) {
                let target = domain+"/"+id
                if domain == "system" {
                    let owner = shellQuote(app.appURL.path+"/Contents/")
                    let guardCommand = "/bin/launchctl print "+shellQuote(target)+" | /usr/bin/grep -Fq -- "+owner+" || exit 1"
                    rootShellParts.append(guardCommand+"; /bin/launchctl bootout "+shellQuote(target)+" || exit 1")
                } else if runProcess("/bin/launchctl",["bootout",target]).0 != 0 && runProcess("/bin/launchctl",["print",target]).0 == 0 {
                    return failure("Gömülü servis durdurulamadı · "+id)
                }
            }
        }
        // 3. Delete user-writable files directly, queue root files
        for item in selected {
            guard let path = item.filePath else { continue }
            guard isSafeToDelete(path) else {
                errors.append("Güvenlik engeli: \(path)")
                continue
            }

            if item.category == .appBundle {continue}
            if item.requiresRootHint && !path.hasPrefix(home+"/") {
                rootQueuedFiles.append((path, item.sizeBytes))
                continue
            }

        }

        if let app = metadata {
            for item in selected {
                guard let action = item.systemAction else {continue}
                switch action {
                case .resetTCC(let id):
                    guard Integrations.valid(id), id == app.bundleID || app.embeddedBundleIDs.contains(id) else {return failure("Geçersiz izin hedefi.")}
                    if runProcess("/usr/bin/tccutil",["reset","All",id]).0 == 0 {deletedCount += 1}
                    else {errors.append("Gizlilik izni sıfırlanamadı · "+id)}
                case .deleteDefaults(let id):
                    guard id == app.bundleID && Integrations.valid(id) else {return failure("Geçersiz tercih hedefi.")}
                    if runProcess("/usr/bin/defaults",["delete",id]).0 == 0 {deletedCount += 1}
                    else if runProcess("/usr/bin/defaults",["read",id]).0 == 0 {errors.append("Tercihler temizlenemedi · "+id)}
                case .removeLogin(let path):
                    if Integrations.removeLogin(path) {deletedCount += 1}
                    else {errors.append("Oturum kaydı sistem tarafından kaldırılamadı · "+path)}
                case .cron(let hash):
                    if Integrations.removeCron(hash,app) {deletedCount += 1}
                    else {errors.append("Zamanlama değişti veya yazma izni yok.")}
                }
            }
        }
        if cask == nil, let app = selected.first(where:{$0.category == .appBundle && $0.requiresRootHint}), let path = app.filePath {
            rootQueuedFiles.append((path,app.sizeBytes))
        }
        // 4. Single elevated root command via osascript (Touch ID / Password once)
        if !rootQueuedFiles.isEmpty {
            for entry in rootQueuedFiles {
                var st = stat()
                guard lstat(entry.path,&st) == 0 else {return Result(deletedCount:deletedCount,freedBytes:freedBytes,errors:["Dosya değişti, yeniden tarayın."])}
                let canonical = String(st.st_dev)+":"+String(st.st_ino)
                rootShellParts.insert("test \"$(/usr/bin/stat -f %d:%i "+shellQuote(entry.path)+")\" = "+shellQuote(canonical)+" || exit 1",at:0)
            }
            let empty = Set(selected.filter{$0.serviceLabel == "Boş klasör"}.compactMap{$0.filePath})
            for entry in rootQueuedFiles {
                let command = empty.contains(entry.path) ? "/bin/rmdir " : "/bin/rm -rf -- "
                rootShellParts.append(command + shellQuote(entry.path) + " || exit 1")
            }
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
            if status != 0 {
                let cleanErr = output.trimmingCharacters(in: .whitespacesAndNewlines)
                return failure(cleanErr.isEmpty ? "Yönetici yetkisi verilmedi, sistem dosyaları atlandı." : cleanErr)
            }
        }

        if let c = cask, let app = metadata {
            guard Integrations.uninstall(c,app) else {return failure("Homebrew kaldırmayı tamamlayamadı · "+c.token)}
            deletedCount += 1
            freedBytes += selected.first{$0.category == .appBundle}?.sizeBytes ?? 0
        }
        for item in selected {
            if cask != nil && item.category == .appBundle {continue}
            guard let path = item.filePath, !item.requiresRootHint || path.hasPrefix(home+"/") else {continue}
            guard Guardrail.treeSafe(path) else {errors.append("Dosya değişti: "+path);continue}
            do {
                if item.serviceLabel == "Boş klasör" {
                    guard rmdir(path) == 0 else {throw CocoaError(.fileWriteUnknown)}
                } else if item.serviceLabel == "Geçici" {
                    guard AdditionalResidues.logOnly(path) else {throw CocoaError(.fileWriteUnknown)}
                    for entry in try fm.contentsOfDirectory(atPath:path) {
                        guard entry.lowercased().hasSuffix(".log"), unlink(path+"/"+entry) == 0 else {throw CocoaError(.fileWriteUnknown)}
                    }
                    guard rmdir(path) == 0 else {throw CocoaError(.fileWriteUnknown)}
                } else if item.serviceLabel == "Günlük" {
                    guard unlink(path) == 0 else {throw CocoaError(.fileWriteUnknown)}
                } else {try fm.removeItem(atPath: path)}
                deletedCount += 1
                freedBytes += item.sizeBytes
            } catch {
                errors.append(error.localizedDescription)
            }
        }

        return Result(deletedCount: deletedCount, freedBytes: freedBytes, errors: errors)
    }

    private static func terminateRunningApp(metadata: AppMetadata) -> Bool {
        var targets: [NSRunningApplication] = []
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

        guard !targets.isEmpty else { return true }
        for app in targets where !app.isTerminated {
            app.terminate()
        }
        for _ in 0..<10 {
            if targets.allSatisfy({ $0.isTerminated }) { break }
            usleep(100_000)
        }
        return targets.allSatisfy{$0.isTerminated}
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
    private let modes = NSSegmentedControl(labels:["Uygulama Kaldır","Oturum Açma Öğeleri","Kalıntı Bul"],trackingMode:.selectOne,target:nil,action:nil)
    private let filters = NSSegmentedControl(labels:["Tümü","Sadece Kalıntılar","Aktif Çalışanlar"],trackingMode:.selectOne,target:nil,action:nil)
    private let refresh = NSButton(title:"Yenile",target:nil,action:nil)
    private let orphanButton = NSButton(title:"Kalıntıları Seç",target:nil,action:nil)
    private var background:Bool {modes.selectedSegment == 1}
    private var finding:Bool {modes.selectedSegment == 2}
    private var lastMode = 0
    private let queryField = NSSearchField()
    private let searchButton = NSButton(title:"Tara",target:nil,action:nil)
    private let autoButton = NSButton(title:"Otomatik Tara",target:nil,action:nil)
    @objc private func autoFind() {
        queryField.stringValue = ""
        findFiles()
    }
    @objc private func findFiles() {
        guard finding, !isBusy else {return}
        let query = queryField.stringValue.trimmingCharacters(in:.whitespacesAndNewlines)
        items = []
        tableView.reloadData()
        cleanButton.isEnabled = false
        totalSizeLabel.stringValue = ""
        if !query.isEmpty && ResidueSearch.key(query).isEmpty {
            countLabel.stringValue = "Uygulama veya üretici adı girin"
            return
        }
        setBusy(true,statusText:"Taranıyor…")
        DispatchQueue.global(qos:.userInitiated).async {
            let rows = ResidueSearch.scan(query).filter{item in
                guard let path = item.filePath, item.selectable else {return false}
                return !Integrations.personal(path) || (item.serviceLabel == "Boş klasör" && (try? FileManager.default.contentsOfDirectory(atPath:path))?.isEmpty == true)
            }
            DispatchQueue.main.async {
                self.items = rows
                self.setBusy(false,statusText: (query.isEmpty ? "Otomatik tarama" : "Arama")+" · "+String(rows.count)+" eşleşme")
                self.tableView.tableColumns[2].minWidth = rows.reduce(CGFloat(320)) {w,r in
                    max(w,ceil((r.serviceName as NSString).size(withAttributes:[.font:NSFont.boldSystemFont(ofSize:14)]).width)+130)
                }
                self.tableView.sizeToFit()
                self.tableView.reloadData()
                if !rows.isEmpty {self.tableView.scrollRowToVisible(0)}
                self.updateFooter()
            }
        }
    }
    private var btmEntries = [LoginInventory.Entry]()
    private let macRecords = NSButton(title:"macOS Kayıtlarını Oku…",target:nil,action:nil)
    @objc private func loadMacRecords() {
        guard background && !isBusy else {return}
        setBusy(true,statusText:"macOS kayıtları okunuyor…")
        DispatchQueue.global(qos:.userInitiated).async {
            let entries = LoginInventory.readBTM()
            DispatchQueue.main.async {
                if let entries = entries {
                    self.btmEntries = entries
                    self.macRecords.title = "macOS Kaydını Yenile…"
                    self.reloadServices()
                } else {
                    self.setBusy(false,statusText:"Ek kayıtlar okunamadı")
                    self.updateFooter()
                    self.showAlert(style:.warning,title:"macOS kayıtları alınamadı",message:"İzin verilmedi veya kayıtlar okunamadı. Mevcut liste korundu.")
                }
            }
        }
    }
    private var records:[RemnantItem] = []
    private var saved:[RemnantItem] = []

    @objc private func modeChanged() {
        if lastMode == 0 {saved = items}
        lastMode = modes.selectedSegment
        let listing = background || finding
        dropZone.isHidden = listing
        for c in [queryField,searchButton,autoButton] as [NSControl] {c.isHidden = !finding}
        toggleAllCheckbox.isHidden = finding
        cleanButton.isHidden = false
        tableView.tableColumns[0].isHidden = false
        filters.isHidden = !background
        refresh.isHidden = !background
        orphanButton.isHidden = !background
        macRecords.isHidden = !background
        tableView.enclosingScrollView?.hasHorizontalScroller = listing
        let status = tableView.tableColumns[1], size = tableView.tableColumns[3]
        status.minWidth = listing ? 88 : 115
        status.maxWidth = listing ? 88 : 165
        status.width = listing ? 88 : 135
        size.minWidth = listing ? 112 : 80
        size.width = listing ? 112 : 95
        tableView.tableColumns[2].minWidth = 260
        tableView.sizeToFit()
        tableView.rowHeight = listing ? 62 : 42
        tableView.tableColumns[1].title = listing ? "Durum" : "Kategori"
        tableView.tableColumns[2].title = listing ? "Uygulama ve servis" : "Dosya Yolu / İşlem"
        tableView.tableColumns[3].title = listing ? "Boyut" : "Boyut"
        cleanButton.title = listing ? "Seçilenleri Temizle" : "Temizle (Kökten Kazı)"
        if finding {
            cleanButton.title = "Seçilenleri Sil"
            tableView.tableColumns[1].title = "Tür"
            tableView.tableColumns[2].title = "Eşleşen öğeler"
            findFiles()
        } else if background {reloadServices()}
        else {
            items = saved
            countLabel.stringValue = currentMetadata?.title ?? "Henüz uygulama seçilmedi"
            tableView.reloadData()
            updateFooter()
        }
    }

    @objc private func reloadServices() {
        items = []
        tableView.reloadData()
        setBusy(true,statusText:"Arka plan kayıtları taranıyor…")
        let extra = btmEntries
        DispatchQueue.global(qos:.userInitiated).async {
            let found = LoginInventory.scan(extra:extra)
            DispatchQueue.main.async {
                self.records = found.sorted { a,b in
                    if a.rank != b.rank {return a.rank < b.rank}
                    if a.serviceName != b.serviceName {return a.serviceName.localizedStandardCompare(b.serviceName) == .orderedAscending}
                    return a.serviceLabel.localizedStandardCompare(b.serviceLabel) == .orderedAscending
                }
                self.setBusy(false,statusText:"")
                self.applyFilter()
            }
        }
    }

    @objc private func applyFilter() {
        let choice = filters.selectedSegment
        items = records.filter{choice == 0 || (choice == 1 ? $0.orphan : $0.active)}
        let count = items.filter{$0.orphan}.count
        countLabel.stringValue = String(items.count)+" kayıt · "+String(count)+" kalıntı"
        let width = items.reduce(CGFloat(300)) { result, item in
            let subtitle = (item.subtitle as NSString).size(withAttributes:[.font:NSFont.systemFont(ofSize:11.5)]).width
            let title = (item.serviceName as NSString).size(withAttributes:[.font:NSFont.boldSystemFont(ofSize:14)]).width
            return max(result,ceil(subtitle)+18,ceil(title)+126)
        }
        tableView.tableColumns[2].minWidth = width
        tableView.sizeToFit()
        tableView.reloadData()
        if !items.isEmpty {tableView.scrollRowToVisible(0)}
        updateFooter()
    }

    private func cleanServices() {
        let deletingFiles = finding
        let snapshot = items.filter{$0.isSelected && $0.selectable && $0.filePath != nil}
        guard !snapshot.isEmpty else {return}
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "Seçilen kayıtlar silinsin mi?"
        alert.informativeText = "Servisler durdurulacak. Destek klasörleri korunacak. Ana uygulama eşleşmesi tahminidir."
        if deletingFiles {
            alert.messageText = String(snapshot.count)+" öğe kalıcı olarak silinsin mi?"
            alert.informativeText = "Seçilen klasörler tüm içerikleriyle silinir. Bazı dosyaları başka uygulamalar kullanıyor olabilir."
            if snapshot.contains(where:{$0.category == .service}) {alert.informativeText += " Seçilen servisler durdurulur."}
            if snapshot.contains(where:{$0.requiresRootHint}) {alert.informativeText += " Yönetici izni gerekir."}
        }
        let scroll = NSScrollView(frame:NSRect(x:0,y:0,width:520,height:180))
        let view = NSTextView(frame:scroll.bounds)
        view.isEditable = false
        view.textContainer?.widthTracksTextView = true
        view.font = .monospacedSystemFont(ofSize:12,weight:.regular)
        view.isVerticallyResizable = true
        view.string = snapshot.compactMap{$0.filePath}.joined(separator:"\n")
        scroll.documentView = view
        scroll.hasVerticalScroller = true
        alert.accessoryView = scroll
        alert.addButton(withTitle:"Vazgeç")
        alert.addButton(withTitle:"Sil").hasDestructiveAction = true
        alert.beginSheetModal(for:window) { response in
            guard response == .alertSecondButtonReturn else {return}
            self.setBusy(true,statusText:"Temizleniyor…")
            DispatchQueue.global(qos:.userInitiated).async {
                let result = deletingFiles ? ResidueSearch.remove(snapshot) : RemovalEngine.execute(metadata:nil,items:snapshot)
                DispatchQueue.main.async {
                    self.saved.removeAll{item in snapshot.contains{$0.filePath == item.filePath && !FileManager.default.fileExists(atPath:item.filePath ?? "")}}
                    if deletingFiles {
                        self.items.removeAll{$0.filePath != nil && !FileManager.default.fileExists(atPath:$0.displayPath)}
                        self.setBusy(false,statusText:String(self.items.count)+" eşleşme")
                        self.tableView.reloadData()
                        self.updateFooter()
                        if result.errors.isEmpty {
                            self.showAlert(style:.informational,title:"Silme tamamlandı",message:String(result.deletedCount)+" öğe silindi.")
                        }
                    } else {self.reloadServices()}
                    if !result.errors.isEmpty {self.showAlert(style:.warning,title:"Temizlik tamamlanamadı",message:result.errors.joined(separator:"\n"))}
                }
            }
        }
    }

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
        window.title = "Kazıgeç v0.3.6"
        window.minSize = NSSize(width: 820, height: 440)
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

        orphanButton.target = self
        orphanButton.action = #selector(selectOrphans)
        orphanButton.isHidden = true
        macRecords.isHidden = true
        macRecords.target = self
        macRecords.action = #selector(loadMacRecords)
        macRecords.toolTip = "Ek arka plan kayıtlarını yönetici izniyle okur. Sistem ayarları değişmez."
        let listHeaderStack = NSStackView(views: [toggleAllCheckbox, orphanButton, macRecords, queryField, searchButton, autoButton, spinner, NSView(), countLabel])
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
        tableView.rowHeight = 42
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
        modes.selectedSegment = 0
        filters.selectedSegment = 0
        modes.target = self
        modes.action = #selector(modeChanged)
        filters.target = self
        filters.action = #selector(applyFilter)
        refresh.target = self
        refresh.action = #selector(reloadServices)
        filters.isHidden = true
        refresh.isHidden = true
        queryField.placeholderString = "Uygulama veya üretici, ör. Logitech"
        queryField.sendsSearchStringImmediately = false
        queryField.sendsWholeSearchString = true
        queryField.widthAnchor.constraint(greaterThanOrEqualToConstant:240).isActive = true
        for c in [queryField,searchButton,autoButton] as [NSControl] {
            c.isHidden = true
            c.target = self
            c.action = #selector(findFiles)
        }
        autoButton.action = #selector(autoFind)
        let navigation = NSStackView(views:[modes,NSView(),filters,refresh])
        navigation.spacing = 6
        let mainStack = NSStackView(views: [navigation,fdaBanner, dropZone, listHeaderStack, scrollView, footerStack])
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

            navigation.widthAnchor.constraint(equalTo:mainStack.widthAnchor),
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
        guard !isBusy, !background, !finding else { return }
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
        guard !isBusy, !background, !finding else { return }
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
                    let protectedCount = found.filter{!$0.selectable}.count
                    self.setBusy(false, statusText: "\(found.count) öğe · \(protectedCount) korumalı veya bilgi amaçlı")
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
        for i in items.indices where items[i].selectable {
            items[i].isSelected = shouldSelect
        }
        tableView.reloadData()
        updateFooter()
    }

    @objc private func rowCheckboxToggled(_ sender: NSButton) {
        let row = sender.tag
        guard items.indices.contains(row),items[row].selectable else { return }
        guard !isBusy else {return}
        items[row].isSelected = (sender.state == .on)
        if items[row].category == .receipt {
            let base = (items[row].displayPath as NSString).deletingPathExtension
            for i in items.indices where items[i].selectable && items[i].category == .receipt && (items[i].displayPath as NSString).deletingPathExtension == base {
                items[i].isSelected = sender.state == .on
            }
            tableView.reloadData()
        }
        updateFooter()
    }

    @objc private func tableDoubleClicked() {
        let row = tableView.clickedRow
        guard items.indices.contains(row), let path = items[row].filePath ?? items[row].revealPath else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    @objc private func cleanTapped() {
        if (finding || background) && !isBusy {cleanServices();return}
        guard !isBusy, let metadata = currentMetadata else { return }
        let allRows = items
        let selected = allRows.filter { $0.isSelected && $0.selectable }
        guard !selected.isEmpty else { return }

        let totalBytes = selected.reduce(Int64(0)) { $0 + $1.sizeBytes }
        let sizeStr = byteFormatter.string(fromByteCount: totalBytes)

        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "\"\(metadata.title)\" kökten kazınsın mı?"
        alert.informativeText = "Seçili \(selected.count) öğe (\(sizeStr)) sistemden kalıcı olarak silinecek, açıksa uygulama kapatılacak ve seçili servis/izin kayıtları sıfırlanacak."
        alert.informativeText += "\nDerin doğrulama, seçilen yolları ve uygulama kimliğine ait yeni kullanıcı önbelleklerini, günlükleri, tercihleri ve oturum durumunu tekrar temizler. Seçilmeyenler korunur."
        let scroll = NSScrollView(frame:NSRect(x:0,y:0,width:520,height:220))
        let paths = NSTextView(frame:scroll.bounds)
        paths.isEditable = false
        paths.isVerticallyResizable = true
        paths.textContainer?.widthTracksTextView = true
        paths.font = .monospacedSystemFont(ofSize:12,weight:.regular)
        paths.string = selected.map{ $0.kind + ($0.requiresRootHint ? " · Yönetici" : "") + "\n" + $0.displayPath }.joined(separator:"\n\n")
        if selected.contains(where:{$0.category == .appBundle}) {
            let indirect = allRows.filter{["Homebrew","Gömülü servis","Sistem uzantısı"].contains($0.serviceLabel)}
            for record in indirect {paths.string += "\n\n"+record.kind+"\n"+record.displayPath}
        }
        scroll.documentView = paths
        scroll.hasVerticalScroller = true
        alert.accessoryView = scroll
        alert.informativeText += "\nKorumalı öğeler ve Anahtar Zinciri silinmez. macOS ek izin isteyebilir."
        alert.addButton(withTitle:"Vazgeç")
        let confirmBtn = alert.addButton(withTitle:"Kökten Kazı")
        confirmBtn.hasDestructiveAction = true

        alert.beginSheetModal(for: window) { [weak self] response in
            guard response == .alertSecondButtonReturn, let self = self else { return }
            self.performRemoval(metadata: metadata, snapshot:allRows)
        }
    }

    private func performRemoval(metadata: AppMetadata, snapshot:[RemnantItem]) {
        setBusy(true, statusText: "\"\(metadata.title)\" kaldırılıyor…")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let context = DeepVerification.Context(metadata,snapshot)
            let res = ResidueSearch.remove(snapshot,metadata:metadata)
            DispatchQueue.main.async { [weak self] in
                self?.countLabel.stringValue = "Derin doğrulama · Kalan öğeler taranıyor…"
            }
            let report = DeepVerification.verify(context,initial:res)
            DispatchQueue.main.async {
                guard let self = self else {return}
                self.items = report.remaining
                if !self.items.contains(where:{$0.selectable}) {
                    self.currentMetadata = nil
                    self.dropZone.updateSelectedApp(nil)
                }
                self.setBusy(false,statusText:"Derin doğrulama · "+String(report.reasons.count)+" bulgu")
                self.tableView.reloadData()
                self.updateFooter()
                self.showVerification(report)
            }
        }
    }

    private func showVerification(_ report:DeepVerification.Report) {
        let alert = NSAlert()
        let clean = report.errors.isEmpty && report.reasons.isEmpty
        alert.alertStyle = report.errors.isEmpty ? .informational : .warning
        alert.messageText = clean ? "Derin doğrulama · Kalıntı bulunamadı" : "Derin doğrulama · İnceleme raporu"
        alert.informativeText = "Tamamlanan işlem: "+String(report.deleted)+" · "+byteFormatter.string(fromByteCount:report.bytes)+"\nEk temizlik: "+String(report.retried)+" · Bulgu: "+String(report.reasons.count)+"\nSonuçlar erişilebilen konumlarla sınırlıdır."
        if !clean {
            let scroll = NSScrollView(frame:NSRect(x:0,y:0,width:520,height:230))
            let text = NSTextView(frame:scroll.bounds)
            text.isEditable = false
            text.isVerticallyResizable = true
            text.textContainer?.widthTracksTextView = true
            text.font = .systemFont(ofSize:13)
            text.string = (report.reasons + report.errors.map{"Hata · "+$0}).joined(separator:"\n\n")
            scroll.documentView = text
            scroll.hasVerticalScroller = true
            alert.accessoryView = scroll
        }
        alert.addButton(withTitle:"Tamam")
        alert.beginSheetModal(for:window)
    }

    private func setBusy(_ busy: Bool, statusText: String) {
        isBusy = busy
        orphanButton.isEnabled = false
        for c in [modes,filters,refresh,macRecords,queryField,searchButton,autoButton] as [NSControl] {c.isEnabled = !busy}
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
        if finding {
            let selected = items.filter{$0.isSelected}
            cleanButton.isEnabled = !isBusy && !selected.isEmpty
            let bytes = (selected.isEmpty ? items : selected).reduce(Int64(0)){$0+$1.sizeBytes}
            let prefix = selected.isEmpty ? "Toplam" : String(selected.count)+" öğe seçildi"
            totalSizeLabel.stringValue = items.isEmpty ? "Silinebilir eşleşme bulunamadı" : prefix+" · "+byteFormatter.string(fromByteCount:bytes)
            if selected.contains(where:{$0.category == .receipt}) {
                totalSizeLabel.stringValue += " · Kurulum kayıtları birlikte seçilir"
            }
            return
        }
        let available = items.filter{$0.selectable}
        let selectedItems = items.filter { $0.isSelected }
        let totalBytes = selectedItems.reduce(Int64(0)) { $0 + $1.sizeBytes }
        totalSizeLabel.stringValue = "Seçili Boyut: \(byteFormatter.string(fromByteCount: totalBytes))  (\(selectedItems.count)/\(available.count) öğe)"

        if background && selectedItems.isEmpty {
            totalSizeLabel.stringValue = "Gömülü yardımcıların kaydı doğrulanmamış olabilir."
        }
        orphanButton.isEnabled = background && !isBusy && items.contains{$0.orphan}
        toggleAllCheckbox.isEnabled = !available.isEmpty && !isBusy
        if available.isEmpty {
            toggleAllCheckbox.state = .off
        } else if selectedItems.count == available.count {
            toggleAllCheckbox.state = .on
        } else if selectedItems.isEmpty {
            toggleAllCheckbox.state = .off
        } else {
            toggleAllCheckbox.allowsMixedState = true
            toggleAllCheckbox.state = .mixed
        }
        if selectedItems.count == available.count || selectedItems.isEmpty {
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

        if !item.selectable && colID.rawValue == "check" {return nil}
        if (background || finding) && colID.rawValue != "check" {return serviceCell(item,column:colID.rawValue,row:row)}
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
            let badge = NSTextField(labelWithString: " "+(item.protection == nil ? item.kind : "Korunuyor")+" ")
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
            let tf = NSTextField(labelWithString: item.displayPath + (item.protection.map{"\n"+$0} ?? ""))
            tf.font = item.filePath != nil
                ? .monospacedSystemFont(ofSize: 11.5, weight: .regular)
                : .systemFont(ofSize: 12, weight: .medium)
            tf.textColor = .labelColor
            tf.usesSingleLineMode = false
            tf.maximumNumberOfLines = 2
            tf.lineBreakMode = .byCharWrapping
            tf.toolTip = (item.protection.map{$0+"\n"} ?? "") + (item.requiresRootHint ? "Yönetici izni gerekiyor\n" : "") + item.displayPath + (item.support.map{"\nDestek: "+$0} ?? "")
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
            let text = item.filePath != nil ? byteFormatter.string(fromByteCount: item.sizeBytes + item.extra) : "—"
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

private final class LoginRow: NSTableRowView {
    var warm = false
    override func drawBackground(in dirtyRect: NSRect) {
        super.drawBackground(in: dirtyRect)
        guard warm else { return }
        NSColor.systemOrange.withAlphaComponent(0.085).setFill()
        bounds.fill()
        NSColor.systemOrange.withAlphaComponent(0.85).setFill()
        NSRect(x:0,y:3,width:3,height:bounds.height-6).fill()
    }
}

private extension RemnantItem {
    var serviceName: String {
        let name = serviceApp.hasSuffix(".app") ? String(serviceApp.dropLast(4)) : serviceApp
        if !loginSource.isEmpty {return name}
        if name == "LogiOptionsPlus" {return "Logi Options+"}
        if name == "LogiRightSightForWebcams" {return "Logi RightSight"}
        if name.contains(".") {return name}
        if name == "LogiRightSight" {return "Logi RightSight"}
        if name.isEmpty || name == "com" { return serviceLabel }
        let readable = name.replacingOccurrences(of:"([a-z0-9])([A-Z][a-z])",with:"$1 $2",options:.regularExpression)
        return readable.prefix(1).uppercased() + readable.dropFirst()
    }
    var subtitle: String {
        if !loginSource.isEmpty {return loginSource+" · "+serviceLabel}
        let description: String
        if orphan { description = missingFile ? "Çalıştırılabilir dosya yok" : "Ana uygulama bulunamadı" }
        else if serviceLabel.lowercased().contains("updat") { description = "Güncelleme servisi" }
        else { description = requiresRootHint ? "Sistem arka plan servisi" : "Oturum açma servisi" }
        return description + " · " + serviceLabel
    }
    var rank: Int { orphan ? 0 : active ? 1 : 2 }
}

extension AppDelegate {
    @objc private func selectOrphans() {
        guard background, !isBusy else {return}
        for i in items.indices { items[i].isSelected = items[i].selectable && items[i].orphan }
        tableView.reloadData()
        updateFooter()
    }

    @objc private func revealService(_ button: NSButton) {
        guard background || finding, items.indices.contains(button.tag), let path = items[button.tag].filePath ?? items[button.tag].revealPath else {return}
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath:path)])
    }

    func tableView(_ tableView:NSTableView,rowViewForRow row:Int)->NSTableRowView? {
        guard background || finding, items.indices.contains(row) else {return nil}
        let view = LoginRow()
        view.warm = items[row].orphan
        view.toolTip = items[row].filePath ?? items[row].revealPath
        return view
    }

    private func serviceCell(_ item:RemnantItem, column:String, row:Int)->NSView {
        let cell = NSTableCellView()
        cell.toolTip = item.filePath ?? item.revealPath
        func label(_ text:String, _ font:NSFont, _ color:NSColor)->NSTextField {
            let field = NSTextField(labelWithString:text)
            field.font = font
            field.textColor = color
            field.lineBreakMode = .byClipping
            field.setContentCompressionResistancePriority(.required,for:.horizontal)
            return field
        }
        func pill(_ text:String,_ color:NSColor)->NSView {
            let field = label("  "+text+"  ",.systemFont(ofSize:11,weight:.semibold),color)
            field.wantsLayer = true
            field.layer?.backgroundColor = color.withAlphaComponent(0.15).cgColor
            field.layer?.cornerRadius = 6
            field.alignment = .center
            field.heightAnchor.constraint(equalToConstant:17).isActive = true
            return field
        }
        let stack = NSStackView()
        stack.orientation = .horizontal
        stack.alignment = .centerY
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        cell.addSubview(stack)
        stack.centerYAnchor.constraint(equalTo:cell.centerYAnchor).isActive = true
        if column == "size" {
            if item.filePath == nil && item.revealPath == nil {
                stack.addArrangedSubview(pill("Bilgi",.secondaryLabelColor))
                stack.trailingAnchor.constraint(equalTo:cell.trailingAnchor,constant:-6).isActive = true
                return cell
            }
            let size = item.revealPath == nil ? byteFormatter.string(fromByteCount:item.sizeBytes+item.extra) : "—"
            let number = label(size,.monospacedDigitSystemFont(ofSize:12,weight:.medium),.secondaryLabelColor)
            number.alignment = .right
            number.toolTip = item.support.map{"Destek klasörü dahil · "+$0} ?? item.filePath
            stack.addArrangedSubview(number)
            let finder = NSButton(image:NSImage(systemSymbolName:"folder",accessibilityDescription:"Finder’da Göster")!,target:self,action:#selector(revealService(_:)))
            finder.tag = row
            finder.isBordered = false
            finder.contentTintColor = .secondaryLabelColor
            finder.toolTip = "Finder’da Göster · "+(item.filePath ?? item.revealPath ?? "")
            finder.widthAnchor.constraint(equalToConstant:26).isActive = true
            stack.addArrangedSubview(finder)
            stack.trailingAnchor.constraint(equalTo:cell.trailingAnchor,constant:-3).isActive = true
        } else {
            stack.leadingAnchor.constraint(equalTo:cell.leadingAnchor,constant:4).isActive = true
            if finding && column == "category" {
                stack.addArrangedSubview(pill(item.serviceLabel,item.category.badgeColor))
            } else if column == "category" {
                stack.addArrangedSubview(label("●",.systemFont(ofSize:10),item.active ? .systemGreen : .systemGray))
                stack.addArrangedSubview(label(item.active ? "Çalışıyor" : "Pasif",.systemFont(ofSize:12,weight:.medium),item.active ? .labelColor : .secondaryLabelColor))
            } else {
                stack.orientation = .vertical
                stack.alignment = .leading
                stack.spacing = 4
                let line = NSStackView()
                line.orientation = .horizontal
                line.alignment = .centerY
                line.spacing = 7
                line.addArrangedSubview(label(item.serviceName,.boldSystemFont(ofSize:14),.labelColor))
                if finding {
                    if item.category == .service {line.addArrangedSubview(pill(item.active ? "Çalışıyor" : "Pasif",item.active ? .systemGreen : .secondaryLabelColor))}
                } else if !item.registration.isEmpty {
                    line.addArrangedSubview(pill(item.registration,item.registration == "Kapalı" ? .secondaryLabelColor : .systemBlue))
                } else {line.addArrangedSubview(pill(item.orphan ? "Kalıntı" : item.linkedApp ? "Kurulu" : "Belirsiz",item.orphan ? .systemOrange : .secondaryLabelColor))}
                if item.requiresRootHint {
                    let lock = NSImageView()
                    lock.image = NSImage(systemSymbolName:"lock.fill",accessibilityDescription:"Yönetici")
                    lock.contentTintColor = .secondaryLabelColor
                    lock.toolTip = "Yönetici izni gerekiyor"
                    line.addArrangedSubview(lock)
                }
                stack.addArrangedSubview(line)
                if finding {
                    let path = (item.displayPath as NSString).abbreviatingWithTildeInPath
                    let sub = label(path,.systemFont(ofSize:11.5),.secondaryLabelColor)
                    sub.toolTip = item.filePath
                    sub.lineBreakMode = .byTruncatingMiddle
                    sub.setContentCompressionResistancePriority(.defaultLow,for:.horizontal)
                    stack.addArrangedSubview(sub)
                    stack.trailingAnchor.constraint(lessThanOrEqualTo:cell.trailingAnchor,constant:-4).isActive = true
                } else {stack.addArrangedSubview(label(item.subtitle,.systemFont(ofSize:11.5),.secondaryLabelColor))}
            }
        }
        return cell
    }
}

// MARK: - Entry Point

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
