import Cocoa

enum DeepVerification {
    struct Report {
        var remaining = [RemnantItem]()
        var reasons = [String]()
        var errors = [String]()
        var retried = 0
        var deleted = 0
        var bytes:Int64 = 0
        mutating func record(_ result:RemovalEngine.Result) {
            deleted += result.deletedCount
            bytes += result.freedBytes
            errors += result.errors
        }
    }

    // Take the signature and labels while their files still exist.
    struct Context {
        let metadata:AppMetadata
        let original:[RemnantItem]
        let signature:DeepScanner.CodeSignInfo
        let labels:[String]
        init(_ app:AppMetadata,_ items:[RemnantItem]) {
            metadata = app
            original = items
            signature = DeepScanner.extractCodeSignInfo(for:app.appURL)
            labels = Integrations.loadedEmbedded(app).map{$0.1} + items.compactMap { row in
                guard row.category == .service, let path = row.filePath, path.hasSuffix(".plist"),
                      let label = NSDictionary(contentsOfFile:path)?["Label"] as? String,
                      !Guardrail.blocked(label), !label.contains("/") else {return nil}
                return label
            }
        }
    }

    static func present(_ path:String)->Bool {
        var info = stat()
        return lstat(path,&info) == 0 || errno != ENOENT
    }

    static func verify(_ context:Context, initial:RemovalEngine.Result)->Report {
        let app = context.metadata
        let old = context.original
        let selected = old.filter{$0.isSelected && $0.selectable}
        let approved = Set(selected.compactMap{$0.filePath})
        func canonical(_ p:String)->String {p.hasPrefix("/var/") || p.hasPrefix("/tmp/") ? "/private"+p : p}
        let excluded = old.filter{!$0.isSelected}.compactMap{$0.filePath}.map(canonical)
        let skipDefaults = old.contains { row in
            if case .deleteDefaults? = row.systemAction {return !row.isSelected}
            return false
        }
        func protected(_ path:String)->Bool {
            let path = canonical(path)
            if skipDefaults && path == NSHomeDirectory()+"/Library/Preferences/"+app.bundleID+".plist" {return true}
            return excluded.contains{path == $0 || path.hasPrefix($0+"/") || $0.hasPrefix(path+"/")}
        }
        var report = Report()
        report.record(initial)
        func rescan()->[RemnantItem] {
            var rows = DeepScanner.scan(metadata:app,signature:context.signature).filter{row in
                switch row.systemAction {
                case .removeLogin?, .cron?: return true
                case .deleteDefaults?, .resetTCC?: return false
                case nil: return true
                }
            }
            // Receipts and plists can disappear before the files they referenced.
            let found = Set(rows.compactMap{$0.filePath})
            for row in old {
                if let p = row.filePath, !found.contains(p), present(p),
                   !found.contains(where:{p.hasPrefix($0+"/") || $0.hasPrefix(p+"/")}) {
                    rows.append(row)
                }
            }
            return rows
        }
        let removed = approved.contains(app.appURL.path) && !present(app.appURL.path)
        let id = app.bundleID
        let validID = id.contains(".") && id.range(of:"^[A-Za-z0-9][A-Za-z0-9.-]+$",options:.regularExpression) != nil && !Guardrail.blocked(id)
        let home = NSHomeDirectory()+"/Library/"
        let generated = Set(["Caches/"+id,"Logs/"+id,"Saved Application State/"+id+".savedState","Preferences/"+id+".plist"].map{home+$0})
        func running()->Bool {
            !id.isEmpty && NSRunningApplication.runningApplications(withBundleIdentifier:id).contains{!$0.isTerminated}
        }
        var rows = rescan()
        if removed && initial.errors.isEmpty && !running() {
            var retry = [RemnantItem]()
            for var row in rows {
                guard row.selectable, let p = row.filePath, !protected(p), !row.requiresRootHint, row.category == .library,
                      Guardrail.treeSafe(p), row.serviceLabel != "Yardımcı" else {continue}
                let originalPath = approved.contains(p) && (p.hasPrefix(home) || p.hasPrefix(AdditionalResidues.tempRoot+"/"))
                let regenerated = validID && generated.contains(p) && !old.contains(where:{$0.filePath == p})
                guard originalPath || regenerated else {continue}
                row.isSelected = true
                retry.append(row)
            }
            if !retry.isEmpty {
                let result = ResidueSearch.remove(retry)
                report.record(result)
                report.retried = result.deletedCount
                rows = rescan()
            }
        }
        for var row in rows {
            row.isSelected = false
            let why:String
            if let path = row.filePath {
                if let whyProtected = row.protection {why = whyProtected}
                else if protected(path) {why = "Seçim dışında bırakıldı veya seçilmeyen bir öğeyle çakışıyor."}
                else if !Guardrail.treeSafe(path) {why = "Erişim veya güvenlik denetimi başarısız oldu."; report.reasons.append(path+"\n"+why); continue}
                else if !approved.contains(path) {why = "İlk onayda yoktu. Sahipliği veya silme izni doğrulanamadı."}
                else if !initial.errors.isEmpty {why = "İlk işlem tamamlanamadı. Hata ayrıntıları aşağıda."}
                else if row.requiresRootHint {why = "Yönetici yetkisi gerektiriyor. Yeniden yetki istenmedi."}
                else if running() {why = "Uygulama hâlâ çalışıyor."}
                else {why = "Silme sonrasında hâlâ mevcut. Yeniden inceleme gerekiyor."}
            } else if let protectedReason = row.protection {
                why = protectedReason
            } else {
                switch row.serviceLabel {
                case "Sistem uzantısı": why = "Uzantı hâlâ kayıtlı. macOS veya üretici kaldırma işlemini tamamlamalı."
                case "Anahtar Zinciri": why = "Parola ve kimlik bilgilerine dokunulmadı."
                case "Ağ ayarı": why = "Ağ yapılandırması kullanıcıya ait olabilir."
                case "Zamanlama": why = "Görev ya da kontrol uyarısı sürüyor. Diğer zamanlamalar korunuyor."
                case "Oturum açma": why = "Oturum kaydı hâlâ mevcut. Sistem Ayarları üzerinden denetlenebilir."
                case "Homebrew": why = "Homebrew kurulum kaydı hâlâ mevcut."
                default: why = "macOS tekil servis ayarını silme komutu sunmuyor."
                }
            }
            report.remaining.append(row)
            report.reasons.append(row.displayPath+"\n"+why)
        }
        if let original = old.first(where:{$0.serviceLabel == "Homebrew"}),
           let root = original.displayPath.components(separatedBy:" · ").dropFirst().first,
           root.hasPrefix("/"), FileManager.default.fileExists(atPath:root+"/.metadata/INSTALL_RECEIPT.json"),
           !rows.contains(where:{$0.serviceLabel == "Homebrew"}) {
            report.reasons.append("Homebrew kurulum kaydı kaldı · "+root)
        }
        if running() {report.reasons.append(app.title+" · Uygulama süreci hâlâ çalışıyor.")}
        let procs = Background.output("/bin/ps",["-axo","comm="])
        let monitored = selected.compactMap{$0.filePath}.filter{!Guardrail.blocked($0)}
        for command in Set(procs.components(separatedBy:"\n")) where !command.isEmpty && !Guardrail.blocked(command) {
            if monitored.contains(where:{command == $0 || command.hasPrefix($0+"/")}) {
                report.reasons.append(command+"\nBu konumdan başlatılan işlem hâlâ çalışıyor.")
            }
        }
        for label in Set(context.labels) {
            for domain in ["gui/\(getuid())","system"] {
                let target = domain+"/"+label
                let info = Background.output("/bin/launchctl",["print",target])
                if !info.isEmpty {
                    report.reasons.append(target+"\n"+(info.contains("state = running") ? "Servis hâlâ çalışıyor." : "Servis hâlâ yüklü."))
                }
            }
        }
        return report
    }
}
