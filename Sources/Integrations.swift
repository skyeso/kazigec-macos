import Cocoa
import CoreServices
import CryptoKit
import Security
import LocalAuthentication

enum Integrations {
    static let fm = FileManager.default
    static func valid(_ id:String)->Bool {
        !Guardrail.blocked(id) && !id.lowercased().hasPrefix("com.apple") &&
        id.range(of:"^[A-Za-z0-9][A-Za-z0-9-]*(\\.[A-Za-z0-9_-]+)+$",options:.regularExpression) != nil
    }

    static func run(_ tool:String,_ args:[String],input:Data? = nil)->(Int32,String) {
        let task = Process(), out = Pipe()
        task.executableURL = URL(fileURLWithPath:tool)
        task.arguments = args
        task.environment = ["PATH":"/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            "HOME":NSHomeDirectory(),"USER":NSUserName(),"LOGNAME":NSUserName(),"LC_ALL":"C",
            "HOMEBREW_NO_AUTO_UPDATE":"1","HOMEBREW_NO_INSTALL_CLEANUP":"1",
            "HOMEBREW_NO_AUTOREMOVE":"1","HOMEBREW_NO_ANALYTICS":"1","HOMEBREW_NO_ENV_HINTS":"1"]
        task.standardOutput = out
        task.standardError = tool == "/usr/bin/crontab" && input == nil ? out : FileHandle.nullDevice
        let pipe = Pipe()
        task.standardInput = input == nil ? FileHandle.nullDevice : pipe
        do {
            try task.run()
            if let bytes = input {
                try pipe.fileHandleForWriting.write(contentsOf:bytes)
                try pipe.fileHandleForWriting.close()
            }
            let bytes = out.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            guard let text = String(data:bytes,encoding:.utf8) else {return (-1,"")}
            return (task.terminationStatus,text)
        } catch {return (-1,"")}
    }

    static func digest(_ text:String)->String {
        SHA256.hash(data:Data(text.utf8)).map{String(format:"%02x",$0)}.joined()
    }

    // Only a standalone command naming the main executable is eligible.
    // Never render cron arguments or submit an edited table after a concurrent change.
    static func cronEdit(_ text:String,_ app:AppMetadata)->(String,Int,Bool) {
        let base = app.appURL.path
        let exe = base+"/Contents/MacOS/"+app.executableName
        var rebuilt = "", count = 0, uncertain = false
        guard !text.contains("\r"),text.hasSuffix("\n"),!app.executableName.isEmpty,
              !app.executableName.contains("/"),!base.contains("%"),!exe.contains("\n") else {return (text,0,text.contains(base))}
        for line in text.components(separatedBy:"\n").dropLast() {
            let t = line.trimmingCharacters(in:.whitespaces)
            if !t.hasPrefix("#") && (t.contains(base) || t.contains(base.replacingOccurrences(of:" ",with:"\\ "))) {
                let words = t.split(maxSplits:t.hasPrefix("@") ? 1 : 5,whereSeparator:{$0 == " " || $0 == "\t"})
                let target = words.last.map(String.init) ?? ""
                let scheduleOK = t.hasPrefix("@") ? (words.count == 2 && ["@reboot","@daily","@weekly","@monthly","@hourly","@yearly","@annually","@midnight"].contains(String(words[0]))) :
                    (words.count == 6 && words.dropLast().allSatisfy{$0.allSatisfy{"0123456789*/,-".contains($0)}})
                if scheduleOK && [exe,"'"+exe+"'","\""+exe+"\"",exe.replacingOccurrences(of:" ",with:"\\ ")].contains(target) &&
                    exe.rangeOfCharacter(from:CharacterSet(charactersIn:";&|$`'\\\"<>*?()#")) == nil {
                    count += 1
                    continue
                }
                uncertain = true
            }
            rebuilt += line+"\n"
        }
        return (rebuilt,count,uncertain)
    }

    static func removeCron(_ hash:String,_ app:AppMetadata)->Bool {
        let (status,text) = run("/usr/bin/crontab",["-l"])
        guard status == 0, digest(text) == hash else {return false}
        let (next,n,_) = cronEdit(text,app)
        guard n > 0,run("/usr/bin/crontab",["-"],input:Data(next.utf8)).0 == 0 else {return false}
        let (code,after) = run("/usr/bin/crontab",["-l"])
        return code == 0 && after == next
    }

    static func removeLogin(_ path:String)->Bool {
        guard Guardrail.safe(path),let list = LSSharedFileListCreate(nil,kLSSharedFileListSessionLoginItems.takeUnretainedValue(),nil)?.takeRetainedValue(),
              let items = LSSharedFileListCopySnapshot(list,nil)?.takeRetainedValue() as? [LSSharedFileListItem] else {return false}
        for item in items {
            guard let raw = LSSharedFileListItemCopyResolvedURL(item,3,nil)?.takeRetainedValue() else {continue}
            let url = raw as URL
            if url.isFileURL && url.path == path && LSSharedFileListItemRemove(list,item) != noErr {return false}
        }
        return !LoginInventory.loginItems().contains{$0.path == path}
    }

    struct Cask {
        let tool:String
        let token:String
        let source:String
        let safe:Bool
    }
    static func cask(_ app:AppMetadata)->Cask? {
        let target = app.appURL.path
        guard (target as NSString).deletingLastPathComponent == "/Applications" else {return nil}
        for prefix in ["/opt/homebrew","/usr/local"] {
            let base = prefix+"/Caskroom"
            for token in (try? fm.contentsOfDirectory(atPath:base)) ?? [] where token.range(of:"^[a-z0-9][a-z0-9+@._-]*$",options:.regularExpression) != nil {
                let root = base+"/"+token
                let receipt = root+"/.metadata/INSTALL_RECEIPT.json"
                guard let data = fm.contents(atPath:receipt),
                      let dict = try? JSONSerialization.jsonObject(with:data) as? [String:Any],
                      let info = dict["source"] as? [String:Any], let version = info["version"] as? String,
                      !version.contains("/"),!version.hasPrefix(".") else {continue}
                let dir = root+"/"+version
                let link = dir+"/"+app.appURL.lastPathComponent
                guard (try? fm.destinationOfSymbolicLink(atPath:link)) == target else {continue}
                let parts = dict["uninstall_artifacts"] as? [[String:Any]] ?? []
                var apps = [String]()
                var ok = dict["uninstall_flight_blocks"] as? Bool == false && !parts.isEmpty
                for part in parts {
                    for (key,value) in part {
                        switch key {
                        case "app": apps += value as? [String] ?? []
                        case "zap","postflight_steps","preflight_steps": break
                        case "uninstall":
                            guard let steps = value as? [[String:Any]] else {ok=false;continue}
                            for step in steps where step.count != 1 || step["quit"] as? String != app.bundleID {ok=false}
                        default: ok=false
                        }
                    }
                }
                ok = ok && apps == [app.appURL.lastPathComponent] &&
                    (try? fm.contentsOfDirectory(atPath:dir)) == [app.appURL.lastPathComponent] &&
                    URL(fileURLWithPath:root).resolvingSymlinksInPath().path == root
                return Cask(tool:prefix+"/bin/brew",token:token,source:root,safe:ok)
            }
        }
        return nil
    }

    static func uninstall(_ c:Cask,_ app:AppMetadata)->Bool {
        guard c.safe, let current = cask(app),current.safe,current.token == c.token,current.source == c.source, fm.isExecutableFile(atPath:c.tool) else {return false}
        let status = run(c.tool,["uninstall","--cask",c.token]).0
        return status == 0 && !fm.fileExists(atPath:app.appURL.path) &&
            !fm.fileExists(atPath:c.source+"/.metadata/INSTALL_RECEIPT.json")
    }

    static func action(_ kind:String,_ text:String,_ op:SystemAction? = nil)->RemnantItem {
        RemnantItem(category:.systemRecord,displayPath:text,filePath:nil,systemAction:op,sizeBytes:0,requiresRootHint:false,isSelected:op != nil,serviceLabel:kind)
    }
    static func extensionIDs(_ app:AppMetadata)->[String] {
        let ids = Set(app.embeddedBundleIDs.filter(valid))
        guard !ids.isEmpty else {return []}
        let listing = Background.output("/usr/bin/systemextensionsctl",["list"])
        return ids.filter{id in listing.components(separatedBy:"\n").contains{line in
            line.split(whereSeparator:{$0.isWhitespace}).contains{String($0)==id}
        }}
    }
    static func keychainNote(_ id:String)->String? {
        // No account names, attributes, secret data or persistent references are requested.
        let context = LAContext()
        context.interactionNotAllowed = true
        let q:[String:Any] = [kSecClass as String:kSecClassGenericPassword,
            kSecAttrService as String:id,kSecMatchLimit as String:kSecMatchLimitOne,
            kSecUseAuthenticationContext as String:context]
        let status = SecItemCopyMatching(q as CFDictionary,nil)
        if status == errSecItemNotFound {return nil}
        return status == errSecSuccess ? "Eşleşen kayıt korundu · "+id : "Erişim sınırlı, kayıtlar değiştirilmedi · "+id
    }

    static func records(_ app:AppMetadata)->[RemnantItem] {
        let id = app.bundleID
        guard valid(id) else {return []}
        var rows = [RemnantItem]()
        let path = app.appURL.path

        for entry in LoginInventory.loginItems() where entry.path == path || entry.path.hasPrefix(path+"/Contents/") {
            rows.append(action("Oturum açma",entry.path,.removeLogin(entry.path)))
        }
        let (code,text) = run("/usr/bin/crontab",["-l"])
        if code == 0 {
            let (_,count,uncertain) = cronEdit(text,app)
            if count > 0 {rows.append(action("Zamanlama",String(count)+" doğrudan görev · "+path,.cron(digest(text))))}
            if uncertain {rows.append(action("Zamanlama","Karma komut veya kişisel görev korunuyor · "+id))}
        } else if !text.lowercased().contains("no crontab") {
            rows.append(action("Zamanlama","Kullanıcı zamanlaması okunamadı."))
        }
        if let note = keychainNote(id) {rows.append(action("Anahtar Zinciri",note))}
        let team = fm.fileExists(atPath:path) ? DeepScanner.extractCodeSignInfo(for:app.appURL).teamID : ""
        let helpers = Set(app.embeddedBundleIDs.filter{valid($0) && $0.hasPrefix(id+".")})
        if !team.isEmpty && !helpers.isEmpty {
            for sub in ["Helpers","Library/LoginItems","XPCServices","PlugIns","Library/LaunchServices"] {
                let dir = app.appURL.appendingPathComponent("Contents/"+sub)
                for child in (try? fm.contentsOfDirectory(at:dir,includingPropertiesForKeys:nil)) ?? [] {
                    guard Guardrail.safe(child.path),let childID = Bundle(url:child)?.bundleIdentifier,
                          helpers.contains(childID),DeepScanner.extractCodeSignInfo(for:child).teamID == team,
                          !rows.contains(where:{$0.displayPath == childID}) else {continue}
                    rows.append(action("Yardımcı izni",childID,.resetTCC(childID)))
                }
            }
        }
        if fm.fileExists(atPath:path) {
            for (domain,label) in loadedEmbedded(app) {
                rows.append(action("Gömülü servis",domain+"/"+label+" · Uygulama kaldırılırken durdurulur"))
            }
        }
        for ext in extensionIDs(app) {
            rows.append(action("Sistem uzantısı",ext+" · macOS sistem uzantısı kaydı"))
        }
        let networks = Background.output("/usr/sbin/scutil",["--nc","list"])
        for nid in [id]+app.embeddedBundleIDs.filter(valid) where networks.contains("["+nid+"]") {
            rows.append(action("Ağ ayarı",nid+" · Kişisel VPN yapılandırması korunuyor"))
        }
        for domain in ["gui/\(getuid())","system"] {
            let output = Background.output("/bin/launchctl",["print-disabled",domain])
            for line in output.components(separatedBy:"\n") {
                let parts = line.components(separatedBy:"\"")
                if parts.count == 3, valid(parts[1]),parts[1] == id || helpers.contains(parts[1]) || parts[1].hasPrefix(id+".") {
                    rows.append(action("Servis ayarı",parts[1]+" · "+domain+" · Salt okunur"))
                }
            }
        }
        return rows
    }
}

extension Integrations {
    static func isApple(_ u:URL)->Bool {
        var code:SecStaticCode?, req:SecRequirement?
        guard SecStaticCodeCreateWithPath(u as CFURL,[],&code) == errSecSuccess, let c = code,
              SecRequirementCreateWithString("anchor apple" as CFString,[],&req) == errSecSuccess, let r = req else {return false}
        return SecStaticCodeCheckValidity(c,SecCSFlags(rawValue:kSecCSDoNotValidateResources),r) == errSecSuccess
    }

    static func otherCopy(_ app:AppMetadata)->Bool {
        guard valid(app.bundleID) else {return true}
        let target = app.appURL.resolvingSymlinksInPath().path
        for root in ["/Applications",NSHomeDirectory()+"/Applications"] {
            if let it = fm.enumerator(at:URL(fileURLWithPath:root),includingPropertiesForKeys:nil,options:[.skipsHiddenFiles,.skipsPackageDescendants]) {
                for case let u as URL in it where u.pathExtension == "app" && u.resolvingSymlinksInPath().path != target {
                    if Bundle(url:u)?.bundleIdentifier?.lowercased() == app.bundleID.lowercased() {return true}
                }
            }
        }
        return false
    }

    static func personal(_ p:String)->Bool {
        let s = p.lowercased()+"/"
        return ["/keychains/","/group containers/","/containers/","/mobile documents/","/cloudstorage/","/documents/","/downloads/","/desktop/","/pictures/","/movies/","/music/","/mail/","/messages/","/safari/","/cookies/","/webkit/","/httpstorages/","/addressbook/","/calendars/","/application support/","/shared/","/users/shared/"].contains(where:s.contains)
    }

    static func reason(_ row:RemnantItem,app:AppMetadata,duplicate:Bool)->String? {
        if row.category == .appBundle {
            if app.appURL.deletingLastPathComponent().path.contains(".app/") {return "Başka bir uygulamanın gömülü bileşeni."}
            return row.filePath == app.appURL.path ? nil : "Uygulama yolu eşleşmedi."
        }
        if duplicate {return "Aynı kimlikte başka bir uygulama var veya kimlik geçersiz."}
        guard let p = row.filePath else {return nil}
        if personal(p) {
            if row.serviceLabel == "Boş klasör" && (try? fm.contentsOfDirectory(atPath:p))?.isEmpty == true {return nil}
            return "Kişisel veya ortak veriler içerebilir."
        }
        let id = app.bundleID.lowercased()
        let name = (p as NSString).lastPathComponent.lowercased()
        let owned = [id,id+".plist",id+".savedstate",id+".log",id+".bom",id+".pkg.bom",id+".pkg.plist",id+"-cache"].contains(name)
        let home = NSHomeDirectory()+"/Library/"
        if p.hasPrefix("/Applications/") || p.hasPrefix(NSHomeDirectory()+"/Applications/") {
            return "Ayrı bir uygulama veya ortak yardımcı paket."
        }
        if row.category == .service {
            let dict = NSDictionary(contentsOfFile:p)
            let exe = dict?["Program"] as? String ?? (dict?["ProgramArguments"] as? [String])?.first ?? ""
            if exe.hasPrefix(app.appURL.path+"/Contents/"), URL(fileURLWithPath:exe).resolvingSymlinksInPath().path.hasPrefix(app.appURL.resolvingSymlinksInPath().path+"/Contents/") {return nil}
            if app.privilegedHelpers.contains((p as NSString).lastPathComponent),owned,
               let host = AdditionalResidues.identity(app.appURL.path),let child = AdditionalResidues.identity(p),host.2 == child.2 {return nil}
            return "Servis başka uygulamalarla paylaşılabilir."
        }
        if row.category == .receipt {return owned ? nil : "Kurulum kaydı yalnız bu uygulamaya bağlanamadı."}
        if p.hasPrefix(home) {
            let rel = String(p.dropFirst(home.count))
            if rel.split(separator:"/").count == 2 && ["Caches/","Logs/","Preferences/","Saved Application State/","Application Scripts/"].contains(where:rel.hasPrefix) && owned {return nil}
        }
        if p.hasPrefix(AdditionalResidues.tempRoot+"/") && owned && ["Günlük","Geçici"].contains(row.serviceLabel) {return nil}
        if p.hasPrefix("/Library/Preferences/") && name == id+".plist" {return nil}
        return "Dosyanın yalnızca bu uygulamaya ait olduğu doğrulanamadı."
    }

    static func prepare(_ rows:[RemnantItem],_ app:AppMetadata)->[RemnantItem] {
        let duplicate = otherCopy(app)
        let c = cask(app)
        var all = rows
        if !duplicate {all += records(app)}
        if duplicate {
            all.append(action("Korunuyor","Kimlik başka bir uygulamayla paylaşılıyor veya geçersiz. Yalnızca seçilen paket kaldırılabilir."))
        }
        all.removeAll{row in
            row.serviceLabel == "Servis ayarı" && rows.contains{r in
                r.serviceLabel == "Salt okunur" && r.displayPath.components(separatedBy:" · ").first == row.displayPath.components(separatedBy:" · ").first
            }
        }
        if let c = c {
            all.append(action("Homebrew",c.token+" · "+c.source+(c.safe ? " · Uygulama seçilirse Homebrew ile kaldırılır" : " · Özel kaldırma adımları var, otomatik kaldırma engellendi")))
        }
        for i in all.indices {
            if let c = c, !c.safe {
                all[i].protection = "Özel Homebrew işlemleri gerekiyor · "+c.token
            } else if let why = reason(all[i],app:app,duplicate:duplicate) {
                all[i].protection = why
            }
            if !all[i].selectable {all[i].isSelected = false}
        }
        if !all.contains(where:{$0.category == .appBundle && $0.selectable}) && c?.safe != false && fm.fileExists(atPath:app.appURL.path) {
            all.append(action("Korunuyor","Uygulama içeriği güvenli biçimde doğrulanamadı."))
            for i in all.indices {all[i].isSelected = false;all[i].protection = "Uygulama paketi doğrulanamadı."}
        }
        return all
    }

    static func loadedEmbedded(_ app:AppMetadata)->[(String,String)] {
        var result = [(String,String)]()
        for dir in ["LaunchAgents","LaunchDaemons","LoginItems"] {
            let base = app.appURL.appendingPathComponent("Contents/Library/"+dir)
            for file in (try? fm.contentsOfDirectory(at:base,includingPropertiesForKeys:nil)) ?? [] {
                guard Guardrail.safe(file.path) else {continue}
                let id = dir == "LoginItems" ? Bundle(url:file)?.bundleIdentifier : NSDictionary(contentsOf:file)?["Label"] as? String
                guard let id = id,valid(id) else {continue}
                let domain = dir == "LaunchDaemons" ? "system" : "gui/\(getuid())"
                let target = domain+"/"+id
                let state = Background.output("/bin/launchctl",["print",target])
                if state.components(separatedBy:"\n").contains(where:{
                    let line = $0.trimmingCharacters(in:.whitespaces)
                    return ["path = ","program = ","bundle path = "].contains{line.hasPrefix($0+app.appURL.path+"/Contents/")}
                }) {result.append((domain,id))}
            }
        }
        return result
    }
}
