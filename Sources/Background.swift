import Cocoa

enum Guardrail {
    static func blocked(_ s:String) -> Bool {
        let l = s.lowercased()
        return l.contains("com.apple.") || l == "com.apple" || l.contains("/system/") ||
            l.contains("/library/apple/") || l.contains("/library/systemextensions/") ||
            l.contains("/library/updates/") || l.contains("/library/security/") ||
            l.contains("/application support/apple/") || l.contains("/library/applepatches/") ||
            l.rangeOfCharacter(from:.controlCharacters) != nil
    }
    static func treeSafe(_ path:String)->Bool {
        guard safe(path) else {return false}
        let fm = FileManager.default
        var dir:ObjCBool = false
        guard fm.fileExists(atPath:path,isDirectory:&dir) else {return false}
        if !dir.boolValue {return true}
        var ok = true
        guard let seq = fm.enumerator(at:URL(fileURLWithPath:path),includingPropertiesForKeys:nil,options:[],errorHandler:{_,_ in ok=false;return false}) else {return false}
        for case let child as URL in seq {
            var st = stat()
            if blocked(child.lastPathComponent) || lstat(child.path,&st) != 0 || st.st_flags & UInt32(SF_RESTRICTED) != 0 {return false}
            if child.pathExtension.lowercased() == "app" {
                let resolved = child.resolvingSymlinksInPath()
                guard resolved.path.hasPrefix(URL(fileURLWithPath:path).resolvingSymlinksInPath().path+"/"),
                      safe(resolved.path) else {return false}
            }
        }
        return ok
    }
    static func safe(_ path:String) -> Bool {
        let url = URL(fileURLWithPath:path)
        guard let resolved = realpath(path,nil) else {return false}
        defer {free(resolved)}
        let p = String(cString:resolved)
        guard path.hasPrefix("/"), !blocked(path+"/"), !blocked(p+"/"),
              !path.split(separator:"/").contains(".."),
              p == path || (path.hasPrefix("/tmp/") && p == "/private"+path) || (path.hasPrefix("/var/") && p == "/private"+path),
              [NSHomeDirectory()+"/","/Applications/","/Library/","/private/var/db/receipts/","/private/var/folders/","/usr/local/","/opt/homebrew/","/private/tmp/"].contains(where:{p.hasPrefix($0)}),
              !["apple","system","macos","apple inc."].contains(url.lastPathComponent.lowercased()) else {return false}
        var st = stat()
        guard lstat(path,&st)==0, st.st_flags & UInt32(SF_RESTRICTED) == 0 else {return false}
        if let id = NSDictionary(contentsOfFile:path+"/Contents/Info.plist")?["CFBundleIdentifier"] as? String, blocked(id) {return false}
        if Background.roots.contains(url.deletingLastPathComponent().path), path.hasSuffix(".plist") {
            guard let d = NSDictionary(contentsOfFile:path), let label = d["Label"] as? String,
                  !label.isEmpty, !blocked(label), !label.contains("/") else {return false}
            for k in ["Program","ProgramArguments","BundleProgram","AssociatedBundleIdentifiers","MachServices"] {
                let values = d[k] as? [String] ?? [d[k] as? String].compactMap{$0}
                if values.contains(where:blocked) {return false}
                if let map = d[k] as? [String:Any], map.keys.contains(where:blocked) {return false}
            }
        }
        return true
    }
}

enum Background {
    static let roots = [NSHomeDirectory()+"/Library/LaunchAgents","/Library/LaunchAgents","/Library/LaunchDaemons","/Library/PrivilegedHelperTools"]
    static func output(_ tool:String,_ args:[String])->String {
        let p = Process(), pipe = Pipe()
        p.executableURL = URL(fileURLWithPath:tool)
        p.arguments = args
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        do {try p.run()} catch {return ""}
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding:data,as:UTF8.self)
    }
    static func scan()->[RemnantItem] {
        let fm = FileManager.default
        var ids = Set<String>(), names = [String]()
        if let e = fm.enumerator(at:URL(fileURLWithPath:"/Applications"),includingPropertiesForKeys:nil,options:[.skipsHiddenFiles,.skipsPackageDescendants]) {
            for case let url as URL in e where url.pathExtension == "app" {
                names.append(url.deletingPathExtension().lastPathComponent.lowercased())
                if let id = Bundle(url:url)?.bundleIdentifier {ids.insert(id.lowercased())}
            }
        }
        let procs = output("/bin/ps",["-axo","comm="]).split(separator:"\n").map(String.init)
        var rows = [RemnantItem]()
        for root in roots {
            let helper = root == roots[3]
            for file in ((try? fm.contentsOfDirectory(atPath:root)) ?? []).sorted() where !file.hasPrefix(".") {
                let path = root+"/"+file
                guard (helper || file.hasSuffix(".plist")), Guardrail.safe(path) else {continue}
                let d = helper ? NSDictionary() : (NSDictionary(contentsOfFile:path) ?? NSDictionary())
                let label = d["Label"] as? String ?? file
                let args = d["ProgramArguments"] as? [String] ?? []
                let exe = helper ? path : (d["Program"] as? String ?? args.first ?? "")
                let domain = root == roots[2] || helper ? "system" : "gui/\(getuid())"
                let status = output("/bin/launchctl",["print",domain+"/"+label])
                let active = status.contains("\n\tstate = running") || (helper && procs.contains(path))
                let parts = label.lowercased().split(separator:".")
                let vendor = parts.count >= 3 ? String(parts[1]) : String(parts.first ?? "")
                let assoc = (d["AssociatedBundleIdentifiers"] as? [String]) ?? [d["AssociatedBundleIdentifiers"] as? String].compactMap{$0}
                let linked = assoc.contains{ids.contains($0.lowercased())}
                let known = vendor.count >= 3 && !["app","mac","inc","agent","helper","github"].contains(vendor)
                let sibling = known && (ids.contains{$0.hasPrefix("\(parts[0]).\(vendor).")} || names.contains{$0 == vendor || $0.hasPrefix(vendor+" ")})
                let direct = exe.hasPrefix("/Applications/") && exe.contains(".app/")
                let missing = exe.hasPrefix("/") && !fm.isExecutableFile(atPath:exe) && access(exe,F_OK) != 0 && errno == ENOENT
                let orphan = missing || (!direct && !linked && ((!assoc.isEmpty && !exe.contains("/Application Support/")) || (!sibling && (known || !assoc.isEmpty))))
                var support:String?
                for base in [NSHomeDirectory()+"/Library/Application Support/","/Library/Application Support/"] where exe.hasPrefix(base) {
                    let seg = exe.dropFirst(base.count).split(separator:"/")
                    if seg.count > 1 {
                        let n = seg.count > 2 && !seg[0].hasSuffix(".app") ? 2 : 1
                        let folder = base + seg.prefix(n).joined(separator:"/")
                        if Guardrail.safe(folder) {support = folder}
                    }
                }
                let size = DeepScanner.calculateSize(atPath:path)
                let extra = support.map{DeepScanner.calculateSize(atPath:$0)} ?? 0
                let app = exe.components(separatedBy:"/").first{$0.hasSuffix(".app")} ?? vendor
                let scope = root == roots[0] ? "Kullanıcı" : "Sistem · Yönetici izni"
                let reason = missing ? "Dosya yok" : "Ana uygulama bulunamadı"
                let detail = orphan ? "Kalıntı (Uygulama Silinmiş) · "+reason : (linked || direct || sibling ? "Uygulama bulundu" : "Bağ belirsiz")
                let title = "\(label) · \(app)\n\(scope) · \(detail)\n\(path)"
                rows.append(RemnantItem(category:.service,displayPath:title,filePath:path,systemAction:nil,sizeBytes:size,requiresRootHint:root != roots[0],isSelected:false,active:active,orphan:orphan,support:support,extra:extra,serviceLabel:label,serviceApp:app,linkedApp:linked || direct || sibling,missingFile:missing))
            }
        }
        return rows
    }
}

// Search for products that no longer have an application bundle.
enum ResidueSearch {
    static let generic:Set<String> = ["app","apps","apple","mac","macos","inc","helper","agent","daemon","system","library","login","com","net","org","io","dev","github","group","shared","application support","support","user","cache","caches","preferences","logs","update","updater","service","services","software","tools","local","data","plugin","plugins","team","common","default","private","public","installer","install","company","corp","ltd","llc","application"]
    static func key(_ raw:String)->String {
        var k = raw.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
        for ext in [".localized",".plist",".app"," inc."," inc",", inc."," ltd.",".savedstate",".pkg"] where k.hasSuffix(ext) { k.removeLast(ext.count) }
        k = k.trimmingCharacters(in:CharacterSet(charactersIn:", "))
        return k.count >= 3 && k.contains(where:{$0.isLetter}) && !generic.contains(k) && !Guardrail.blocked(k) && !k.contains("/") ? k : ""
    }
    static func aliases(_ k:String)->Set<String> {
        let logi:Set<String> = ["logitech","logi","logi options+","logioptionsplus","logi rightsight","logirightsight","logirightsightforwebcams","com.logi.cp-dev-mgr","com.logi.optionsplus","com.logitech.logirightsight.agent"]
        return k.isEmpty ? [] : logi.contains(k) ? logi : [k]
    }
    static func matches(_ raw:String,_ keys:Set<String>)->Bool {
        let value = key(raw)
        if value.isEmpty {return false}
        let components = value.split(separator:".")
        if components.count >= 3 && keys.contains(String(components[1])) {return true}
        return keys.contains{value == $0 || value.hasPrefix($0+".") || value.hasPrefix($0+" ") || value.hasPrefix($0+"-")}
    }
    static func scan(_ query:String, scopedKeys:Set<String>? = nil)->[RemnantItem] {
        let fm = FileManager.default
        let services = Background.scan()
        let automatic = scopedKeys == nil && query.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty
        var keys = scopedKeys ?? aliases(key(query))
        if automatic {
            for row in services where row.orphan {
                let parts = row.serviceLabel.split(separator:".")
                if parts.count >= 3 { keys.formUnion(aliases(key(String(parts[1])))) }
                keys.formUnion(aliases(key(row.serviceApp)))
            }
        }
        if keys.isEmpty && !automatic {return []}
        var results = AdditionalResidues.scan(keys,automatic:automatic,services:services)
        var seen = Set(results.compactMap{$0.filePath})
        func add(_ path:String,_ kind:String,_ name:String,_ category:RemnantCategory = .library,_ running:Bool = false) {
            guard !seen.contains(path), Guardrail.treeSafe(path) else {return}
            seen.insert(path)
            let bytes = DeepScanner.calculateSize(atPath:path)
            results.append(RemnantItem(category:category,displayPath:path,filePath:path,systemAction:nil,sizeBytes:bytes,requiresRootHint:!path.hasPrefix(NSHomeDirectory()+"/"),isSelected:false,active:running,serviceLabel:kind,serviceApp:name))
        }
        for row in services {
            guard let path = row.filePath else {continue}
            let d = NSDictionary(contentsOfFile:path)
            let args = (d?["ProgramArguments"] as? [String] ?? []) + [d?["Program"] as? String ?? ""]
            let related = args.contains { arg in arg.split(separator:"/").contains{matches(String($0),keys)} }
            if (automatic && row.orphan) || matches(row.serviceLabel,keys) || matches(row.serviceApp,keys) || related {
                add(path,"Servis",row.serviceApp,.service,row.active)
                if let folder = row.support {add(folder,"Destek",(folder as NSString).lastPathComponent)}
            }
        }
        let locations = [("Application Support","Destek"),("Preferences","Tercih"),("Preferences/ByHost","Tercih"),("Caches","Önbellek"),("Logs","Günlük"),("Containers","Kapsayıcı"),("Group Containers","Grup"),("Application Scripts","Betik"),("Saved Application State","Oturum"),("HTTPStorages","Web verisi"),("WebKit","Web verisi")]
        for root in ["/Library",NSHomeDirectory()+"/Library"] {
            for (dir,kind) in locations {
                let base = root+"/"+dir
                for name in (try? fm.contentsOfDirectory(atPath:base)) ?? [] where !name.hasPrefix(".") && matches(name,keys) {
                    let path = base+"/"+name
                    guard Guardrail.safe(path) else {continue}
                    if dir == "Application Support", let children = try? fm.contentsOfDirectory(atPath:path) {
                        let visible = children.filter{!$0.hasPrefix(".")}
                        if !visible.isEmpty && visible.allSatisfy({(try? URL(fileURLWithPath:path+"/"+$0).resourceValues(forKeys:[.isDirectoryKey]).isDirectory) == true}) {
                            for child in visible {add(path+"/"+child,kind,child)}
                            continue
                        }
                    }
                    add(path,kind,name)
                }
            }
        }
        for pkg in Background.output("/usr/sbin/pkgutil",["--pkgs"]).split(separator:"\n").map(String.init) where matches(pkg,keys) && !pkg.contains("/") {
            for ext in ["plist","bom"] {add("/var/db/receipts/"+pkg+"."+ext,"Kurulum",pkg+"."+ext,.receipt)}
        }
        return results.filter{row in
            guard let p = row.filePath else {return row.category == .systemRecord}
            return !seen.contains{other in p.hasPrefix(other+"/")}
        }.sorted {a,b in
            if a.active != b.active {return a.active}
            if a.sizeBytes != b.sizeBytes {return a.sizeBytes > b.sizeBytes}
            return a.displayPath < b.displayPath
        }
    }
}

extension ResidueSearch {
    static func conflict(_ selected:[RemnantItem], services:[RemnantItem])->String? {
        let paths = Set(selected.compactMap{$0.filePath})
        for service in services {
            guard let file = service.filePath else {continue}
            if paths.contains(file) {
                if service.active && file.hasPrefix("/Library/PrivilegedHelperTools/") {
                    return "Çalışan yardımcı servisi önce durdurun: "+service.serviceLabel
                }
                continue
            }
            let plist = NSDictionary(contentsOfFile:file)
            let args = plist?["ProgramArguments"] as? [String] ?? []
            let programs = args + [plist?["Program"] as? String,service.support].compactMap{$0}
            for path in paths where programs.contains(where:{$0 == path || $0.hasPrefix(path+"/")}) {
                return "Bu konumu kullanan servisi de seçin veya klasörün seçimini kaldırın.\n\n"+service.serviceLabel+"\n"+path
            }
        }
        return nil
    }

    static func remove(_ rows:[RemnantItem], metadata:AppMetadata? = nil)->RemovalEngine.Result {
        let selected = rows.filter{$0.isSelected && $0.selectable}
        for item in selected {
            if metadata != nil && item.systemAction != nil {continue}
            guard let p = item.filePath, Guardrail.treeSafe(p) else {return .init(deletedCount:0,freedBytes:0,errors:["Geçersiz seçim. Yeniden tarayın."])}
            if item.serviceLabel == "Yardımcı" {
                guard AdditionalResidues.utilityRoots.contains((p as NSString).deletingLastPathComponent), AdditionalResidues.identity(p) != nil else {return .init(deletedCount:0,freedBytes:0,errors:["Paket imzası doğrulanamadı."])}
                let running = Background.output("/bin/ps",["-axo","comm="]).components(separatedBy:"\n")
                if running.contains(where:{$0.hasPrefix(p+"/")}) {return .init(deletedCount:0,freedBytes:0,errors:["Önce yardımcı uygulamayı kapatın."])}
            }
        }
        if let reason = conflict(selected,services:Background.scan()) {
            return .init(deletedCount:0,freedBytes:0,errors:[reason])
        }
        return RemovalEngine.execute(metadata:metadata,items:selected)
    }
}
