import Cocoa

// This inventory is only for the Login Items view. Never provide a deletion path.
enum LoginInventory {
    struct Entry {
        let id:String
        let name:String
        let path:String
        let source:String
        var permission:String = ""
    }

    static func safe(_ id:String,_ path:String)->Bool {
        guard !id.isEmpty, !id.contains("/"), !Guardrail.blocked(id), !Guardrail.blocked(path),
              !id.lowercased().hasPrefix("com.apple"), path.hasPrefix("/") else {return false}
        let url = URL(fileURLWithPath:path).resolvingSymlinksInPath()
        let p = url.path
        guard !Guardrail.blocked(p), ["/Applications/","/Library/",NSHomeDirectory()+"/","/opt/","/usr/local/","/Volumes/"].contains(where:{p.hasPrefix($0)}) else {return false}
        if FileManager.default.fileExists(atPath:p) {
            var st = stat()
            guard lstat(p,&st) == 0, st.st_flags & UInt32(SF_RESTRICTED) == 0 else {return false}
        }
        if let range = p.range(of:".app/") {
            let host = String(p[..<range.lowerBound])+".app"
            if let bid = Bundle(path:host)?.bundleIdentifier, Guardrail.blocked(bid) {return false}
        }
        return true
    }

    static func loginItems()->[Entry] {
        var result = [Entry]()
        for list in ["SessionLoginItems","GlobalLoginItems","ManagedSessionLoginItems"] {
            let text = Background.output("/usr/bin/sfltool",["list","-d","com.apple.LSSharedFileList."+list])
            for block in text.components(separatedBy:"- Item:").dropFirst() {
                let fields = block.components(separatedBy:"\n").map{$0.trimmingCharacters(in:.whitespaces)}
                guard let raw = fields.first(where:{$0.hasPrefix("URL: ")}),
                      let url = URL(string:String(raw.dropFirst(5))),url.isFileURL else {continue}
                let name = fields.first(where:{$0.hasPrefix("Display name: ")}).map{String($0.dropFirst(14))} ?? url.lastPathComponent
                let id = Bundle(url:url)?.bundleIdentifier ?? url.lastPathComponent
                guard safe(id,url.path), !Guardrail.blocked(name) else {continue}
                result.append(Entry(id:id,name:name,path:url.path,source:"Oturum açıldığında aç",permission:"Kayıtlı"))
            }
        }
        return result
    }

    static func embedded()->[Entry] {
        let fm = FileManager.default
        var result = [Entry]()
        func inspect(_ app:URL,depth:Int) {
            guard depth <= 2, let id = Bundle(url:app)?.bundleIdentifier, safe(id,app.path) else {return}
            let owner = app.pathComponents.first(where:{$0.hasSuffix(".app")}).map{String($0.dropLast(4))} ?? app.deletingPathExtension().lastPathComponent
            let contents = app.appendingPathComponent("Contents")
            for (folder,kind) in [("LoginItems","Oturum yardımcısı"),("LaunchAgents","Arka plan ajanı"),("LaunchDaemons","Arka plan servisi")] {
                let base = contents.appendingPathComponent("Library/"+folder)
                for u in (try? fm.contentsOfDirectory(at:base,includingPropertiesForKeys:nil,options:.skipsHiddenFiles)) ?? [] {
                    let label:String
                    if folder == "LoginItems" {
                        guard let bid = Bundle(url:u)?.bundleIdentifier else {continue}
                        label = bid
                    } else {
                        guard u.pathExtension == "plist",let d = NSDictionary(contentsOf:u),let key = d["Label"] as? String,
                              !Guardrail.blocked(d["Program"] as? String ?? "") else {continue}
                        label = key
                    }
                    guard safe(label,u.path), !label.contains("/") else {continue}
                    result.append(Entry(id:label,name:owner,path:u.path,source:kind))
                }
            }
            for rel in ["Resources","Helpers","Frameworks","Library/Helpers"] {
                let children = (try? fm.contentsOfDirectory(at:contents.appendingPathComponent(rel),includingPropertiesForKeys:nil,options:.skipsHiddenFiles)) ?? []
                for u in children where u.pathExtension == "app" {inspect(u,depth:depth+1)}
            }
        }
        for root in ["/Applications",NSHomeDirectory()+"/Applications"] {
            guard let seq = fm.enumerator(at:URL(fileURLWithPath:root),includingPropertiesForKeys:nil,options:[.skipsHiddenFiles,.skipsPackageDescendants]) else {continue}
            for case let u as URL in seq where u.pathExtension == "app" {inspect(u,depth:0)}
        }
        return result
    }

    static func parseBTM(_ text:String)->[Entry] {
        var output = [Entry](), fields = [String:String]()
        var allowed = true
        func finish() {
            defer {fields.removeAll()}
            guard allowed, let raw = fields["Identifier"] ?? fields["Bundle Identifier"],
                  let loc = fields["URL"] ?? fields["Executable Path"] else {return}
            let path = URL(string:loc).flatMap{$0.isFileURL ? $0.path : nil} ?? loc
            let id = raw.replacingOccurrences(of:"^[0-9]+\\.",with:"",options:.regularExpression)
            let name = fields["Name"] ?? (path as NSString).lastPathComponent
            guard safe(id,path), !Guardrail.blocked(name), !Guardrail.blocked(fields["Bundle Identifier"] ?? ""),
                  fields["Developer Name"] != "Apple Inc.", fields["Team Identifier"] != "apple" else {return}
            let d = fields["Disposition"]?.lowercased() ?? ""
            let permission = d.contains("disallowed") || d.contains("not allowed") || d.contains("disabled") ? "Kapalı" :
                d.contains("enabled") && d.contains("allowed") ? "Açık" : "Kayıtlı"
            output.append(Entry(id:id,name:name,path:path,source:"macOS arka plan kaydı",permission:permission))
        }
        for line in text.components(separatedBy:"\n") {
            let s = line.trimmingCharacters(in:.whitespaces)
            if s.contains("UID") && !s.contains("UUID"),let range = s.range(of:"UID\\s*[:=]?\\s*-?[0-9]+",options:.regularExpression) {
                finish()
                let uid = String(s[range].filter{$0.isNumber || $0 == "-"})
                allowed = ["-2","0",String(getuid())].contains(uid)
                continue
            }
            if s.hasPrefix("UUID:") {finish()}
            guard let colon = s.firstIndex(of:":") else {continue}
            fields[String(s[..<colon])] = String(s[s.index(after:colon)...]).trimmingCharacters(in:.whitespaces)
        }
        finish()
        return output
    }

    static func readBTM()->[Entry]? {
        let script = "do shell script \"/usr/bin/sfltool dumpbtm\" with administrator privileges without altering line endings"
        let text = Background.output("/usr/bin/osascript",["-e",script]).replacingOccurrences(of:"\r",with:"\n")
        guard text.contains("UUID:"), text.contains("Disposition:") else {return nil}
        let entries = parseBTM(text)
        return entries.isEmpty ? nil : entries
    }

    static func scan(extra:[Entry])->[RemnantItem] {
        var rows = Background.scan()
        let running = Set(NSWorkspace.shared.runningApplications.compactMap{$0.bundleIdentifier})
        let commands = Set(Background.output("/bin/ps",["-axo","comm="]).components(separatedBy:"\n"))
        let domain = "gui/\(getuid())"
        let overrides = Background.output("/bin/launchctl",["print-disabled",domain])+"\n"+Background.output("/bin/launchctl",["print-disabled","system"])
        var index = [String:Int]()
        func keys(_ id:String,_ p:String)->[String] {["id:"+id.lowercased(),"path:"+p.precomposedStringWithCanonicalMapping]}
        for (i,row) in rows.enumerated() {
            for key in keys(row.serviceLabel,row.filePath ?? "") {index[key] = i}
        }
        for entry in loginItems()+embedded()+extra {
            let names = keys(entry.id,entry.path)
            if let i = names.compactMap({index[$0]}).first {
                if !entry.permission.isEmpty && rows[i].loginSource != "Oturum açıldığında aç" && !rows[i].orphan {rows[i].registration = entry.permission}
                continue
            }
            let url = URL(fileURLWithPath:entry.path)
            let bundle = Bundle(url:url)
            let target = entry.source == "Arka plan servisi" ? "system" : domain
            var status = entry.id.contains("/") ? "" : Background.output("/bin/launchctl",["print",target+"/"+entry.id])
            if status.isEmpty && entry.source == "macOS arka plan kaydı" && !entry.id.contains("/") {
                status = Background.output("/bin/launchctl",["print","system/"+entry.id])
            }
            let active = status.contains("\n\tstate = running") || running.contains(entry.id) ||
                commands.contains(bundle?.executablePath ?? entry.path) || commands.contains(entry.path)
            var state = entry.permission
            if state.isEmpty {
                let pattern = "\""+entry.id+"\" => "
                if overrides.contains(pattern+"disabled") {state = "Kapalı"}
                else if !status.isEmpty {state = "Yüklü"}
                else if overrides.contains(pattern+"enabled") {state = "Etkin ayar"}
                else {state = "Gömülü"}
            }
            for k in names {index[k] = rows.count}
            rows.append(RemnantItem(category:.service,displayPath:entry.path,filePath:nil,systemAction:nil,
                sizeBytes:0,requiresRootHint:false,isSelected:false,active:active,serviceLabel:entry.id,
                serviceApp:entry.name,linkedApp:true,loginSource:entry.source,registration:state,revealPath:entry.path))
        }
        return rows
    }
}
