import Cocoa
import Security

enum AdditionalResidues {
    static let fm = FileManager.default
    static let utilityRoots = ["/Applications/Utilities", NSHomeDirectory()+"/Applications/Utilities"]
    static let tempRoot = fm.temporaryDirectory.path
    static func vendor(_ id:String)->String {
        let parts = id.lowercased().split(separator:".")
        guard parts.count >= 3 else {return ""}
        return ResidueSearch.key(String(parts[1]))
    }
    static func identity(_ path:String)->(String,String,String)? {
        var urls = [URL(fileURLWithPath:path)]
        if path.lowercased().hasSuffix(".bundle") {
            for sub in ["","/Contents/Applications","/Contents/Resources"] {
                for f in (try? fm.contentsOfDirectory(atPath:path+sub)) ?? [] where f.hasSuffix(".app") {
                    urls.append(URL(fileURLWithPath:path+sub+"/"+f))
                }
            }
        }
        for url in urls {
            guard Guardrail.safe(url.path), let id = Bundle(url:url)?.bundleIdentifier,
                  !Guardrail.blocked(id), !vendor(id).isEmpty else {continue}
            var code: SecStaticCode?
            var data: CFDictionary?
            guard SecStaticCodeCreateWithPath(url as CFURL,[],&code) == errSecSuccess, let code = code,
                  SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&data) == errSecSuccess,
                  let info = data as? [String:Any],
                  let team = info[kSecCodeInfoTeamIdentifier as String] as? String, team.count == 10,
                  let cert = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first,
                  let title = SecCertificateCopySubjectSummary(cert) as String?,
                  title.hasPrefix("Developer ID Application: ") || title.hasPrefix("3rd Party Mac Developer Application: "),
                  SecStaticCodeCheckValidity(code,[],nil) == errSecSuccess else {continue}
            let developer = title.components(separatedBy:": ").last?.components(separatedBy:" (").first ?? ""
            let owner = ResidueSearch.key(developer)
            if owner == "apple" || developer.lowercased().hasPrefix("apple ") {continue}
            return (id,owner,team)
        }
        return nil
    }
    static func logOnly(_ path:String)->Bool {
        guard (path as NSString).deletingLastPathComponent == tempRoot,
              let names = try? fm.contentsOfDirectory(atPath:path), !names.isEmpty else {return false}
        return names.allSatisfy { name in
            let p = path+"/"+name
            var st = stat()
            return name.lowercased().hasSuffix(".log") && Guardrail.safe(p) &&
                lstat(p,&st) == 0 && st.st_mode & S_IFMT == S_IFREG && st.st_uid == getuid()
        }
    }
    static func scan(_ initial:Set<String>,automatic:Bool,services:[RemnantItem])->[RemnantItem] {
        var keys = initial, installed = Set<String>(), rows = [RemnantItem]()
        var seen = Set<String>()
        let active = Set(services.map{$0.serviceLabel})
        for root in ["/Applications",NSHomeDirectory()+"/Applications"] {
            if let seq = fm.enumerator(at:URL(fileURLWithPath:root),includingPropertiesForKeys:nil,options:[.skipsHiddenFiles,.skipsPackageDescendants]) {
                for case let u as URL in seq {
                    if utilityRoots.contains(u.path) {seq.skipDescendants();continue}
                    guard u.pathExtension == "app", let id = Bundle(url:u)?.bundleIdentifier else {continue}
                    installed.insert(vendor(id))
                    installed.insert(ResidueSearch.key(u.lastPathComponent))
                }
            }
        }
        func add(_ p:String,_ kind:String,_ name:String,_ admin:Bool) {
            guard !seen.contains(p), Guardrail.treeSafe(p) else {return}
            seen.insert(p)
            rows.append(RemnantItem(category:.library,displayPath:p,filePath:p,systemAction:nil,sizeBytes:DeepScanner.calculateSize(atPath:p),requiresRootHint:admin,isSelected:false,serviceLabel:kind,serviceApp:name))
        }
        var settings = [(String,String,String)]()
        for domain in ["gui/\(getuid())","system"] {
            for line in Background.output("/bin/launchctl",["print-disabled",domain]).components(separatedBy:"\n") {
                let fields = line.components(separatedBy:"\"")
                guard fields.count == 3 else {continue}
                let id = fields[1], v = vendor(id)
                guard !v.isEmpty, !Guardrail.blocked(id), !id.contains("/"), !active.contains(id),
                      (!automatic || !installed.contains(v)), Background.output("/bin/launchctl",["print",domain+"/"+id]).isEmpty else {continue}
                settings.append((domain,id,line.hasSuffix("enabled") ? "Açık" : "Kapalı"))
                if automatic {keys.formUnion(ResidueSearch.aliases(v))}
                if automatic || ResidueSearch.matches(id,keys) {
                    keys.insert(id.lowercased())
                    keys.insert(v)
                }
            }
        }
        for root in utilityRoots {
            for name in (try? fm.contentsOfDirectory(atPath:root)) ?? [] {
                let lower = name.lowercased()
                guard lower.hasSuffix(".bundle") || lower.hasSuffix(".app") else {continue}
                let p = root+"/"+name
                guard let (id,owner,_) = identity(p) else {continue}
                let v = vendor(id)
                let helper = ["driver","installer","uninstall","helper","updater","yükleyici","sürücü"].contains{lower.contains($0) || id.lowercased().contains($0)}
                guard helper || lower.hasSuffix(".bundle") else {continue}
                guard automatic ? (!installed.contains(v) && !installed.contains(owner)) :
                    [name,id,owner].contains(where:{ResidueSearch.matches($0,keys)}) else {continue}
                keys.formUnion(ResidueSearch.aliases(v))
                keys.formUnion(ResidueSearch.aliases(owner))
                add(p,"Yardımcı",(name as NSString).deletingPathExtension,root == "/Applications/Utilities")
            }
        }
        for (domain,id,state) in settings where automatic || ResidueSearch.matches(id,keys) {
            let scope = domain == "system" ? "Sistem" : "Kullanıcı"
            rows.append(RemnantItem(category:.systemRecord,displayPath:scope+" · "+state+" · Servis yüklü değil · Salt okunur",filePath:nil,systemAction:nil,sizeBytes:0,requiresRootHint:false,isSelected:false,serviceLabel:"Ayar",serviceApp:id))
        }
        for base in ["/Library/Application Support",NSHomeDirectory()+"/Library/Application Support"] {
            for name in (try? fm.contentsOfDirectory(atPath:base)) ?? [] where !name.hasPrefix(".") && ResidueSearch.matches(name,keys) {
                let p = base+"/"+name
                if (try? fm.contentsOfDirectory(atPath:p))?.isEmpty == true {add(p,"Boş klasör",name,base.hasPrefix("/Library/"))}
            }
        }
        for name in (try? fm.contentsOfDirectory(atPath:tempRoot)) ?? [] where !name.hasPrefix(".") {
            let p = tempRoot+"/"+name
            let compact = name.lowercased().replacingOccurrences(of:" ",with:"")
            let stem = name.lowercased().hasSuffix(".log") ? String(compact.dropLast(4)) : compact
            guard ResidueSearch.matches(name,keys) || keys.contains(where:{
                let k = $0.replacingOccurrences(of:" ",with:"")
                return stem == k || stem.hasPrefix(k+"_") || stem.hasPrefix(k+"-") || stem.hasPrefix(k+".")
            }) else {continue}
            if logOnly(p) {add(p,"Geçici",name,false)}
            else if name.lowercased().hasSuffix(".log"), (try? fm.attributesOfItem(atPath:p)[.type] as? FileAttributeType) == .typeRegular {
                add(p,"Günlük",name,false)
            } else if Guardrail.safe(p) {
                for f in (try? fm.contentsOfDirectory(atPath:p)) ?? [] where f.lowercased().hasSuffix(".log") {
                    let file = p+"/"+f
                    if (try? fm.attributesOfItem(atPath:file)[.type] as? FileAttributeType) == .typeRegular {add(file,"Günlük",f,false)}
                }
            }
        }
        return rows
    }
}
