import Foundation

// Red Pill (https://massan71.github.io/breach-monitor) publishes public threat intelligence as static
// JSON files. FirewallaDock downloads two of them and matches them locally against the remote IPs and
// domains of Firewalla alarms and flows: nothing about the network is ever sent anywhere.
//
// - api/iocs.json: indicators of compromise, each with confidence (0-100), Admiralty code and TLP
// - graph.json: the knowledge graph, used for context (threat groups using the malware, CVEs they exploit)
//
// This file only uses Foundation so the matching logic can be tested outside the app.

// MARK: - Indicators

struct RedPillIOC: Identifiable, Hashable {
    var id: Int
    var type: String
    var value: String
    var malware: String
    var date: String?
    var status: String?
    var source: String
    var also: [String]
    var reference: URL?
    var confidence: Int
    var admiralty: String?
    var tlp: String
    var sourcesCount: Int
    var tor: Bool

    var sources: [String] { [source] + also.filter { $0 != source } }

    /// Same bands as Red Pill: green ≥ 75, yellow 50-74, red < 50.
    var band: RedPillBand { RedPillBand(confidence) }

    init?(id: Int, json: [String: Any]) {
        guard let value = (json["ioc"] as? String)?.trimmingCharacters(in: .whitespaces), !value.isEmpty else { return nil }
        self.id = id
        self.value = value
        type = (json["type"] as? String ?? "").lowercased()
        malware = json["malware"] as? String ?? ""
        date = json["date"] as? String
        status = json["status"] as? String
        source = json["source"] as? String ?? "Red Pill"
        also = json["also"] as? [String] ?? []
        reference = (json["url"] as? String).flatMap { $0.hasPrefix("http") ? URL(string: $0) : nil }
        confidence = (json["confidence"] as? NSNumber)?.intValue ?? 50
        admiralty = json["admiralty"] as? String
        tlp = (json["tlp"] as? String ?? "clear").lowercased()
        sourcesCount = (json["sources_n"] as? NSNumber)?.intValue ?? 1 + also.count
        tor = json["tor"] as? Bool ?? false
    }
}

enum RedPillBand {
    case high, medium, low
    init(_ confidence: Int) { self = confidence >= 75 ? .high : (confidence >= 50 ? .medium : .low) }
    var label: String {
        switch self {
        case .high: return "High"
        case .medium: return "Medium"
        case .low: return "Low"
        }
    }
}

// MARK: - Knowledge graph

struct RedPillNode: Identifiable, Hashable {
    var id: String
    var type: String
    var name: String
    var aliases: [String]
    var key: String?
    var kev: Bool
    var kevRansomware: Bool
    var cvss: Double?
    var title: String?
    var product: String?
    var victims: Int?

    init?(json: [String: Any]) {
        guard let id = json["id"] as? String, let type = json["type"] as? String else { return nil }
        self.id = id
        self.type = type
        name = json["name"] as? String ?? id
        aliases = json["aliases"] as? [String] ?? []
        key = json["key"] as? String
        kev = json["kev"] as? Bool ?? false
        kevRansomware = json["kev_ransomware"] as? Bool ?? false
        cvss = (json["cvss"] as? NSNumber)?.doubleValue
        title = json["title"] as? String
        product = json["product"] as? String
        victims = (json["victims"] as? NSNumber)?.intValue
    }

    var typeLabel: String {
        switch type {
        case "intrusion-set": return "Threat group"
        case "malware": return "Malware"
        case "tool": return "Tool"
        case "vulnerability": return "CVE"
        default: return type.capitalized
        }
    }
}

/// What Red Pill knows about the threat behind an indicator.
struct RedPillContext: Hashable {
    /// Malware, tools or groups whose name matches the indicator's threat label
    var threats: [RedPillNode] = []
    /// Threat groups that use that malware or tool
    var groups: [RedPillNode] = []
    /// CVEs exploited by the malware or its groups (known exploited ones first)
    var cves: [RedPillNode] = []
    var isEmpty: Bool { threats.isEmpty && groups.isEmpty && cves.isEmpty }
}

// MARK: - Matches

struct RedPillHit: Hashable {
    enum Kind: String {
        case ip = "IP"
        case network = "Network range"
        case domain = "Domain"
        case parentDomain = "Parent domain"
        case urlHost = "Host of a listed URL"

        /// A listed URL only says that one page on the host is bad: on shared hosting the rest of the
        /// host may be fine, so such matches are shown but never notified.
        var isWeak: Bool { self == .urlHost }
    }
    var kind: Kind
    var ioc: RedPillIOC
}

// MARK: - Feed

/// The downloaded indicators and graph, indexed for local matching.
struct RedPillFeed {
    var generated: String?
    var iocs: [RedPillIOC] = []
    var nodes: [String: RedPillNode] = [:]
    /// Indicators that cannot be seen in Firewalla data (file hashes, certificates)
    private(set) var unmatchable = 0

    private var byIP: [String: [Int]] = [:]
    private var byDomain: [String: [Int]] = [:]
    private var byURLHost: [String: [Int]] = [:]
    private var ranges: [(lo: UInt32, hi: UInt32, idx: Int)] = []
    private var threatIndex: [String: [String]] = [:]   // normalized name → node ids
    private var usedBy: [String: [String]] = [:]        // malware/tool id → group ids
    private var exploits: [String: [String]] = [:]      // group/malware id → CVE ids

    var matchableCount: Int { iocs.count - unmatchable }

    init() {}

    /// Parses `api/iocs.json` and, when available, `graph.json`. Throws when the indicators can't be read.
    init(iocsData: Data, graphData: Data?) throws {
        guard let root = try JSONSerialization.jsonObject(with: iocsData) as? [String: Any],
              let rows = root["data"] as? [[String: Any]] else {
            throw CocoaError(.coderReadCorrupt)
        }
        generated = root["generated"] as? String
        for row in rows {
            guard let ioc = RedPillIOC(id: iocs.count, json: row) else { continue }
            // The site publishes TLP:CLEAR only; skip anything else in case a self-hosted feed has it
            guard ioc.tlp == "clear" || ioc.tlp == "white" else { continue }
            iocs.append(ioc)
            if !index(ioc) { unmatchable += 1 }
        }
        ranges.sort { $0.lo < $1.lo }
        if let graphData, let g = try? JSONSerialization.jsonObject(with: graphData) as? [String: Any] {
            loadGraph(g)
        }
    }

    // MARK: Indexing

    /// Adds an indicator to the lookup tables. Returns false when Firewalla data can't contain it.
    private mutating func index(_ ioc: RedPillIOC) -> Bool {
        let v = ioc.value.lowercased()
        let t = ioc.type
        if t.contains("sha") || t.contains("md5") || t.contains("hash") || t.contains("cert") { return false }
        if t == "cidr" || (v.contains("/") && !v.contains("://")) {
            guard let r = Self.cidrRange(v) else { return false }
            ranges.append((r.lo, r.hi, ioc.id))
            return true
        }
        if t.contains("url") || v.contains("://") {
            guard let host = Self.host(ofURL: v) else { return false }
            if Self.isIPAddress(host) {
                byIP[Self.canonicalIP(host), default: []].append(ioc.id)
            } else {
                byURLHost[host, default: []].append(ioc.id)
            }
            return true
        }
        if t.hasPrefix("ip") || Self.isIPAddress(Self.stripPort(v)) {
            let ip = Self.stripPort(v)
            guard Self.isIPAddress(ip) else { return false }
            byIP[Self.canonicalIP(ip), default: []].append(ioc.id)
            return true
        }
        if t.contains("domain") || t.contains("host") || v.contains(".") {
            let d = v.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            guard d.contains(".") else { return false }
            byDomain[d, default: []].append(ioc.id)
            return true
        }
        return false
    }

    private mutating func loadGraph(_ g: [String: Any]) {
        for raw in g["nodes"] as? [[String: Any]] ?? [] {
            guard let n = RedPillNode(json: raw) else { continue }
            nodes[n.id] = n
            guard ["malware", "tool", "intrusion-set"].contains(n.type) else { continue }
            for name in [n.name, n.key].compactMap({ $0 }) + n.aliases {
                let k = Self.normalize(name)
                if k.count >= 3, !(threatIndex[k]?.contains(n.id) ?? false) { threatIndex[k, default: []].append(n.id) }
            }
        }
        for e in g["edges"] as? [[String: Any]] ?? [] {
            guard let s = e["source"] as? String, let t = e["target"] as? String, let type = e["type"] as? String else { continue }
            switch type {
            case "uses": usedBy[t, default: []].append(s)
            case "exploits": exploits[s, default: []].append(t)
            default: break
            }
        }
    }

    // MARK: Matching

    /// Red Pill indicators that match a remote IP or domain seen by Firewalla.
    func hits(for value: String) -> [RedPillHit] {
        let v = value.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        guard !v.isEmpty else { return [] }
        var out: [RedPillHit] = []
        if Self.isIPAddress(v) {
            let ip = Self.canonicalIP(v)
            out += (byIP[ip] ?? []).map { RedPillHit(kind: .ip, ioc: iocs[$0]) }
            if let n = Self.ipv4(ip) {
                out += ranges.filter { $0.lo <= n && n <= $0.hi }.map { RedPillHit(kind: .network, ioc: iocs[$0.idx]) }
            }
            return out
        }
        out += (byDomain[v] ?? []).map { RedPillHit(kind: .domain, ioc: iocs[$0]) }
        // sub.evil.com matches a listed evil.com (never a bare top-level domain)
        var parts = v.split(separator: ".").map(String.init)
        while parts.count > 2 {
            parts.removeFirst()
            out += (byDomain[parts.joined(separator: ".")] ?? []).map { RedPillHit(kind: .parentDomain, ioc: iocs[$0]) }
        }
        out += (byURLHost[v] ?? []).map { RedPillHit(kind: .urlHost, ioc: iocs[$0]) }
        return out
    }

    /// Groups, malware and CVEs linked to an indicator's threat label in the Red Pill graph.
    func context(for ioc: RedPillIOC) -> RedPillContext {
        var ctx = RedPillContext()
        var seen = Set<String>()
        let labels = ioc.malware.components(separatedBy: CharacterSet(charactersIn: ",;/()"))
        for label in labels {
            for id in threatIndex[Self.normalize(label)] ?? [] where seen.insert(id).inserted {
                if let n = nodes[id] { ctx.threats.append(n) }
            }
        }
        var groupIDs: [String] = []
        for t in ctx.threats {
            if t.type == "intrusion-set" { groupIDs.append(t.id) } else { groupIDs += usedBy[t.id] ?? [] }
        }
        var gSeen = Set<String>()
        ctx.groups = groupIDs.filter { gSeen.insert($0).inserted && !seen.contains($0) }.compactMap { nodes[$0] }
            .sorted { ($0.victims ?? 0) > ($1.victims ?? 0) }
        var cSeen = Set<String>()
        let cveIDs = (ctx.threats.map(\.id) + ctx.groups.map(\.id)).flatMap { exploits[$0] ?? [] }
        ctx.cves = cveIDs.filter { cSeen.insert($0).inserted }.compactMap { nodes[$0] }
            .sorted { ($0.kev ? 1 : 0, $0.cvss ?? 0) > ($1.kev ? 1 : 0, $1.cvss ?? 0) }
        return ctx
    }

    // MARK: Helpers

    /// Same normalization as Red Pill's graph builder.
    static func normalize(_ s: String) -> String {
        var n = s.lowercased()
        for suffix in [" ransomware", " team", " group", " locker"] { n = n.replacingOccurrences(of: suffix, with: "") }
        return String(n.unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) && $0.isASCII }.map(Character.init))
    }

    /// "1.2.3.4:443" → "1.2.3.4", "[2001:db8::1]:443" → "2001:db8::1"; IPv6 without brackets is left alone.
    static func stripPort(_ s: String) -> String {
        if s.hasPrefix("["), let end = s.firstIndex(of: "]") { return String(s[s.index(after: s.startIndex)..<end]) }
        let colons = s.filter { $0 == ":" }.count
        if colons == 1, let i = s.firstIndex(of: ":") { return String(s[..<i]) }
        return s
    }

    static func host(ofURL s: String) -> String? {
        let withScheme = s.contains("://") ? s : "http://" + s
        guard let host = URLComponents(string: withScheme)?.host?.lowercased(), !host.isEmpty else { return nil }
        return host.hasPrefix("[") ? String(host.dropFirst().dropLast()) : host
    }

    static func ipv4(_ s: String) -> UInt32? {
        let p = s.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 4 else { return nil }
        var n: UInt32 = 0
        for x in p {
            guard !x.isEmpty, x.count <= 3, x.allSatisfy(\.isNumber), let b = UInt32(x), b <= 255 else { return nil }
            n = n << 8 | b
        }
        return n
    }

    static func isIPAddress(_ s: String) -> Bool {
        if ipv4(s) != nil { return true }
        // IPv6: hex digits and colons (with an optional embedded IPv4 tail)
        return s.contains(":") && s.count >= 2 && s.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
    }

    /// IPv4 without leading zeros; IPv6 lowercased (feeds and Firewalla both use the short form).
    static func canonicalIP(_ s: String) -> String {
        if let n = ipv4(s) { return "\(n >> 24).\(n >> 16 & 255).\(n >> 8 & 255).\(n & 255)" }
        return s.lowercased()
    }

    static func cidrRange(_ s: String) -> (lo: UInt32, hi: UInt32)? {
        let p = s.split(separator: "/")
        guard p.count == 2, let base = ipv4(String(p[0])), let bits = Int(p[1]), (8...32).contains(bits) else { return nil }
        let mask: UInt32 = bits == 32 ? .max : ~(UInt32.max >> UInt32(bits))
        return (base & mask, (base & mask) | ~mask)
    }
}
