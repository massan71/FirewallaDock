import Foundation
import Network
import os

private let log = Logger(subsystem: "local.firewalladock.app", category: "trace")

// MARK: - Target

/// An IP address or domain to trace.
struct TraceTarget: Hashable, Codable, Identifiable {
    enum Kind: String, Codable { case ip, domain }
    var kind: Kind
    var value: String
    var id: String { "\(kind.rawValue):\(value)" }

    var isPublic: Bool {
        kind == .domain ? Indicator.isPublicDomain(value) : Indicator.isPublicIP(value)
    }

    /// Reads what the user typed or pasted: an IP (also `[v6]:port`, `v4:port`) or a domain/URL.
    static func parse(_ raw: String) -> TraceTarget? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if let url = URL(string: s), let host = url.host, url.scheme != nil { s = host }
        if s.hasPrefix("["), let end = s.firstIndex(of: "]") { s = String(s[s.index(after: s.startIndex)..<end]) }
        if IPv6Address(s) != nil { return TraceTarget(kind: .ip, value: s.lowercased()) }
        let parts = s.split(separator: ":")
        if parts.count == 2, Int(parts[1]) != nil { s = String(parts[0]) }
        if IPv4Address(s) != nil, s.split(separator: ".").count == 4 { return TraceTarget(kind: .ip, value: s) }
        let d = s.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let label = "[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
        guard d.range(of: "^(\(label)\\.)+[a-z][a-z0-9-]{0,62}$", options: .regularExpression) != nil else { return nil }
        return TraceTarget(kind: .domain, value: d)
    }

    /// Search query for this target in the Firewalla alarm search box.
    var alarmQuery: String {
        "\(kind == .ip ? "remote.ip" : "remote.domain"):\"\(value)\""
    }
}

// MARK: - Results

/// Geolocation and network owner from ipinfo.io.
struct GeoInfo: Decodable, Hashable {
    var hostname: String?
    var city: String?
    var region: String?
    var country: String?
    var loc: String?
    var org: String?
    var timezone: String?
    var anycast: Bool?

    var coordinate: (lat: Double, lon: Double)? {
        let p = (loc ?? "").split(separator: ",").compactMap { Double($0) }
        return p.count == 2 ? (p[0], p[1]) : nil
    }
    var place: String {
        var parts = [city, region].compactMap { $0 }.filter { !$0.isEmpty }
        if let country, !country.isEmpty { parts.append(Self.countryName(country)) }
        return parts.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }.joined(separator: ", ")
    }
    /// "AS15169 Google LLC" → ("AS15169", "Google LLC")
    var asn: (number: String, name: String)? {
        guard let org, org.hasPrefix("AS"), let sp = org.firstIndex(of: " ") else { return nil }
        return (String(org[..<sp]), String(org[org.index(after: sp)...]))
    }
    static func countryName(_ code: String) -> String {
        Locale(identifier: "en_US").localizedString(forRegionCode: code).map { "\($0) (\(code))" } ?? code
    }
}

/// A contact found in RDAP (the structured successor of whois).
struct RDAPContact: Hashable, Identifiable {
    var roles: [String]
    var name: String
    var emails: [String]
    var phones: [String]
    var address: String?
    var handle: String?
    var id: String { (handle ?? name) + roles.joined() }
}

/// Registration data from RDAP, for an IP network or a domain.
struct Registration: Hashable {
    var handle: String?
    var name: String?
    var range: String?
    var type: String?
    var country: String?
    var registered: Date?
    var lastChanged: Date?
    var expires: Date?
    var statuses: [String] = []
    var nameservers: [String] = []
    var dnssec: Bool?
    var contacts: [RDAPContact] = []
    var remarks: [String] = []
    var whoisServer: String?
    var source: URL?
    var rawJSON: String?

    var registrar: RDAPContact? { contacts.first { $0.roles.contains("registrar") } }
    /// The holder; RIPE also lists maintainer objects (name = handle) as registrants, so real names win.
    var registrant: RDAPContact? {
        let all = contacts.filter { $0.roles.contains("registrant") }
        return all.first { $0.name != $0.handle } ?? all.first
    }
    /// Where to report abuse: the abuse contact's e-mail.
    var abuseEmail: String? { contacts.first { $0.roles.contains("abuse") }?.emails.first }
}

struct TraceResult {
    var target: TraceTarget
    var startedAt = Date()
    var finished = false

    // Internet lookups (public targets only)
    var reverseDNS: [String] = []
    var addresses: [String] = []          // a domain's A/AAAA records
    var geo: GeoInfo?
    var registration: Registration?
    var errors: [String: String] = [:]    // lookup name → error

    // Firewalla logs
    var alarms: [Alarm] = []
    var alarmsLoaded = false
    var alarmsTruncated = false
    var localDevices: [Device] = []
    var rules: [Rule] = []
    var flows: [Flow] = []

    /// Devices involved in the alarms, most alarms first.
    var involvedDevices: [(name: String, count: Int, last: Date)] {
        var by: [String: (Int, Date)] = [:]
        for a in alarms {
            let name = a.deviceName.isEmpty ? "Unknown device" : a.deviceName
            let cur = by[name] ?? (0, .distantPast)
            by[name] = (cur.0 + 1, max(cur.1, a.date))
        }
        return by.map { ($0.key, $0.value.0, $0.value.1) }.sorted { ($0.count, $0.last) > ($1.count, $1.last) }
    }
    var firstSeen: Date? { alarms.map(\.date).min() }
    var lastSeen: Date? { alarms.map(\.date).max() }
}

// MARK: - Lookups

/// Public lookups. Only the IP or domain being traced is sent, never data about your network.
enum TraceLookup {
    static let rdapBase = "https://rdap.org"
    static let dohBase = "https://cloudflare-dns.com/dns-query"
    static let geoBase = "https://ipinfo.io"

    enum Failure: LocalizedError {
        case http(Int), notFound, rateLimited, decoding
        var errorDescription: String? {
            switch self {
            case .http(let c): return "HTTP \(c)"
            case .notFound: return "Not found"
            case .rateLimited: return "Too many requests, try again later"
            case .decoding: return "Unexpected answer"
            }
        }
    }

    private static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1"
        cfg.httpAdditionalHeaders = ["User-Agent": "FirewallaDock/\(v)"]
        return URLSession(configuration: cfg)
    }()

    private static func get(_ url: URL, accept: String) async throws -> (Data, URL) {
        var req = URLRequest(url: url)
        req.setValue(accept, forHTTPHeaderField: "Accept")
        let (data, resp) = try await session.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        switch code {
        case 200..<300: return (data, resp.url ?? url)
        case 404: throw Failure.notFound
        case 429: throw Failure.rateLimited
        default: throw Failure.http(code)
        }
    }

    // MARK: DNS over HTTPS

    static func dns(_ name: String, type: Int) async throws -> [String] {
        var c = URLComponents(string: dohBase)!
        c.queryItems = [URLQueryItem(name: "name", value: name), URLQueryItem(name: "type", value: String(type))]
        let (data, _) = try await get(c.url!, accept: "application/dns-json")
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Failure.decoding }
        let answers = json["Answer"] as? [[String: Any]] ?? []
        return answers.compactMap { a in
            guard (a["type"] as? Int) == type, let d = a["data"] as? String else { return nil }
            return d.hasSuffix(".") ? String(d.dropLast()) : d
        }
    }

    /// in-addr.arpa / ip6.arpa name for a PTR query.
    static func reverseName(_ ip: String) -> String? {
        if let v4 = IPv4Address(ip) {
            return [UInt8](v4.rawValue).reversed().map(String.init).joined(separator: ".") + ".in-addr.arpa"
        }
        if let v6 = IPv6Address(ip) {
            let nibbles = [UInt8](v6.rawValue).flatMap { [$0 >> 4, $0 & 0xF] }
            return nibbles.reversed().map { String($0, radix: 16) }.joined(separator: ".") + ".ip6.arpa"
        }
        return nil
    }

    static func reverseDNS(_ ip: String) async throws -> [String] {
        guard let name = reverseName(ip) else { return [] }
        return try await dns(name, type: 12)
    }

    static func resolve(_ domain: String) async throws -> [String] {
        async let a = dns(domain, type: 1)
        async let aaaa = dns(domain, type: 28)
        return try await a + aaaa
    }

    // MARK: Geolocation

    static func geo(_ ip: String) async throws -> GeoInfo {
        let (data, _) = try await get(URL(string: "\(geoBase)/\(ip)/json")!, accept: "application/json")
        do { return try JSONDecoder().decode(GeoInfo.self, from: data) } catch { throw Failure.decoding }
    }

    // MARK: RDAP (whois)

    static func rdap(_ target: TraceTarget) async throws -> Registration {
        let path = target.kind == .ip ? "ip" : "domain"
        let (data, finalURL) = try await get(URL(string: "\(rdapBase)/\(path)/\(target.value)")!, accept: "application/rdap+json")
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Failure.decoding }
        var r = parseRDAP(json)
        r.source = finalURL
        if let pretty = try? JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .sortedKeys]) {
            r.rawJSON = String(data: pretty, encoding: .utf8)
        }
        return r
    }

    static func parseRDAP(_ j: [String: Any]) -> Registration {
        var r = Registration()
        r.handle = j["handle"] as? String
        r.name = (j["name"] as? String) ?? (j["ldhName"] as? String)?.lowercased()
        r.type = j["type"] as? String
        r.country = j["country"] as? String
        r.whoisServer = j["port43"] as? String
        r.statuses = j["status"] as? [String] ?? []
        r.nameservers = (j["nameservers"] as? [[String: Any]] ?? []).compactMap { ($0["ldhName"] as? String)?.lowercased() }
        r.dnssec = (j["secureDNS"] as? [String: Any])?["delegationSigned"] as? Bool

        if let start = j["startAddress"] as? String, let end = j["endAddress"] as? String {
            let cidrs = (j["cidr0_cidrs"] as? [[String: Any]] ?? []).compactMap { c -> String? in
                guard let p = (c["v4prefix"] as? String) ?? (c["v6prefix"] as? String), let l = c["length"] as? Int else { return nil }
                return "\(p)/\(l)"
            }
            r.range = cidrs.isEmpty ? "\(start) – \(end)" : "\(start) – \(end)  (\(cidrs.joined(separator: ", ")))"
        }
        for e in j["events"] as? [[String: Any]] ?? [] {
            guard let action = e["eventAction"] as? String, let date = (e["eventDate"] as? String).flatMap(parseDate) else { continue }
            switch action {
            case "registration": r.registered = date
            case "last changed": r.lastChanged = date
            case "expiration": r.expires = date
            default: break
            }
        }
        r.remarks = (j["remarks"] as? [[String: Any]] ?? [])
            .flatMap { ($0["description"] as? [String]) ?? [] }
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        r.contacts = contacts(j["entities"])
        return r
    }

    /// Flattens nested entities (ARIN and others put the abuse contact inside the registrant).
    private static func contacts(_ any: Any?) -> [RDAPContact] {
        var out: [RDAPContact] = []
        for e in any as? [[String: Any]] ?? [] {
            let roles = e["roles"] as? [String] ?? []
            var c = RDAPContact(roles: roles, name: "", emails: [], phones: [], handle: e["handle"] as? String)
            if let vcard = (e["vcardArray"] as? [Any])?.dropFirst().first as? [[Any]] {
                for prop in vcard where prop.count >= 4 {
                    let key = prop[0] as? String ?? ""
                    let value = prop[3]
                    switch key {
                    case "fn": c.name = value as? String ?? c.name
                    case "org": if c.name.isEmpty { c.name = value as? String ?? "" }
                    case "email": if let v = value as? String, !v.isEmpty { c.emails.append(v) }
                    case "tel": if let v = value as? String, !v.isEmpty { c.phones.append(v.replacingOccurrences(of: "tel:", with: "")) }
                    case "adr":
                        if let label = (prop[1] as? [String: Any])?["label"] as? String {
                            c.address = label.replacingOccurrences(of: "\n", with: ", ")
                        } else if let parts = value as? [Any] {
                            let flat = parts.flatMap { ($0 as? [String]) ?? [($0 as? String) ?? ""] }.filter { !$0.isEmpty }
                            if !flat.isEmpty { c.address = flat.joined(separator: ", ") }
                        }
                    default: break
                    }
                }
            }
            if c.name.isEmpty { c.name = c.handle ?? roles.first?.capitalized ?? "" }
            if !c.name.isEmpty || !c.emails.isEmpty { out.append(c) }
            out += contacts(e["entities"])
        }
        // Same contact listed twice (e.g. by handle under two parents): keep the first
        var seen = Set<String>()
        return out.filter { seen.insert($0.id).inserted }
    }

    static func parseDate(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withFullDate]
        return f.date(from: String(s.prefix(10)))
    }

    // MARK: Matching against the data already loaded

    /// Rules whose target is this IP/domain, a network containing the IP, or a parent domain.
    static func rules(_ rules: [Rule], matching t: TraceTarget) -> [Rule] {
        rules.filter { rule in
            guard let target = rule.target, let v = target.value?.lowercased() else { return false }
            switch (t.kind, target.type) {
            case (.ip, "ip"): return v == t.value
            case (.ip, "net"): return cidr(v, contains: t.value)
            case (.domain, "domain"): return t.value == v || t.value.hasSuffix("." + v)
            default: return false
            }
        }
    }

    static func cidr(_ net: String, contains ip: String) -> Bool {
        let p = net.split(separator: "/")
        guard p.count == 2, let len = Int(p[1]) else { return net == ip }
        if let n = IPv4Address(String(p[0])), let a = IPv4Address(ip), (0...32).contains(len) {
            let mask: UInt32 = len == 0 ? 0 : ~UInt32(0) << (32 - len)
            return bits32(n.rawValue) & mask == bits32(a.rawValue) & mask
        }
        if let n = IPv6Address(String(p[0])), let a = IPv6Address(ip), (0...128).contains(len) {
            let nb = [UInt8](n.rawValue), ab = [UInt8](a.rawValue)
            var left = len
            for i in 0..<16 where left > 0 {
                let m: UInt8 = left >= 8 ? 0xFF : ~UInt8(0) << (8 - left)
                if nb[i] & m != ab[i] & m { return false }
                left -= 8
            }
            return true
        }
        return false
    }

    private static func bits32(_ d: Data) -> UInt32 { d.reduce(0) { $0 << 8 | UInt32($1) } }

    static func flows(_ flows: [Flow], matching t: TraceTarget, addresses: [String]) -> [Flow] {
        let ips = Set([t.value] + addresses)
        return flows.filter { f in
            let ends = [f.destination, f.source, f.device].compactMap { $0 }
            if t.kind == .ip { return ends.contains { $0.ip.map { ips.contains($0.lowercased()) } ?? false } }
            return ends.contains { e in
                let n = (e.name ?? "").lowercased()
                return n == t.value || n.hasSuffix("." + t.value) || (e.ip.map { ips.contains($0) } ?? false)
            }
        }
    }
}

// MARK: - Tracer

@MainActor
final class IPTracer: ObservableObject {
    static let shared = IPTracer()

    @Published private(set) var result: TraceResult?
    @Published private(set) var recent: [TraceTarget] = []
    /// Set to ask the main window to show the IP Trace section.
    @Published var showRequested = false

    private var task: Task<Void, Never>?
    private var cache: [String: TraceResult] = [:]   // internet lookups, 1 hour
    private static let cacheTTL: TimeInterval = 3600
    private static let maxAlarms = 500

    private init() {
        if let data = UserDefaults.standard.data(forKey: "traceRecent"),
           let r = try? JSONDecoder().decode([TraceTarget].self, from: data) { recent = r }
    }

    var isRunning: Bool { result.map { !$0.finished } ?? false }

    /// Starts a trace and brings the IP Trace section forward.
    func trace(_ target: TraceTarget, store: Store, show: Bool = true, refresh: Bool = false) {
        task?.cancel()
        remember(target)
        if show { showRequested = true }
        if refresh { cache[target.id] = nil }

        var r = TraceResult(target: target)
        let cached = cache[target.id].flatMap { Date().timeIntervalSince($0.startedAt) < Self.cacheTTL ? $0 : nil }
        if let cached {
            r.reverseDNS = cached.reverseDNS
            r.addresses = cached.addresses
            r.geo = cached.geo
            r.registration = cached.registration
            r.errors = cached.errors.filter { $0.key != "Firewalla alarms" }
        }
        let cachedInternet = cached != nil
        r.rules = TraceLookup.rules(store.rules, matching: target)
        if target.kind == .ip { r.localDevices = store.devices.filter { $0.ip.lowercased() == target.value } }
        r.flows = TraceLookup.flows(store.flows, matching: target, addresses: r.addresses)
        result = r

        let api = store.api
        let configured = store.isConfigured
        task = Task { [weak self] in
            await withTaskGroup(of: Void.self) { group in
                if configured {
                    group.addTask { await self?.loadAlarms(api: api, target: target) }
                }
                if target.isPublic && !cachedInternet {
                    group.addTask { await self?.internetLookups(target, store: store) }
                }
            }
            guard let self, !Task.isCancelled, self.result?.target == target else { return }
            self.result?.finished = true
            if !configured { self.result?.alarmsLoaded = true }
            // Keep the internet lookups for an hour from when they were made (a cached answer doesn't renew it)
            if target.isPublic, !cachedInternet, let r = self.result, r.errors.isEmpty { self.cache[target.id] = r }
        }
    }

    func clearRecent() {
        recent = []
        UserDefaults.standard.removeObject(forKey: "traceRecent")
    }

    private func remember(_ t: TraceTarget) {
        recent.removeAll { $0 == t }
        recent.insert(t, at: 0)
        if recent.count > 20 { recent.removeLast(recent.count - 20) }
        if let data = try? JSONEncoder().encode(recent) { UserDefaults.standard.set(data, forKey: "traceRecent") }
    }

    private func update(_ target: TraceTarget, _ change: (inout TraceResult) -> Void) {
        guard var r = result, r.target == target, !Task.isCancelled else { return }
        change(&r)
        result = r
    }

    private func loadAlarms(api: FirewallaAPI, target: TraceTarget) async {
        do {
            let alarms = try await api.alarms(query: target.alarmQuery, max: Self.maxAlarms)
            update(target) {
                $0.alarms = alarms.sorted { $0.ts > $1.ts }
                $0.alarmsTruncated = alarms.count >= Self.maxAlarms
                $0.alarmsLoaded = true
            }
        } catch {
            log.error("Trace alarms failed: \(error.localizedDescription, privacy: .public)")
            update(target) {
                $0.errors["Firewalla alarms"] = error.localizedDescription
                $0.alarmsLoaded = true
            }
        }
    }

    private func internetLookups(_ target: TraceTarget, store: Store) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.lookup("Registration (RDAP)", target) { r in
                let reg = try await TraceLookup.rdap(target)
                r.registration = reg
            } }
            if target.kind == .ip {
                group.addTask { await self.lookup("Reverse DNS", target) { r in
                    r.reverseDNS = try await TraceLookup.reverseDNS(target.value)
                } }
                group.addTask { await self.lookup("Location", target) { r in
                    r.geo = try await TraceLookup.geo(target.value)
                } }
            } else {
                group.addTask {
                    await self.lookup("DNS", target) { r in
                        r.addresses = try await TraceLookup.resolve(target.value)
                    }
                    // Locate the domain's first public address
                    let first = await self.result?.addresses.first { Indicator.isPublicIP($0) }
                    if let first {
                        await self.lookup("Location", target) { r in r.geo = try await TraceLookup.geo(first) }
                    }
                    await MainActor.run {
                        self.update(target) { $0.flows = TraceLookup.flows(store.flows, matching: target, addresses: $0.addresses) }
                    }
                }
            }
        }
    }

    private func lookup(_ name: String, _ target: TraceTarget, _ body: @escaping (inout TraceResult) async throws -> Void) async {
        guard var copy = result, copy.target == target else { return }
        do {
            try await body(&copy)
            update(target) { r in
                r.reverseDNS = copy.reverseDNS.isEmpty ? r.reverseDNS : copy.reverseDNS
                r.addresses = copy.addresses.isEmpty ? r.addresses : copy.addresses
                r.geo = copy.geo ?? r.geo
                r.registration = copy.registration ?? r.registration
                r.errors[name] = nil
            }
        } catch is CancellationError {
        } catch {
            if (error as? URLError)?.code == .cancelled { return }
            log.error("Trace \(name, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
            update(target) { $0.errors[name] = error.localizedDescription }
        }
    }
}
