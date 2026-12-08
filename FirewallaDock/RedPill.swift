import Foundation
import OSLog
import UserNotifications

private let log = Logger(subsystem: "local.firewalladock.app", category: "redpill")

/// Where a matched IP or domain was seen.
struct RedPillSighting: Identifiable, Hashable {
    enum Origin: Hashable { case alarm(Alarm), flow(Flow) }
    var origin: Origin
    /// The remote IP or domain that matched
    var value: String
    var hits: [RedPillHit]

    var id: String {
        switch origin {
        case .alarm(let a): return "alarm|\(a.id)|\(value)"
        case .flow(let f): return "flow|\(f.id)|\(value)"
        }
    }
    var date: Date {
        switch origin {
        case .alarm(let a): return a.date
        case .flow(let f): return f.date
        }
    }
    var deviceName: String {
        switch origin {
        case .alarm(let a): return a.deviceName
        case .flow(let f): return f.deviceName
        }
    }
    var originLabel: String {
        switch origin {
        case .alarm(let a): return a.typeName
        case .flow(let f): return f.block ? "Blocked flow" : "Flow"
        }
    }
    var alarm: Alarm? { if case .alarm(let a) = origin { return a } else { return nil } }

    /// Strong hits first, then by confidence.
    var sortedHits: [RedPillHit] {
        hits.sorted { ($0.kind.isWeak ? 0 : 1, $0.ioc.confidence) > ($1.kind.isWeak ? 0 : 1, $1.ioc.confidence) }
    }
    var best: RedPillHit { sortedHits[0] }
    var isWeak: Bool { hits.allSatisfy(\.kind.isWeak) }
    var confidence: Int { best.ioc.confidence }

    /// Verdict used by the reputation column and the AI analysis.
    var level: ThreatLevel {
        if isWeak { return .suspicious }
        return confidence >= 50 ? .malicious : .suspicious
    }
}

/// Downloads the Red Pill feed and matches it against Firewalla alarms and flows, on the Mac.
@MainActor
final class RedPill: ObservableObject {
    static let shared = RedPill()

    static let defaultBaseURL = "https://massan71.github.io/breach-monitor/"
    /// Red Pill refreshes every 6 hours; check for a new version as often.
    private static let maxAge: TimeInterval = 6 * 3600

    // Settings
    @Published var enabled: Bool {
        didSet {
            UserDefaults.standard.set(enabled, forKey: "redPillEnabled")
            if enabled { Task { await update(force: false) } } else { sightings = [] }
        }
    }
    @Published var notify: Bool { didSet { UserDefaults.standard.set(notify, forKey: "redPillNotify") } }
    /// Minimum confidence (0-100) of an indicator for a notification
    @Published var notifyMinConfidence: Int { didSet { UserDefaults.standard.set(notifyMinConfidence, forKey: "redPillNotifyMin") } }
    @Published var baseURL: String { didSet { UserDefaults.standard.set(baseURL, forKey: "redPillBaseURL") } }

    // State
    @Published private(set) var feed = RedPillFeed()
    @Published private(set) var sightings: [RedPillSighting] = []
    @Published private(set) var isUpdating = false
    @Published private(set) var lastDownload: Date?
    @Published private(set) var lastError: String?

    private var contextCache: [Int: RedPillContext] = [:]
    /// Sightings already notified (persisted, so a restart doesn't notify them again)
    private var notifiedIDs: Set<String>

    private static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral   // no cookies
        cfg.timeoutIntervalForRequest = 60
        return URLSession(configuration: cfg)
    }()

    private init() {
        let d = UserDefaults.standard
        enabled = d.bool(forKey: "redPillEnabled")
        notify = d.object(forKey: "redPillNotify") as? Bool ?? true
        notifyMinConfidence = d.object(forKey: "redPillNotifyMin") as? Int ?? 50
        baseURL = d.string(forKey: "redPillBaseURL") ?? Self.defaultBaseURL
        notifiedIDs = Set(d.stringArray(forKey: "redPillNotified") ?? [])
        lastDownload = d.object(forKey: "redPillLastDownload") as? Date
        loadCachedFeed()
    }

    var strongCount: Int { sightings.filter { !$0.isWeak }.count }
    var feedURL: URL? { normalizedBase.flatMap { URL(string: $0) } }

    private var normalizedBase: String? {
        var s = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.lowercased().hasPrefix("https://") else { return nil }   // HTTPS only
        if !s.hasSuffix("/") { s += "/" }
        return s
    }

    func context(for ioc: RedPillIOC) -> RedPillContext {
        if let c = contextCache[ioc.id] { return c }
        let c = feed.context(for: ioc)
        contextCache[ioc.id] = c
        return c
    }

    /// Red Pill page of a graph entity (group, malware, CVE).
    func entityURL(_ node: RedPillNode) -> URL? {
        guard let base = normalizedBase,
              let id = node.id.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed.subtracting(CharacterSet(charactersIn: "&=+"))) else { return nil }
        return URL(string: base + "entity.html?id=" + id)
    }

    /// Matches on one alarm, for the reputation sheet.
    func sightings(for alarm: Alarm) -> [RedPillSighting] {
        sightings.filter { $0.alarm?.id == alarm.id }
    }

    func level(for alarm: Alarm) -> ThreatLevel? {
        sightings(for: alarm).map(\.level).max()
    }

    // MARK: Refresh

    /// Called after each Firewalla refresh and after flows are loaded.
    func didRefresh(_ store: Store) {
        guard enabled else { return }
        rematch(store)
        if lastDownload.map({ Date().timeIntervalSince($0) > Self.maxAge }) ?? true {
            Task { await update(force: false) }
        }
    }

    /// Downloads the feed when Red Pill published a new version (or always with `force`).
    func update(force: Bool) async {
        guard enabled, !isUpdating else { return }
        guard let base = normalizedBase, let iocsURL = URL(string: base + "api/iocs.json"),
              let graphURL = URL(string: base + "graph.json") else {
            lastError = "The feed address must start with https://"
            return
        }
        isUpdating = true
        defer { isUpdating = false }
        do {
            let iocs = try await download(iocsURL, cacheName: "redpill-iocs.json", force: force)
            // The graph only adds context: keep going without it
            let graph = try? await download(graphURL, cacheName: "redpill-graph.json", force: force)
            if iocs.changed || graph?.changed == true || feed.iocs.isEmpty {
                let parsed = try await Task.detached(priority: .utility) {
                    try RedPillFeed(iocsData: iocs.data, graphData: graph?.data)
                }.value
                feed = parsed
                contextCache = [:]
                log.notice("Red Pill feed loaded: \(parsed.iocs.count, privacy: .public) indicators")
            }
            lastDownload = Date()
            UserDefaults.standard.set(lastDownload, forKey: "redPillLastDownload")
            lastError = nil
            rematch(Store.shared)
        } catch {
            lastError = "Could not update the Red Pill feed: \(error.localizedDescription)"
            log.error("Red Pill update failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// GET with If-None-Match, so an unchanged file isn't downloaded again.
    private func download(_ url: URL, cacheName: String, force: Bool) async throws -> (data: Data, changed: Bool) {
        let cached = try? Data(contentsOf: Self.cacheFile(cacheName))
        var req = URLRequest(url: url)
        let etagKey = "redPillETag-\(cacheName)"
        if !force, cached != nil, let etag = UserDefaults.standard.string(forKey: etagKey) {
            req.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        let (data, resp) = try await Self.session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        if http.statusCode == 304, let cached { return (cached, false) }
        guard http.statusCode == 200 else { throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode) for \(url.lastPathComponent)"]) }
        try? FileManager.default.createDirectory(at: Self.cacheDir, withIntermediateDirectories: true)
        try? data.write(to: Self.cacheFile(cacheName), options: .atomic)
        UserDefaults.standard.set(http.value(forHTTPHeaderField: "ETag"), forKey: etagKey)
        return (data, true)
    }

    private static var cacheDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("FirewallaDock", isDirectory: true)
    }
    private static func cacheFile(_ name: String) -> URL { cacheDir.appendingPathComponent(name) }

    private func loadCachedFeed() {
        guard let iocs = try? Data(contentsOf: Self.cacheFile("redpill-iocs.json")) else { return }
        let graph = try? Data(contentsOf: Self.cacheFile("redpill-graph.json"))
        if let parsed = try? RedPillFeed(iocsData: iocs, graphData: graph) { feed = parsed }
    }

    // MARK: Matching

    /// Matches the feed against the remote IPs and domains of active alarms and loaded flows.
    func rematch(_ store: Store) {
        guard enabled, !feed.iocs.isEmpty else { sightings = []; return }
        var out: [RedPillSighting] = []
        var memo: [String: [RedPillHit]] = [:]
        func hits(_ v: String) -> [RedPillHit] {
            if let h = memo[v] { return h }
            let h = feed.hits(for: v)
            memo[v] = h
            return h
        }
        for a in store.activeAlarms {
            for ind in Indicator.from(a) {
                let h = hits(ind.value)
                if !h.isEmpty { out.append(RedPillSighting(origin: .alarm(a), value: ind.value, hits: h)) }
            }
        }
        for f in store.flows {
            var values: [String] = []
            for ref in [f.destination, f.source].compactMap({ $0 }) {
                if let ip = ref.ip, Indicator.isPublicIP(ip) { values.append(ip) }
                if let name = ref.name?.lowercased(), Indicator.isPublicDomain(name) { values.append(name) }
            }
            for v in Set(values) {
                let h = hits(v)
                if !h.isEmpty { out.append(RedPillSighting(origin: .flow(f), value: v, hits: h)) }
            }
        }
        sightings = out.sorted { ($0.isWeak ? 0 : 1, $0.date) > ($1.isWeak ? 0 : 1, $1.date) }
        notifyNew()
    }

    // MARK: Notifications

    private func notifyNew() {
        let fresh = sightings.filter { !$0.isWeak && !notifiedIDs.contains($0.id) && $0.confidence >= notifyMinConfidence }
        notifiedIDs.formUnion(fresh.map(\.id))
        // Forget sightings that are gone, so the list doesn't grow forever
        notifiedIDs.formIntersection(Set(sightings.map(\.id)))
        UserDefaults.standard.set(Array(notifiedIDs), forKey: "redPillNotified")
        guard notify, !fresh.isEmpty, Bundle.main.bundleIdentifier != nil else { return }
        for s in fresh.prefix(3) {
            let content = UNMutableNotificationContent()
            let threat = s.best.ioc.malware.isEmpty ? "a known threat" : s.best.ioc.malware
            content.title = "Red Pill: \(s.value) is a known indicator"
            content.body = "\(s.deviceName.isEmpty ? "A device" : s.deviceName) (\(s.originLabel.lowercased())) — \(threat), confidence \(s.confidence)%. Open FirewallaDock to see the context."
            content.sound = .default
            UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "redpill-\(s.id)", content: content, trigger: nil))
        }
        if fresh.count > 3 {
            let content = UNMutableNotificationContent()
            content.title = "Red Pill: \(fresh.count - 3) more matches"
            content.body = "Open FirewallaDock → Red Pill to review them."
            UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "redpill-more-\(Date().timeIntervalSince1970)", content: content, trigger: nil))
        }
    }
}
