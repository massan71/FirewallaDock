import Foundation
import OSLog

private let log = Logger(subsystem: "local.firewalladock.app", category: "abusereport")

// MARK: - Categories

/// AbuseIPDB report categories (https://www.abuseipdb.com/categories).
struct AbuseCategory: Identifiable, Hashable {
    var id: Int
    var name: String

    static let all: [AbuseCategory] = [
        (14, "Port Scan"), (15, "Hacking"), (18, "Brute-Force"), (21, "Web App Attack"),
        (22, "SSH"), (23, "IoT Targeted"), (19, "Bad Web Bot"), (16, "SQL Injection"),
        (20, "Exploited Host"), (4, "DDoS Attack"), (5, "FTP Brute-Force"), (7, "Phishing"),
        (11, "Email Spam"), (10, "Web Spam"), (12, "Blog Spam"), (9, "Open Proxy"),
        (13, "VPN IP"), (17, "Spoofing"), (6, "Ping of Death"), (3, "Fraud Orders"),
        (8, "Fraud VoIP"), (1, "DNS Compromise"), (2, "DNS Poisoning"),
    ].map { AbuseCategory(id: $0.0, name: $0.1) }

    static func name(_ id: Int) -> String { all.first { $0.id == id }?.name ?? "#\(id)" }
}

// MARK: - Draft

/// What will be sent: the IP, categories, a comment and the time of the attack.
struct AbuseReportDraft {
    var ip: String
    var categories: Set<Int> = []
    var comment = ""
    var timestamp: Date?

    /// Suggests categories and a comment from an alarm, without anything about your network:
    /// the alarm message is not used because it names your device.
    init(ip: String, alarm: Alarm?) {
        self.ip = ip
        guard let alarm else { return }
        timestamp = alarm.date
        let proto = (alarm.device?.proto ?? alarm.remote?.proto)?.uppercased()
        let localPort = alarm.device?.port
        let inbound = alarm.direction == "inbound"

        if inbound {
            categories = [14, 15]
            switch localPort {
            case 22?: categories.formUnion([18, 22])
            case 21?: categories.formUnion([5])
            case 23?, 2323?: categories.formUnion([18, 23])
            default: break
            }
        }

        var parts: [String] = []
        if inbound {
            var s = "Unsolicited inbound \(proto.map { "\($0) " } ?? "")connection"
            if let localPort { s += " to port \(localPort)" }
            parts.append(s)
        } else {
            parts.append("\(alarm.typeName) involving this address")
        }
        parts.append("at \(Self.utc.string(from: alarm.date)) UTC")
        var text = parts.joined(separator: " ") + "."
        if AlarmType.isSecurity(alarm.type) { text += " Flagged as a threat by our firewall." }
        comment = text
    }

    private static let utc: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    /// Things in the comment that would reveal your network: private IPs, MAC addresses,
    /// e-mail addresses and the names of your devices.
    func privacyProblems(deviceNames: [String]) -> [String] {
        var out: [String] = []
        let c = comment
        let privateV4 = #"\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}(\.\d{1,3})?\b"#
        if c.range(of: privateV4, options: .regularExpression) != nil { out.append("a private IP address") }
        if c.range(of: #"(?i)\b(fe80|fd[0-9a-f]{2}|fc[0-9a-f]{2}):[0-9a-f:]+"#, options: .regularExpression) != nil {
            out.append("a local IPv6 address")
        }
        if c.range(of: #"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"#, options: .regularExpression) != nil { out.append("a MAC address") }
        if c.range(of: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#, options: .regularExpression) != nil { out.append("an e-mail address") }
        let lower = c.lowercased()
        let generic: Set<String> = ["unknown", "device", "host", "server", "router", "phone", "camera", "lan", "wan"]
        let names = deviceNames
            .map { $0.lowercased().trimmingCharacters(in: .whitespaces) }
            .filter { $0.count >= 3 && !generic.contains($0) }
        if let n = names.first(where: { name in
            lower.range(of: "\\b\(NSRegularExpression.escapedPattern(for: name))\\b", options: .regularExpression) != nil
        }) {
            out.append("the name of your device “\(n)”")
        }
        return out
    }
}

// MARK: - Client

enum AbuseReportError: LocalizedError {
    case noKey, rejected(String), http(Int)
    var errorDescription: String? {
        switch self {
        case .noKey: return "No AbuseIPDB API key. Add it in Settings → Threat Intelligence."
        case .rejected(let s): return s
        case .http(let c): return "AbuseIPDB answered HTTP \(c)"
        }
    }
}

enum AbuseIPDBReporter {
    static let endpoint = URL(string: "https://api.abuseipdb.com/api/v2/report")!

    private static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 20
        return URLSession(configuration: cfg)
    }()

    static func request(_ d: AbuseReportDraft, key: String) -> URLRequest {
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.setValue(key, forHTTPHeaderField: "Key")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var form = URLComponents()
        form.queryItems = [
            URLQueryItem(name: "ip", value: d.ip),
            URLQueryItem(name: "categories", value: d.categories.sorted().map(String.init).joined(separator: ",")),
        ]
        let comment = d.comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if !comment.isEmpty { form.queryItems?.append(URLQueryItem(name: "comment", value: comment)) }
        if let t = d.timestamp { form.queryItems?.append(URLQueryItem(name: "timestamp", value: ISO8601DateFormatter().string(from: t))) }
        // URLComponents leaves "+" alone, which a form decoder reads as a space
        req.httpBody = form.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
        return req
    }

    /// Sends the report; returns AbuseIPDB's new confidence score for the IP.
    static func send(_ d: AbuseReportDraft, key: String) async throws -> Int? {
        let (data, resp) = try await session.data(for: request(d, key: key))
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        struct OK: Decodable { struct D: Decodable { var abuseConfidenceScore: Int? }; var data: D }
        struct Fail: Decodable { struct E: Decodable { var detail: String? }; var errors: [E] }
        if (200..<300).contains(code), let ok = try? JSONDecoder().decode(OK.self, from: data) {
            return ok.data.abuseConfidenceScore
        }
        if let fail = try? JSONDecoder().decode(Fail.self, from: data), let detail = fail.errors.first?.detail {
            throw code == 401 || code == 403 ? AbuseReportError.rejected("API key not accepted: \(detail)") : AbuseReportError.rejected(detail)
        }
        throw AbuseReportError.http(code)
    }
}

// MARK: - History

struct AbuseReportRecord: Codable, Hashable, Identifiable {
    var ip: String
    var date: Date
    var categories: [Int]
    var score: Int?
    var id: String { "\(ip)@\(date.timeIntervalSince1970)" }
}

/// Sends reports and remembers them, so the app can say "reported 2 hours ago"
/// and avoid AbuseIPDB's 15-minute limit per IP.
@MainActor
final class AbuseReports: ObservableObject {
    static let shared = AbuseReports()
    static let cooldown: TimeInterval = 15 * 60

    @Published private(set) var history: [AbuseReportRecord] = []
    @Published private(set) var sending: Set<String> = []

    private init() {
        if let data = UserDefaults.standard.data(forKey: "abuseReports"),
           let h = try? JSONDecoder().decode([AbuseReportRecord].self, from: data) { history = h }
    }

    var hasKey: Bool { !(ThreatIntel.shared.keys[.abuseIPDB] ?? "").isEmpty }

    func last(for ip: String) -> AbuseReportRecord? { history.first { $0.ip == ip } }

    /// Seconds left before the same IP can be reported again (0 if it can).
    func waitTime(for ip: String) -> TimeInterval {
        guard let last = last(for: ip) else { return 0 }
        return max(0, Self.cooldown - Date().timeIntervalSince(last.date))
    }

    func send(_ draft: AbuseReportDraft) async throws -> Int? {
        guard let key = ThreatIntel.shared.keys[.abuseIPDB], !key.isEmpty else { throw AbuseReportError.noKey }
        sending.insert(draft.ip)
        defer { sending.remove(draft.ip) }
        let score = try await AbuseIPDBReporter.send(draft, key: key)
        log.notice("Reported an IP to AbuseIPDB (categories \(draft.categories.sorted().map(String.init).joined(separator: ","), privacy: .public))")
        history.insert(AbuseReportRecord(ip: draft.ip, date: Date(), categories: draft.categories.sorted(), score: score), at: 0)
        if history.count > 500 { history.removeLast(history.count - 500) }
        if let data = try? JSONEncoder().encode(history) { UserDefaults.standard.set(data, forKey: "abuseReports") }
        // Refresh the reputation so the new report shows up
        if ThreatIntel.shared.isConfigured { ThreatIntel.shared.check(Indicator(kind: .ip, value: draft.ip)) }
        return score
    }
}
