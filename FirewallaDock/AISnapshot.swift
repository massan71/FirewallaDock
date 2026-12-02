import Foundation

/// The data sent to the AI for one analysis, built from what the app already loaded.
/// MAC addresses never leave the Mac: devices get stable labels ("device-1", …) and any
/// MAC-looking text in alarm messages is replaced too. Kept free of app state so it can be tested.
struct AISnapshot {
    /// JSON text sent to the model
    var text: String
    /// Short alarm IDs used in the snapshot ("A1", …) → the app's alarm IDs
    var alarmIDs: [String: String]
    var alarmCount: Int
    var deviceCount: Int

    static let maxAlarms = 150
    static let maxDevices = 80

    static func build(boxes: [Box], alarms: [Alarm], devices: [Device], rules: [Rule],
                      alarmTrend: [TrendPoint], reputation: [String: ThreatLevel], now: Date = Date()) -> AISnapshot {
        var labels = MACLabels()
        // Label devices in a stable order (by name) so labels don't depend on alarm order
        for d in devices.sorted(by: { $0.name.lowercased() < $1.name.lowercased() }) { _ = labels.label(for: d.id) }

        let active = alarms.filter(\.isActive).sorted { $0.ts > $1.ts }
        var alarmIDs: [String: String] = [:]
        var alarmRows: [[String: Any]] = []
        for (i, a) in active.prefix(maxAlarms).enumerated() {
            let short = "A\(i + 1)"
            alarmIDs[short] = a.id
            var row: [String: Any] = [
                "id": short,
                "type": a.typeName,
                "security": AlarmType.isSecurity(a.type),
                "age": ago(a.date, now),
                "message": labels.scrub(String(a.message.prefix(220))),
            ]
            if let dev = a.device {
                var d: [String: Any] = [:]
                if let id = dev.id { d["label"] = labels.label(for: id) }
                if let name = dev.name { d["name"] = labels.scrub(name) }
                if let ip = dev.ip { d["ip"] = ip }
                row["device"] = d
            }
            if let r = a.remote {
                var rr: [String: Any] = [:]
                if let v = r.domain { rr["domain"] = v }
                if let v = r.ip { rr["ip"] = v }
                if let v = r.region { rr["country"] = v }
                if let v = r.category { rr["category"] = v }
                if !rr.isEmpty { row["remote"] = rr }
            }
            if let dir = a.direction { row["direction"] = dir }
            if let level = reputation[a.id], level != .unknown { row["reputation"] = level.label }
            alarmRows.append(row)
        }

        let byType = Dictionary(grouping: active, by: \.typeName).mapValues(\.count)
        let deviceRows: [[String: Any]] = devices
            .sorted { ($0.totalDownload + $0.totalUpload) > ($1.totalDownload + $1.totalUpload) }
            .prefix(maxDevices)
            .map { d in
                var row: [String: Any] = [
                    "label": labels.label(for: d.id),
                    "name": labels.scrub(d.name),
                    "ip": d.ip,
                    "online": d.online,
                    "download": Fmt.bytes(d.totalDownload),
                    "upload": Fmt.bytes(d.totalUpload),
                ]
                if !d.macVendor.isEmpty { row["vendor"] = d.macVendor }
                if let n = d.network?.name { row["network"] = n }
                if let seen = d.lastSeen, !d.online { row["last_seen"] = ago(seen.asDate, now) }
                return row
            }

        let ruleRows: [[String: Any]] = rules
            .sorted { ($0.hitCount ?? 0) > ($1.hitCount ?? 0) }
            .prefix(20)
            .map { r in
                var row: [String: Any] = ["action": r.action, "target": labels.scrub(r.targetDescription), "active": r.isActive]
                if let h = r.hitCount { row["hits"] = h }
                if let s = r.scope, let v = s.value { row["applies_to"] = s.type == "device" ? labels.label(for: v) : "\(s.type) \(v)" }
                return row
            }

        let snapshot: [String: Any] = [
            "generated": ISO8601DateFormatter().string(from: now),
            "boxes": boxes.map { ["name": $0.name, "model": $0.model ?? "", "online": $0.online, "version": $0.version ?? ""] as [String: Any] },
            "alarms": [
                "active_total": active.count,
                "by_type": byType,
                "included": alarmRows.count,
                "newest_first": alarmRows,
            ] as [String: Any],
            "alarms_per_day_last_14_days": alarmTrend.suffix(14).map { Int($0.value) },
            "devices": [
                "total": devices.count,
                "online": devices.filter(\.online).count,
                "top_by_traffic": deviceRows,
            ] as [String: Any],
            "rules": [
                "total": rules.count,
                "active": rules.filter(\.isActive).count,
                "most_hit": ruleRows,
            ] as [String: Any],
        ]
        let data = (try? JSONSerialization.data(withJSONObject: snapshot, options: [.sortedKeys])) ?? Data("{}".utf8)
        return AISnapshot(text: String(data: data, encoding: .utf8) ?? "{}", alarmIDs: alarmIDs,
                          alarmCount: alarmRows.count, deviceCount: deviceRows.count)
    }

    private static func ago(_ date: Date, _ now: Date) -> String {
        let s = max(0, now.timeIntervalSince(date))
        if s < 3600 { return "\(Int(s / 60)) min ago" }
        if s < 86400 { return "\(Int(s / 3600)) h ago" }
        return "\(Int(s / 86400)) d ago"
    }
}

/// Replaces MAC addresses with stable labels.
struct MACLabels {
    private var map: [String: String] = [:]
    private static let macPattern = try! NSRegularExpression(pattern: "\\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b")

    static func isMAC(_ s: String) -> Bool {
        macPattern.firstMatch(in: s, range: NSRange(s.startIndex..., in: s))?.range.length == (s as NSString).length
    }

    /// A MAC gets "device-N"; anything else (e.g. a non-MAC device ID) is returned scrubbed.
    mutating func label(for id: String) -> String {
        guard Self.isMAC(id) else { return scrub(id) }
        let key = id.uppercased().replacingOccurrences(of: "-", with: ":")
        if let l = map[key] { return l }
        let l = "device-\(map.count + 1)"
        map[key] = l
        return l
    }

    /// Replaces every MAC address inside free text.
    mutating func scrub(_ text: String) -> String {
        let ns = text as NSString
        let matches = Self.macPattern.matches(in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return text }
        var out = text
        for m in matches.reversed() {
            let mac = ns.substring(with: m.range)
            let l = label(for: mac)
            if let r = Range(m.range, in: out) { out.replaceSubrange(r, with: l) }
        }
        return out
    }
}
