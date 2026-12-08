// Checks the Red Pill matcher outside the app, against the live feed or saved files.
//
//   swiftc -O FirewallaDock/RedPillFeed.swift scripts/redpill_check.swift -o build/redpill_check
//   build/redpill_check                     # self-test + summary of the live feed
//   build/redpill_check 1.2.3.4 evil.com    # what Red Pill knows about these IPs or domains
//
// Only public Red Pill files are downloaded; the values you pass are matched locally.
import Foundation

@main
struct RedPillCheck {
    static func fail(_ msg: String) -> Never { FileHandle.standardError.write(Data("FAIL: \(msg)\n".utf8)); exit(1) }
    static func expect(_ cond: Bool, _ msg: String) { if !cond { fail(msg) } }

    static func selfTest() throws {
        let iocs = """
        {"generated":"2026-12-08T12:00:00+00:00","count":7,"data":[
         {"type":"ip:port","ioc":"203.0.113.7:443","malware":"QakBot","source":"Feodo Tracker","confidence":80,"admiralty":"B2","tlp":"clear","sources_n":2,"also":["ThreatFox"]},
         {"type":"cidr","ioc":"198.51.100.0/24","malware":"hijacked / criminal netblock","source":"Spamhaus DROP","confidence":90,"admiralty":"A3","tlp":"clear"},
         {"type":"domain","ioc":"evil.example","malware":"Cobalt Strike","source":"ThreatFox","confidence":60,"tlp":"clear"},
         {"type":"url","ioc":"https://shared.example/phish/login.html","malware":"phishing","source":"OpenPhish","confidence":55,"tlp":"clear"},
         {"type":"url","ioc":"http://192.0.2.10/bin.sh","malware":"Mirai","source":"URLhaus","confidence":70,"tlp":"clear"},
         {"type":"sha256","ioc":"aa","malware":"x","source":"MalwareBazaar","confidence":70,"tlp":"clear"},
         {"type":"domain","ioc":"secret.example","malware":"x","source":"Private","confidence":70,"tlp":"amber"}]}
        """
        let graph = """
        {"nodes":[{"id":"malware--qakbot","type":"malware","name":"QakBot","aliases":["Qbot"]},
                  {"id":"intrusion-set--blackbasta","type":"intrusion-set","name":"Black Basta","key":"blackbasta","victims":12},
                  {"id":"vulnerability--CVE-2024-0001","type":"vulnerability","name":"CVE-2024-0001","kev":true}],
         "edges":[{"source":"intrusion-set--blackbasta","type":"uses","target":"malware--qakbot"},
                  {"source":"intrusion-set--blackbasta","type":"exploits","target":"vulnerability--CVE-2024-0001"}]}
        """
        let feed = try RedPillFeed(iocsData: Data(iocs.utf8), graphData: Data(graph.utf8))
        expect(feed.iocs.count == 6, "TLP:AMBER entry must be skipped (got \(feed.iocs.count))")
        expect(feed.matchableCount == 5, "hash must be unmatchable (got \(feed.matchableCount))")
        expect(feed.hits(for: "203.0.113.7").first?.kind == .ip, "ip:port must match the IP")
        expect(feed.hits(for: "198.51.100.200").first?.kind == .network, "CIDR must match")
        expect(feed.hits(for: "198.51.101.1").isEmpty, "outside CIDR must not match")
        expect(feed.hits(for: "evil.example").first?.kind == .domain, "domain must match")
        expect(feed.hits(for: "cdn.evil.example").first?.kind == .parentDomain, "subdomain must match the parent")
        expect(feed.hits(for: "notevil.example").isEmpty, "suffix without dot must not match")
        expect(feed.hits(for: "shared.example").first?.kind == .urlHost, "URL host must be a weak match")
        expect(feed.hits(for: "192.0.2.10").first?.kind == .ip, "URL with an IP host must match the IP")
        expect(feed.hits(for: "secret.example").isEmpty, "non-CLEAR indicators must never match")
        let ctx = feed.context(for: feed.iocs[0])
        expect(ctx.threats.map(\.name) == ["QakBot"], "QakBot must resolve to its graph node")
        expect(ctx.groups.map(\.name) == ["Black Basta"], "group using QakBot expected")
        expect(ctx.cves.map(\.name) == ["CVE-2024-0001"], "CVE exploited by the group expected")
        print("Self-test passed")
    }

    static func main() async throws {
        try selfTest()
        let base = ProcessInfo.processInfo.environment["REDPILL_BASE"] ?? "https://massan71.github.io/breach-monitor/"
        let (iocs, _) = try await URLSession.shared.data(from: URL(string: base + "api/iocs.json")!)
        let graph = try? await URLSession.shared.data(from: URL(string: base + "graph.json")!).0
        let start = Date()
        let feed = try RedPillFeed(iocsData: iocs, graphData: graph)
        print("Live feed \(feed.generated ?? "?"): \(feed.iocs.count) indicators, \(feed.matchableCount) matchable, graph nodes \(feed.nodes.count), parsed in \(String(format: "%.2f", Date().timeIntervalSince(start))) s")
        // Every matchable indicator must match itself
        var missed = 0
        for ioc in feed.iocs.prefix(3000) {
            let v = ioc.value.lowercased()
            let probe: String
            if v.contains("://") { probe = RedPillFeed.host(ofURL: v) ?? v }
            else if v.contains("/") { probe = String(v.split(separator: "/")[0]) }
            else { probe = RedPillFeed.stripPort(v) }
            if ["sha", "md5", "hash", "cert"].contains(where: { ioc.type.contains($0) }) { continue }
            if feed.hits(for: probe).isEmpty { missed += 1; if missed <= 5 { print("  not matched: \(ioc.type) \(ioc.value)") } }
        }
        print("Self-match: \(missed) misses")
        let withContext = feed.iocs.filter { !feed.context(for: $0).isEmpty }.count
        print("Indicators with graph context: \(withContext)")
        for value in CommandLine.arguments.dropFirst() {
            let hits = feed.hits(for: value)
            print("\n\(value): \(hits.isEmpty ? "not in Red Pill" : "\(hits.count) match(es)")")
            for h in hits {
                let c = feed.context(for: h.ioc)
                print("  [\(h.kind.rawValue)] \(h.ioc.value) — \(h.ioc.malware) — \(h.ioc.confidence)% \(h.ioc.admiralty ?? "") — \(h.ioc.sources.joined(separator: ", "))")
                if !c.groups.isEmpty { print("    groups: \(c.groups.prefix(5).map(\.name).joined(separator: ", "))") }
                if !c.cves.isEmpty { print("    CVEs: \(c.cves.prefix(8).map(\.name).joined(separator: ", "))") }
            }
        }
        if missed > 0 { exit(1) }
    }
}
