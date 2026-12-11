import AppKit
import MapKit
import SwiftUI

/// IP Trace: everything about one IP address or domain, from the internet (RDAP/whois, reverse DNS,
/// location) and from the Firewalla logs (alarms, active and archived, devices, rules, flows).
struct IPTraceView: View {
    @EnvironmentObject var store: Store
    @ObservedObject private var tracer = IPTracer.shared
    @State private var input = ""
    @State private var invalid = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("IP address or domain (e.g. 45.33.14.197 or example.com)", text: $input)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(start)
                Button("Trace", action: start).keyboardShortcut(.defaultAction)
                if !tracer.recent.isEmpty {
                    Menu {
                        ForEach(tracer.recent) { t in
                            Button(t.value) { trace(t) }
                        }
                        Divider()
                        Button("Clear History") { tracer.clearRecent() }
                    } label: { Image(systemName: "clock.arrow.circlepath") }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help("Recent traces")
                }
            }
            .padding(10)
            if invalid {
                Text("Enter an IPv4 or IPv6 address, a domain or a URL.")
                    .font(.caption).foregroundStyle(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12).padding(.bottom, 6)
            }
            Divider()
            if let r = tracer.result {
                TraceResultView(result: r) { tracer.trace(r.target, store: store, refresh: true) }
                    .id(r.target)
            } else {
                ContentUnavailableView {
                    Label("Trace an IP Address", systemImage: "location.magnifyingglass")
                } description: {
                    Text("Shows who owns an IP address or domain (whois/RDAP), where it is, its reverse DNS and reputation, and every alarm, device, rule and flow in your Firewalla logs that involves it.\n\nRight-click an alarm or a flow and choose Trace, or type an address above.")
                }
            }
        }
        .onAppear { if let t = tracer.result?.target { input = t.value } }
        .onChange(of: tracer.result?.target) { _, t in if let t { input = t.value } }
    }

    private func start() {
        guard let t = TraceTarget.parse(input) else { invalid = true; return }
        trace(t)
    }

    private func trace(_ t: TraceTarget) {
        invalid = false
        input = t.value
        tracer.trace(t, store: store, show: false)
    }
}

// MARK: - Result

private struct TraceResultView: View {
    let result: TraceResult
    let refresh: () -> Void
    @State private var showAllAlarms = false

    private var target: TraceTarget { result.target }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                header
                if target.isPublic {
                    HStack(alignment: .top, spacing: 14) {
                        internetCard
                        if let c = result.geo?.coordinate { mapCard(c) }
                    }
                    registrationCard
                    ReputationCard(target: target, alarms: result.alarms)
                } else {
                    Card(title: "Private Address", icon: "house") {
                        Text("This address belongs to a private, local or reserved network, so there is nothing to look up on the internet. Below is what your Firewalla knows about it.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                logsCard
                linksRow
                Text("Lookups send only the traced IP or domain to rdap.org and the registries, Cloudflare DNS and ipinfo.io, never data about your devices. Location is approximate.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(16)
        }
    }

    // MARK: Header

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: target.kind == .ip ? "network" : "globe")
                .font(.title2).foregroundStyle(.secondary)
            Text(target.value)
                .font(.system(.title2, design: .monospaced).weight(.semibold))
                .textSelection(.enabled)
            if let first = result.reverseDNS.first, target.kind == .ip {
                Text(first).font(.callout).foregroundStyle(.secondary).textSelection(.enabled).lineLimit(1)
            }
            Spacer()
            if !result.finished { ProgressView().controlSize(.small) }
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(target.value, forType: .string)
            } label: { Image(systemName: "doc.on.doc") }
            .help("Copy")
            Button(action: refresh) { Image(systemName: "arrow.clockwise") }
                .help("Trace again")
                .disabled(!result.finished)
        }
    }

    // MARK: Internet

    private var internetCard: some View {
        Card(title: "Internet", icon: "globe.europe.africa") {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                if target.kind == .ip {
                    row("Reverse DNS", result.reverseDNS.isEmpty ? (pending("Reverse DNS") ? nil : "None") : result.reverseDNS.joined(separator: "\n"),
                        error: result.errors["Reverse DNS"])
                } else {
                    row("Addresses", result.addresses.isEmpty ? (pending("DNS") ? nil : "None") : result.addresses.joined(separator: "\n"),
                        error: result.errors["DNS"])
                }
                if let geo = result.geo {
                    if !geo.place.isEmpty { row("Location", geo.place) }
                    if let asn = geo.asn {
                        row("Network", "\(asn.name) (\(asn.number))")
                    } else if let org = geo.org { row("Network", org) }
                    if let h = geo.hostname, !result.reverseDNS.contains(h) { row("Hostname", h) }
                    if let tz = geo.timezone { row("Time zone", tz) }
                    if geo.anycast == true { row("Anycast", "Yes: served from many places, the location is only one of them") }
                } else {
                    row("Location", pending("Location") ? nil : "Unknown", error: result.errors["Location"])
                }
            }
        }
    }

    private func mapCard(_ c: (lat: Double, lon: Double)) -> some View {
        let center = CLLocationCoordinate2D(latitude: c.lat, longitude: c.lon)
        return Map(initialPosition: .region(MKCoordinateRegion(center: center, span: MKCoordinateSpan(latitudeDelta: 12, longitudeDelta: 12)))) {
            Marker(target.value, systemImage: "mappin", coordinate: center)
        }
        .mapStyle(.standard(elevation: .flat, pointsOfInterest: .excludingAll))
        .frame(width: 260, height: 190)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    // MARK: Registration

    private var registrationCard: some View {
        Card(title: "Registration (whois / RDAP)", icon: "building.columns") {
            if let reg = result.registration {
                VStack(alignment: .leading, spacing: 10) {
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                        if let n = reg.name { row(target.kind == .ip ? "Network name" : "Domain", n) }
                        if let range = reg.range { row("Range", range) }
                        if let h = reg.handle { row("Handle", h) }
                        if let t = reg.type { row("Type", t.capitalized) }
                        if let c = reg.country { row("Country", GeoInfo.countryName(c)) }
                        if let r = reg.registrar { row("Registrar", r.name) }
                        if let r = reg.registrant { row("Holder", r.name) }
                        if let a = reg.abuseEmail { row("Abuse contact", a) }
                        if let d = reg.registered { row("Registered", day(d) + age(d)) }
                        if let d = reg.lastChanged { row("Last changed", day(d)) }
                        if let d = reg.expires { row("Expires", day(d)) }
                        if !reg.nameservers.isEmpty { row("Name servers", reg.nameservers.joined(separator: "\n")) }
                        if let s = reg.dnssec { row("DNSSEC", s ? "Signed" : "Not signed") }
                        if !reg.statuses.isEmpty { row("Status", reg.statuses.joined(separator: ", ")) }
                        if let w = reg.whoisServer { row("Whois server", w) }
                    }
                    let others = reg.contacts.filter { !$0.roles.contains("registrar") }
                    if !others.isEmpty {
                        DisclosureGroup("Contacts (\(others.count))") {
                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(others) { c in contactView(c) }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.top, 4)
                        }
                    }
                    if !reg.remarks.isEmpty {
                        DisclosureGroup("Remarks") {
                            Text(reg.remarks.joined(separator: "\n"))
                                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    if let raw = reg.rawJSON {
                        DisclosureGroup("Raw RDAP answer") {
                            ScrollView(.horizontal) {
                                Text(raw).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            }
                            .frame(maxHeight: 300)
                        }
                    }
                    if let src = reg.source {
                        Link("Source: \(src.host ?? src.absoluteString)", destination: src).font(.caption)
                    }
                }
            } else if let err = result.errors["Registration (RDAP)"] {
                Text("Lookup failed: \(err)").font(.callout).foregroundStyle(.secondary)
            } else {
                HStack { ProgressView().controlSize(.small); Text("Looking up…").foregroundStyle(.secondary) }
            }
        }
    }

    private func contactView(_ c: RDAPContact) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(c.name).font(.callout.weight(.medium))
                Text(c.roles.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
            }
            ForEach(c.emails, id: \.self) { Text($0).font(.caption) }
            ForEach(c.phones, id: \.self) { Text($0).font(.caption).foregroundStyle(.secondary) }
            if let a = c.address { Text(a).font(.caption).foregroundStyle(.secondary) }
        }
        .textSelection(.enabled)
    }

    // MARK: Firewalla logs

    private var logsCard: some View {
        Card(title: "In Your Firewalla Logs", icon: "list.bullet.rectangle.portrait") {
            VStack(alignment: .leading, spacing: 12) {
                if let err = result.errors["Firewalla alarms"] {
                    Text("Could not search the alarms: \(err)").font(.callout).foregroundStyle(.orange)
                } else if !result.alarmsLoaded {
                    HStack { ProgressView().controlSize(.small); Text("Searching alarms, active and archived…").foregroundStyle(.secondary) }
                } else {
                    summaryLine
                }

                ForEach(result.localDevices) { d in
                    Label("Local device: \(d.name)\(d.networkName.isEmpty ? "" : " · \(d.networkName)") · \(d.online ? "online" : "offline")",
                          systemImage: "laptopcomputer")
                        .font(.callout)
                }

                if !result.involvedDevices.isEmpty {
                    sub("Devices involved")
                    ForEach(result.involvedDevices.prefix(12), id: \.name) { d in
                        HStack {
                            Text(d.name)
                            Spacer()
                            Text("\(d.count) alarm\(d.count == 1 ? "" : "s") · last \(Fmt.relative(d.last))")
                                .foregroundStyle(.secondary).monospacedDigit()
                        }
                        .font(.callout)
                    }
                }

                if !result.rules.isEmpty {
                    sub("Rules")
                    ForEach(result.rules) { rule in
                        HStack {
                            Image(systemName: rule.action == "allow" ? "checkmark.circle" : "hand.raised.fill")
                                .foregroundStyle(rule.action == "allow" ? .green : .red)
                            Text(rule.title)
                            Text(rule.targetDescription).foregroundStyle(.secondary)
                            Spacer()
                            Text(rule.isActive ? "\(rule.hitCount ?? 0) hits" : "Paused").foregroundStyle(.secondary).monospacedDigit()
                        }
                        .font(.callout)
                    }
                }

                if !result.flows.isEmpty {
                    sub("Flows (from the flows loaded in the Flows section)")
                    ForEach(result.flows.prefix(10)) { f in
                        HStack {
                            Image(systemName: f.block ? "hand.raised.fill" : "checkmark.circle")
                                .foregroundStyle(f.block ? .red : .green)
                            Text(f.deviceName)
                            Text("→ \(f.destinationName)").foregroundStyle(.secondary)
                            Spacer()
                            Text(f.block ? "\(f.count ?? 1)× blocked" : Fmt.bytes(f.total)).monospacedDigit()
                            Text(Fmt.relative(f.date)).foregroundStyle(.secondary)
                        }
                        .font(.callout)
                    }
                }

                if !result.alarms.isEmpty {
                    sub("Alarms")
                    let shown = showAllAlarms ? result.alarms : Array(result.alarms.prefix(15))
                    ForEach(shown) { a in alarmRow(a) }
                    if result.alarms.count > 15 {
                        Button(showAllAlarms ? "Show Fewer" : "Show All \(result.alarms.count) Alarms") { showAllAlarms.toggle() }
                            .buttonStyle(.link)
                    }
                }
            }
        }
    }

    private var summaryLine: some View {
        let active = result.alarms.filter(\.isActive).count
        let archived = result.alarms.count - active
        return VStack(alignment: .leading, spacing: 4) {
            if result.alarms.isEmpty {
                Text("No alarms involve this \(target.kind == .ip ? "address" : "domain").").font(.callout)
            } else {
                Text("\(result.alarms.count)\(result.alarmsTruncated ? "+" : "") alarm\(result.alarms.count == 1 ? "" : "s"): \(active) active, \(archived) archived")
                    .font(.callout.weight(.medium))
                if let first = result.firstSeen, let last = result.lastSeen {
                    Text("First seen \(Fmt.dateTime(first)) · last seen \(Fmt.dateTime(last))")
                        .font(.caption).foregroundStyle(.secondary)
                }
                let types = Dictionary(grouping: result.alarms, by: \.type)
                    .map { (AlarmType.name($0.key), $0.value.count) }
                    .sorted { $0.1 > $1.1 }
                Text(types.map { "\($0.0) ×\($0.1)" }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func alarmRow(_ a: Alarm) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: AlarmType.icon(a.type)).foregroundStyle(.secondary).frame(width: 16)
            VStack(alignment: .leading, spacing: 1) {
                Text(a.message).font(.callout).lineLimit(2).textSelection(.enabled)
                Text([a.typeName, a.deviceName, a.direction].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Text(a.isActive ? "Active" : "Archived")
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 5).padding(.vertical, 1)
                .background(Capsule().fill(a.isActive ? Color.orange.opacity(0.2) : Color.secondary.opacity(0.15)))
            Text(Fmt.dateTime(a.date)).font(.caption).foregroundStyle(.secondary).monospacedDigit()
        }
    }

    // MARK: Links

    private var linksRow: some View {
        let v = target.value
        let enc = v.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? v
        var links: [(String, String)] = []
        if target.kind == .ip {
            links = [("VirusTotal", "https://www.virustotal.com/gui/ip-address/\(enc)"),
                     ("AbuseIPDB", "https://www.abuseipdb.com/check/\(enc)"),
                     ("Shodan", "https://www.shodan.io/host/\(enc)"),
                     ("ipinfo", "https://ipinfo.io/\(enc)"),
                     ("BGP (Hurricane Electric)", "https://bgp.he.net/ip/\(enc)")]
        } else {
            links = [("VirusTotal", "https://www.virustotal.com/gui/domain/\(enc)"),
                     ("urlscan.io", "https://urlscan.io/domain/\(enc)"),
                     ("Certificates (crt.sh)", "https://crt.sh/?q=\(enc)"),
                     ("URLhaus", "https://urlhaus.abuse.ch/browse.php?search=\(enc)")]
        }
        return HStack(spacing: 14) {
            Text("Open in:").font(.caption).foregroundStyle(.secondary)
            ForEach(links, id: \.0) { name, url in
                if let u = URL(string: url) { Link(name, destination: u).font(.caption) }
            }
        }
        .opacity(target.isPublic ? 1 : 0)
    }

    // MARK: Helpers

    private func pending(_ name: String) -> Bool { !result.finished && result.errors[name] == nil }

    @ViewBuilder
    private func row(_ label: String, _ value: String?, error: String? = nil) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            if let error {
                Text("Failed: \(error)").foregroundStyle(.secondary)
            } else if let value {
                Text(value).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            } else {
                ProgressView().controlSize(.mini)
            }
        }
        .font(.callout)
    }

    private func sub(_ title: String) -> some View {
        Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary).padding(.top, 2)
    }

    private func day(_ d: Date) -> String { d.formatted(date: .abbreviated, time: .omitted) }

    private func age(_ d: Date) -> String {
        let days = Int(Date().timeIntervalSince(d) / 86400)
        if days < 0 { return "" }
        if days < 60 { return "  (\(days) day\(days == 1 ? "" : "s") ago, recent)" }
        let years = days / 365
        return years >= 1 ? "  (\(years) year\(years == 1 ? "" : "s") ago)" : "  (\(days / 30) months ago)"
    }
}

// MARK: - Reputation

private struct ReputationCard: View {
    let target: TraceTarget
    let alarms: [Alarm]
    @ObservedObject private var intel = ThreatIntel.shared
    @ObservedObject private var abuse = AbuseReports.shared
    @State private var reportRequest: AbuseReportRequest?
    @ObservedObject private var redPill = RedPill.shared

    private var indicator: Indicator { Indicator(kind: target.kind == .ip ? .ip : .domain, value: target.value) }

    var body: some View {
        let hits = redPill.enabled ? redPill.feed.hits(for: target.value) : []
        let report = intel.report(for: indicator)
        Card(title: "Reputation", icon: "shield.lefthalf.filled") {
            VStack(alignment: .leading, spacing: 8) {
                if redPill.enabled {
                    if hits.isEmpty {
                        Label("Not in the Red Pill indicators", systemImage: "pills").font(.callout).foregroundStyle(.secondary)
                    } else {
                        ForEach(Array(hits.enumerated()), id: \.offset) { _, h in
                            HStack {
                                Label("Red Pill: \(h.ioc.malware.isEmpty ? "listed" : h.ioc.malware)", systemImage: "pills.fill")
                                    .foregroundStyle(h.ioc.band.color)
                                Text("\(h.kind.rawValue) · \(h.ioc.confidence)% · \(h.ioc.sources.joined(separator: ", "))")
                                    .foregroundStyle(.secondary)
                            }
                            .font(.callout)
                        }
                    }
                }
                if let report {
                    HStack {
                        Label(report.level.label, systemImage: report.level.icon)
                            .foregroundStyle(report.level.color).font(.callout.weight(.semibold))
                        Text("checked \(Fmt.relative(report.checkedAt))").font(.caption).foregroundStyle(.secondary)
                    }
                    ForEach(report.results) { r in
                        HStack(alignment: .firstTextBaseline) {
                            Text(r.service.name).font(.callout.weight(.medium)).frame(width: 90, alignment: .leading)
                            Text(r.error.map { "Failed: \($0)" } ?? r.summary)
                                .font(.callout).foregroundStyle(r.error != nil ? .secondary : .primary)
                            Spacer()
                            if let link = r.link { Link(destination: link) { Image(systemName: "arrow.up.right.square") } }
                        }
                    }
                }
                HStack {
                    if intel.isChecking(indicator) {
                        ProgressView().controlSize(.small)
                        Text("Checking…").font(.callout).foregroundStyle(.secondary)
                    } else if !intel.isConfigured {
                        Text("Set up VirusTotal, AbuseIPDB, Shodan or abuse.ch in Settings → Threat Intelligence to check the reputation.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(report == nil ? "Check Reputation" : "Check Again") { intel.check(indicator) }
                        .disabled(!intel.isConfigured || intel.isChecking(indicator))
                    if target.kind == .ip {
                        Button("Report to AbuseIPDB…") {
                            // Suggest from the latest inbound alarm, else the latest one
                            let alarm = alarms.first { $0.direction == "inbound" } ?? alarms.first
                            reportRequest = AbuseReportRequest(ip: target.value, alarm: alarm)
                        }
                    }
                }
                if target.kind == .ip, let last = abuse.last(for: target.value) {
                    Text("You reported it to AbuseIPDB \(Fmt.relative(last.date)): \(last.categories.map(AbuseCategory.name).joined(separator: ", "))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .sheet(item: $reportRequest) { req in AbuseReportSheet(request: req) }
    }
}

// MARK: - Card

private struct Card<Content: View>: View {
    let title: String
    let icon: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.headline)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 10).fill(.background.secondary))
    }
}

// MARK: - Menu items

/// "Trace IP …" / "Trace Domain …" context-menu items for an alarm, flow or Red Pill match.
struct TraceMenuItems: View {
    let ip: String?
    let domain: String?
    @EnvironmentObject var store: Store

    static func target(ip: String?, domain: String?) -> TraceTarget? {
        if let ip, let t = TraceTarget.parse(ip), t.kind == .ip { return t }
        if let domain, let t = TraceTarget.parse(domain), t.kind == .domain { return t }
        return nil
    }

    var body: some View {
        if let ip, let t = TraceTarget.parse(ip), t.kind == .ip {
            Button("Trace IP \(t.value)") { IPTracer.shared.trace(t, store: store) }
        }
        if let domain, let t = TraceTarget.parse(domain), t.kind == .domain {
            Button("Trace Domain \(t.value)") { IPTracer.shared.trace(t, store: store) }
        }
    }
}
