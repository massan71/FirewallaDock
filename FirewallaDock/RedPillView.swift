import AppKit
import SwiftUI

extension RedPillBand {
    var color: Color {
        switch self {
        case .high: return .red
        case .medium: return .orange
        case .low: return .yellow
        }
    }
}

/// Red Pill section: Firewalla alarms and flows whose remote IP or domain is a known indicator.
struct RedPillView: View {
    @EnvironmentObject var store: Store
    @ObservedObject private var rp = RedPill.shared
    @State private var selection: RedPillSighting.ID?
    @State private var showWeak = false
    @State private var pendingAction: AlarmAction?
    @State private var confirmAction = false

    private var rows: [RedPillSighting] { rp.sightings.filter { showWeak || !$0.isWeak } }
    private var selected: RedPillSighting? { rp.sightings.first { $0.id == selection } }

    var body: some View {
        if !rp.enabled {
            intro
        } else {
            VStack(spacing: 0) {
                statusBar
                Divider()
                if rows.isEmpty {
                    emptyState
                } else {
                    VSplitView {
                        table.frame(minHeight: 160)
                        if let s = selected {
                            ScrollView { RedPillDetail(sighting: s, onBlock: requestAction).padding(16) }
                                .frame(minHeight: 180, idealHeight: 280)
                        }
                    }
                }
            }
            .confirmationDialog(pendingAction?.confirmTitle ?? "", isPresented: $confirmAction, presenting: pendingAction) { action in
                Button(action.verb) { Task { await store.perform(action, archiveMatching: false) } }
                Button("Cancel", role: .cancel) {}
            } message: { action in
                Text(action.confirmMessage)
            }
        }
    }

    private func requestAction(_ action: AlarmAction) {
        pendingAction = action
        confirmAction = true
    }

    private var intro: some View {
        VStack(spacing: 14) {
            Image(systemName: "pills.fill").font(.system(size: 44)).foregroundStyle(.red)
            Text("Red Pill threat intelligence").font(.title2.weight(.semibold))
            Text("Red Pill is a free, public threat intelligence feed: malicious IPs, domains and URLs collected from abuse.ch, Spamhaus, C2 trackers, phishing feeds and more, each with a confidence score, an Admiralty code and the threat groups and CVEs behind it.\n\nFirewallaDock downloads the feed and compares it with the remote IPs and domains of your alarms and flows, here on your Mac. Nothing about your network is sent to Red Pill, and nothing is ever blocked automatically.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 520)
            Button("Turn On Red Pill") { rp.enabled = true }.buttonStyle(.borderedProminent)
            Link("About Red Pill", destination: URL(string: RedPill.defaultBaseURL + "about.html")!).font(.callout)
        }
        .padding(30)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var statusBar: some View {
        HStack(spacing: 10) {
            if rp.isUpdating {
                ProgressView().controlSize(.small)
                Text("Updating the Red Pill feed…").font(.callout)
            } else if let err = rp.lastError {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                Text(err).font(.callout).lineLimit(2)
            } else if rp.feed.iocs.isEmpty {
                Text("The feed has not been downloaded yet.").font(.callout)
            } else {
                Text("\(rp.feed.matchableCount.formatted()) network indicators")
                    .font(.callout.weight(.medium))
                Text(feedAge).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("Show weak matches", isOn: $showWeak)
                .toggleStyle(.checkbox).font(.callout)
                .help("Hosts where Red Pill lists one URL: on shared hosting the rest of the site may be fine")
            Button("Update Feed") { Task { await rp.update(force: true) } }.disabled(rp.isUpdating)
            if let url = rp.feedURL { Link(destination: url) { Image(systemName: "arrow.up.right.square") }.help("Open Red Pill") }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private var feedAge: String {
        var parts: [String] = []
        if let g = rp.feed.generated, let d = ISO8601DateFormatter().date(from: g.replacingOccurrences(of: "\\.\\d+", with: "", options: .regularExpression)) {
            parts.append("published \(Fmt.relative(d))")
        }
        if let d = rp.lastDownload { parts.append("checked \(Fmt.relative(d))") }
        return parts.joined(separator: " · ")
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Image(systemName: "checkmark.shield.fill").font(.system(size: 36)).foregroundStyle(.green)
            Text(rp.feed.iocs.isEmpty ? "Waiting for the feed" : "No matches").font(.headline)
            Text(store.flows.isEmpty
                 ? "None of your active alarms involves a known Red Pill indicator. Open Flows to load recent flows and check them too (flow data needs a paid MSP plan)."
                 : "None of your active alarms or the \(store.flows.count) loaded flows involves a known Red Pill indicator.")
                .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 460)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var table: some View {
        Table(rows, selection: $selection) {
            TableColumn("") { s in
                Image(systemName: s.isWeak ? "questionmark.diamond" : "pills.fill")
                    .foregroundStyle(s.isWeak ? Color.secondary : s.best.ioc.band.color)
            }.width(22)
            TableColumn("When") { s in Text(Fmt.relative(s.date)).help(Fmt.dateTime(s.date)) }.width(min: 70, ideal: 90)
            TableColumn("Seen in") { s in Text(s.originLabel) }.width(min: 90, ideal: 130)
            TableColumn("Device") { s in Text(s.deviceName) }.width(min: 80, ideal: 130)
            TableColumn("Remote") { s in Text(s.value).font(.system(.body, design: .monospaced)) }.width(min: 110, ideal: 170)
            TableColumn("Threat") { s in Text(s.best.ioc.malware.isEmpty ? "—" : s.best.ioc.malware).help(s.best.ioc.malware) }
            TableColumn("Confidence") { s in
                HStack(spacing: 4) {
                    Text("\(s.confidence)%").monospacedDigit().foregroundStyle(s.best.ioc.band.color)
                    if let a = s.best.ioc.admiralty { Text(a).foregroundStyle(.secondary) }
                }
            }.width(min: 80, ideal: 95)
            TableColumn("Source") { s in Text(s.best.ioc.sources.joined(separator: ", ")) }.width(min: 90, ideal: 140)
        }
        .contextMenu(forSelectionType: RedPillSighting.ID.self) { ids in
            if let s = rp.sightings.first(where: { ids.contains($0.id) }) {
                Button("Copy \(s.value)") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(s.value, forType: .string)
                }
                TraceMenuItems(ip: TraceTarget.parse(s.value)?.kind == .ip ? s.value : nil,
                               domain: TraceTarget.parse(s.value)?.kind == .domain ? s.value : nil)
                if let alarm = s.alarm {
                    let blocks = AlarmAction.blockOptions(for: alarm)
                    if !blocks.isEmpty {
                        Menu("Block") {
                            ForEach(blocks) { action in Button(action.menuTitle) { requestAction(action) } }
                        }
                    }
                }
            }
        }
    }
}

/// Everything Red Pill knows about one match: the indicator, its reliability and the threat behind it.
struct RedPillDetail: View {
    let sighting: RedPillSighting
    var onBlock: ((AlarmAction) -> Void)?
    @ObservedObject private var rp = RedPill.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Text(sighting.value).font(.system(.title3, design: .monospaced)).textSelection(.enabled)
                Spacer()
                if let alarm = sighting.alarm, let onBlock {
                    let blocks = AlarmAction.blockOptions(for: alarm)
                    if !blocks.isEmpty {
                        Menu("Block") {
                            ForEach(blocks) { action in Button(action.menuTitle) { onBlock(action) } }
                        }
                        .fixedSize()
                    }
                }
            }
            Text("\(sighting.originLabel) · \(sighting.deviceName.isEmpty ? "unknown device" : sighting.deviceName) · \(Fmt.dateTime(sighting.date))")
                .font(.callout).foregroundStyle(.secondary)
            ForEach(sighting.sortedHits, id: \.self) { hit in hitView(hit) }
            Text("Confidence is Red Pill's 0-100 score: the reliability of the best source plus 10 for every other independent source. The Admiralty code rates the source (A reliable … F unknown) and the information (1 confirmed … 3 possibly true). Check before blocking: shared hosting and CDNs can be listed too.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func hitView(_ hit: RedPillHit) -> some View {
        let ioc = hit.ioc
        let ctx = rp.context(for: ioc)
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(ioc.malware.isEmpty ? "Listed indicator" : ioc.malware).font(.headline)
                Spacer()
                Text("\(ioc.confidence)% · \(ioc.band.label)").font(.callout.weight(.semibold)).foregroundStyle(ioc.band.color)
            }
            grid([
                ("Indicator", "\(ioc.value)  (\(ioc.type.isEmpty ? "?" : ioc.type))"),
                ("Match", hit.kind.rawValue + (hit.kind.isWeak ? " — weak: only one URL on this host is listed" : "")),
                ("Admiralty", ioc.admiralty ?? "—"),
                ("TLP", "TLP:" + ioc.tlp.uppercased()),
                ("Sources", "\(ioc.sources.joined(separator: ", ")) (\(ioc.sourcesCount) independent)"),
                ("Status", ioc.status?.isEmpty == false ? ioc.status! : "—"),
                ("Date", ioc.date.map { String($0.prefix(10)) } ?? "—"),
            ])
            if ioc.tor {
                Label("Tor exit node: traffic from many users, often a false positive", systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.orange)
            }
            if let ref = ioc.reference {
                Link("Open in \(ioc.source)", destination: ref).font(.callout)
            }
            if !ctx.isEmpty {
                Divider()
                contextView(ctx)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10).fill(.background.secondary))
    }

    private func grid(_ rows: [(String, String)]) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 3) {
            ForEach(rows.indices, id: \.self) { i in
                GridRow {
                    Text(rows[i].0).font(.caption).foregroundStyle(.secondary)
                    Text(rows[i].1).font(.caption).textSelection(.enabled)
                }
            }
        }
    }

    @ViewBuilder
    private func contextView(_ ctx: RedPillContext) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Context from Red Pill").font(.subheadline.weight(.semibold))
            if !ctx.threats.isEmpty { nodeRow("Threat", ctx.threats) }
            if !ctx.groups.isEmpty { nodeRow("Used by", Array(ctx.groups.prefix(6))) }
            if !ctx.cves.isEmpty { nodeRow("Exploits", Array(ctx.cves.prefix(8))) }
        }
    }

    private func nodeRow(_ title: String, _ nodes: [RedPillNode]) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title).font(.caption).foregroundStyle(.secondary).frame(width: 60, alignment: .leading)
            FlowingLinks(nodes: nodes)
        }
    }
}

/// Entity names as links to their Red Pill pages, wrapped on several lines when needed.
private struct FlowingLinks: View {
    let nodes: [RedPillNode]
    @ObservedObject private var rp = RedPill.shared

    var body: some View {
        // A Text built from Markdown links wraps like normal text
        var md = AttributedString()
        for (i, n) in nodes.enumerated() {
            if i > 0 { md += AttributedString(" · ") }
            var label = n.name
            if n.type == "vulnerability" && n.kev { label += n.kevRansomware ? " (KEV, ransomware)" : " (KEV)" }
            else if n.type == "intrusion-set", let v = n.victims, v > 0 { label += " (\(v) victims in 30 days)" }
            else if n.type != "vulnerability" && n.type != "intrusion-set" { label += " (\(n.typeLabel.lowercased()))" }
            var part = AttributedString(label)
            if let url = rp.entityURL(n) { part.link = url }
            md += part
        }
        return Text(md).font(.caption).textSelection(.enabled)
    }
}

/// Settings section for Red Pill.
struct RedPillSettings: View {
    @ObservedObject private var rp = RedPill.shared
    @State private var urlDraft = ""

    var body: some View {
        Section {
            Toggle("Match alarms and flows against Red Pill", isOn: $rp.enabled)
            Text("Downloads Red Pill's public indicators (about every 6 hours) and compares them with your alarms and loaded flows on this Mac. Nothing about your network is sent; nothing is blocked automatically.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Notify about new matches", isOn: $rp.notify).disabled(!rp.enabled)
            Picker("Notify from confidence", selection: $rp.notifyMinConfidence) {
                Text("Any").tag(0)
                Text("50% (medium)").tag(50)
                Text("75% (high)").tag(75)
            }
            .disabled(!rp.enabled || !rp.notify)
            HStack {
                TextField("Feed address", text: $urlDraft, prompt: Text(RedPill.defaultBaseURL))
                    .onSubmit(saveURL)
                Button("Save", action: saveURL).disabled(urlDraft == rp.baseURL)
            }
            Text("Change it only for a self-hosted copy of Red Pill. HTTPS only.")
                .font(.caption).foregroundStyle(.secondary)
        } header: {
            Text("Red Pill")
        }
        .onAppear { urlDraft = rp.baseURL }
    }

    private func saveURL() {
        let s = urlDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        rp.baseURL = s.isEmpty ? RedPill.defaultBaseURL : s
        urlDraft = rp.baseURL
        Task { await rp.update(force: true) }
    }
}
