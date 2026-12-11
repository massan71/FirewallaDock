import Charts
import SwiftUI

enum SidebarItem: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case alarms = "Alarms"
    case devices = "Devices"
    case rules = "Rules"
    case flows = "Flows"
    case trace = "IP Trace"
    case redPill = "Red Pill"
    case ai = "AI Analysis"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .alarms: return "bell.badge"
        case .devices: return "laptopcomputer.and.iphone"
        case .rules: return "list.bullet.rectangle"
        case .flows: return "arrow.left.arrow.right"
        case .trace: return "location.magnifyingglass"
        case .redPill: return "pills.fill"
        case .ai: return "sparkles"
        }
    }
}

struct ContentView: View {
    @EnvironmentObject var store: Store
    @ObservedObject private var ai = AIAnalyst.shared
    @ObservedObject private var redPill = RedPill.shared
    @ObservedObject private var tracer = IPTracer.shared
    @State private var selection: SidebarItem? = .overview

    private func badge(for item: SidebarItem) -> Int {
        switch item {
        case .alarms: return store.activeAlarms.count
        case .ai: return ai.openFindings
        case .redPill: return redPill.enabled ? redPill.strongCount : 0
        default: return 0
        }
    }

    var body: some View {
        NavigationSplitView {
            List(SidebarItem.allCases, selection: $selection) { item in
                Label(item.rawValue, systemImage: item.icon)
                    .badge(badge(for: item))
                    .tag(item)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190)
        } detail: {
            VStack(spacing: 0) {
                if let err = store.errorMessage {
                    ErrorBanner(message: err) { store.dismissError() }
                }
                if !store.isConfigured {
                    OnboardingView()
                } else {
                    switch selection ?? .overview {
                    case .overview: OverviewView()
                    case .alarms: AlarmsView()
                    case .devices: DevicesView()
                    case .rules: RulesView()
                    case .flows: FlowsView()
                    case .trace: IPTraceView()
                    case .redPill: RedPillView()
                    case .ai: AIAnalysisView()
                    }
                }
            }
            .navigationTitle(selection?.rawValue ?? "Firewalla")
            .onChange(of: tracer.showRequested) { _, requested in
                guard requested else { return }
                selection = .trace
                tracer.showRequested = false
            }
            // Last update as the window subtitle: small and aligned by macOS
            // (as a toolbar item the text sat off-center next to the buttons)
            .navigationSubtitle(store.lastUpdated.map { "Updated \($0.formatted(date: .omitted, time: .shortened))" } ?? "")
            .toolbar {
                ToolbarItemGroup {
                    Button {
                        store.manualRefresh(from: "toolbar")
                    } label: {
                        // The spinner replaces the icon, so the toolbar doesn't shift while loading
                        if store.isLoading {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                    }
                    .help("Refresh (⌘R)")
                    .disabled(store.isLoading)
                    SettingsLink { Label("Settings", systemImage: "gearshape") }
                }
            }
        }
    }
}

struct ErrorBanner: View {
    let message: String
    let onDismiss: () -> Void

    var body: some View {
        HStack(alignment: .top) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            Text(message).font(.callout).textSelection(.enabled)
            Spacer()
            Button(action: onDismiss) {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .help("Dismiss")
        }
        .padding(10)
        .background(.orange.opacity(0.12))
    }
}

struct OnboardingView: View {
    var body: some View {
        ContentUnavailableView {
            Label("Connect your Firewalla", systemImage: "network.badge.shield.half.filled")
        } description: {
            Text("Create a token in Firewalla MSP → Settings → MSP API → Create New Token, then enter it in Settings together with your MSP domain URL.")
        } actions: {
            SettingsLink { Text("Open Settings") }
                .buttonStyle(.borderedProminent)
        }
    }
}

// MARK: - Overview

struct StatCard: View {
    let title: String
    let value: String
    let icon: String
    var tint: Color = .accentColor

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon).font(.subheadline).foregroundStyle(.secondary)
            Text(value).font(.system(size: 28, weight: .semibold, design: .rounded)).foregroundStyle(tint)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(.background.secondary))
    }
}

struct OverviewView: View {
    @EnvironmentObject var store: Store

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 180), spacing: 12)], spacing: 12) {
                    StatCard(title: "Boxes online", value: "\(store.onlineBoxes)/\(store.boxes.count)",
                             icon: "shield.lefthalf.filled",
                             tint: store.onlineBoxes == store.boxes.count ? .green : .red)
                    StatCard(title: "Devices online", value: "\(store.onlineDevices)/\(store.devices.count)",
                             icon: "laptopcomputer.and.iphone")
                    StatCard(title: "Active alarms", value: "\(store.activeAlarms.count)",
                             icon: "bell.fill", tint: store.activeAlarms.isEmpty ? .green : .orange)
                    StatCard(title: "Security alarms",
                             value: "\(store.activeAlarms.filter { AlarmType.isSecurity($0.type) }.count)",
                             icon: "exclamationmark.shield.fill", tint: .red)
                }

                Text("Boxes").font(.title3.bold())
                ForEach(store.boxes) { box in BoxRow(box: box) }

                HStack(alignment: .top, spacing: 16) {
                    TrendChart(title: "Alarms per day", points: store.alarmTrend, color: .orange)
                    TrendChart(title: "Blocked flows per day", points: store.flowTrend, color: .red)
                }

                if !store.activeAlarms.isEmpty {
                    Text("Alarms by type").font(.title3.bold())
                    AlarmTypeChart(alarms: store.activeAlarms)
                }
            }
            .padding(20)
        }
    }
}

struct BoxRow: View {
    let box: Box
    var body: some View {
        HStack(spacing: 12) {
            Circle().fill(box.online ? .green : .red).frame(width: 10, height: 10)
            VStack(alignment: .leading, spacing: 2) {
                Text(box.name).font(.headline)
                Text([box.model?.capitalized, box.mode, box.version.map { "v\($0)" }, box.publicIP]
                        .compactMap { $0 }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Label("\(box.deviceCount)", systemImage: "laptopcomputer.and.iphone")
            Label("\(box.ruleCount)", systemImage: "list.bullet.rectangle")
            Label("\(box.alarmCount)", systemImage: "bell")
        }
        .font(.callout)
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10).fill(.background.secondary))
    }
}

struct TrendChart: View {
    let title: String
    let points: [TrendPoint]
    let color: Color

    var body: some View {
        VStack(alignment: .leading) {
            Text(title).font(.headline)
            if points.isEmpty || points.allSatisfy({ $0.value == 0 }) {
                Text(points.isEmpty ? "No data" : "None in the last \(points.count) days")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 160)
            } else {
                Chart(points) {
                    BarMark(x: .value("Day", $0.date, unit: .day), y: .value("Value", $0.value))
                        .foregroundStyle(color.gradient)
                }
                .frame(height: 160)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity)
        .background(RoundedRectangle(cornerRadius: 12).fill(.background.secondary))
    }
}

struct AlarmTypeChart: View {
    let alarms: [Alarm]

    var body: some View {
        let grouped = Dictionary(grouping: alarms, by: \.type)
            .map { (type: $0.key, name: AlarmType.name($0.key), count: $0.value.count) }
            .sorted { $0.count != $1.count ? $0.count > $1.count : $0.name < $1.name }
        let maxCount = max(1, grouped.map(\.count).max() ?? 1)

        // One row per type: name, bar, count. A plain grid keeps every name on the same
        // line as its bar (Swift Charts drew the names inside the plot, between two bars).
        Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
            ForEach(grouped, id: \.type) { item in
                GridRow(alignment: .center) {
                    HStack(spacing: 8) {
                        // Fixed icon width so every name starts at the same x
                        Image(systemName: AlarmType.icon(item.type))
                            .frame(width: 20)
                        Text(item.name).lineLimit(1)
                    }
                    .font(.callout)
                    .foregroundStyle(AlarmType.isSecurity(item.type) ? Color.red : Color.primary)
                    .gridColumnAlignment(.leading)
                    GeometryReader { geo in
                        RoundedRectangle(cornerRadius: 4)
                            .fill((AlarmType.isSecurity(item.type) ? Color.red : Color.orange).gradient)
                            .frame(width: max(4, geo.size.width * CGFloat(item.count) / CGFloat(maxCount)))
                            .frame(maxHeight: .infinity)
                    }
                    .frame(height: 16)
                    Text("\(item.count)")
                        .font(.callout)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .gridColumnAlignment(.trailing)
                }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(.background.secondary))
    }
}

// MARK: - Alarms

struct AlarmsView: View {
    @EnvironmentObject var store: Store
    @State private var search = ""
    @State private var typeFilter = 0
    @State private var seenFilter = 0 // 0 all, 1 new, 2 seen
    @State private var selection = Set<Alarm.ID>()
    @State private var pendingArchive: [Alarm] = []
    @State private var confirmArchive = false
    @State private var pendingAction: AlarmAction?
    @State private var confirmAction = false
    @State private var reputationAlarm: Alarm?
    @State private var abuseReport: AbuseReportRequest?

    var filtered: [Alarm] {
        store.activeAlarms.filter { a in
            let seen = store.seenAlarmIDs.contains(a.id)
            return (typeFilter == 0 || a.type == typeFilter) &&
                (seenFilter == 0 || (seenFilter == 2) == seen) &&
                (search.isEmpty || a.message.localizedCaseInsensitiveContains(search)
                    || a.deviceName.localizedCaseInsensitiveContains(search))
        }
    }

    private var selectedAlarms: [Alarm] { store.activeAlarms.filter { selection.contains($0.id) } }

    private func showReputation(_ alarm: Alarm) {
        let intel = ThreatIntel.shared
        // Check right away if this alarm was never checked
        if intel.isConfigured, intel.level(for: alarm) == nil, !intel.isChecking(alarm) {
            intel.check(alarm, force: false)
        }
        reputationAlarm = alarm
    }

    private func requestAction(_ action: AlarmAction) {
        pendingAction = action
        confirmAction = true
    }

    private func requestArchive(_ alarms: [Alarm]) {
        guard !alarms.isEmpty else { return }
        pendingArchive = alarms
        confirmArchive = true
    }

    var body: some View {
        let presentTypes = Set(store.activeAlarms.map(\.type))
        let seenCount = store.seenActiveAlarms.count
        VStack(spacing: 0) {
            Table(filtered, selection: $selection) {
                TableColumn("") { a in
                    HStack(spacing: 4) {
                        Circle()
                            .fill(store.seenAlarmIDs.contains(a.id) ? Color.clear : Color.blue)
                            .frame(width: 7, height: 7)
                            .help("New")
                        Image(systemName: AlarmType.icon(a.type))
                            .foregroundStyle(AlarmType.isSecurity(a.type) ? .red : .orange)
                    }
                }.width(36)
                TableColumn("When") { a in
                    Text(Fmt.relative(a.date)).help(Fmt.dateTime(a.date))
                }.width(min: 80, ideal: 100)
                TableColumn("Type") { a in Text(a.typeName) }.width(min: 110, ideal: 150)
                TableColumn("Message") { a in
                    Text(a.message)
                        .fontWeight(store.seenAlarmIDs.contains(a.id) ? .regular : .semibold)
                        .help(a.message)
                }
                TableColumn("Device") { a in Text(a.deviceName) }.width(min: 90, ideal: 140)
                TableColumn("Remote") { a in
                    Text([a.remote?.domain ?? a.remote?.ip, a.remote?.region].compactMap { $0 }.joined(separator: " · "))
                }.width(min: 90, ideal: 160)
                TableColumn("Reputation") { a in ReputationBadge(alarm: a) }
                    .width(min: 90, ideal: 110)
            }
            .contextMenu(forSelectionType: Alarm.ID.self) { ids in
                let alarms = store.activeAlarms.filter { ids.contains($0.id) }
                if alarms.count == 1, let alarm = alarms.first {
                    Button("Copy Message") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(alarm.message, forType: .string)
                    }
                }
                if !alarms.isEmpty {
                    Button("Mark as Seen") { store.markSeen(ids) }
                    Button(alarms.count == 1 ? "Archive Alarm" : "Archive \(alarms.count) Alarms") {
                        requestArchive(alarms)
                    }
                }
                if alarms.count == 1, let alarm = alarms.first {
                    Divider()
                    Menu("Mute") {
                        ForEach(AlarmAction.muteOptions(for: alarm)) { action in
                            Button(action.menuTitle) { requestAction(action) }
                        }
                    }
                    let blocks = AlarmAction.blockOptions(for: alarm)
                    if !blocks.isEmpty {
                        Menu("Block") {
                            ForEach(blocks) { action in
                                Button(action.menuTitle) { requestAction(action) }
                            }
                        }
                    }
                    Divider()
                    Button("Show Reputation…") { showReputation(alarm) }
                        .disabled(Indicator.from(alarm).isEmpty)
                    TraceMenuItems(ip: alarm.remote?.ip, domain: alarm.remote?.domain)
                    if let req = AbuseReportRequest.from(alarm) {
                        Button("Report \(req.ip) to AbuseIPDB…") { abuseReport = req }
                    }
                }
                let checkable = alarms.filter { !Indicator.from($0).isEmpty }
                if !checkable.isEmpty {
                    Button(checkable.count == 1 ? "Check Reputation" : "Check Reputation of \(checkable.count) Alarms") {
                        checkable.forEach { ThreatIntel.shared.check($0) }
                    }
                    .disabled(!ThreatIntel.shared.isConfigured)
                }
            } primaryAction: { ids in
                // Double-click: show the alarm's reputation
                if ids.count == 1, let alarm = store.activeAlarms.first(where: { ids.contains($0.id) }),
                   !Indicator.from(alarm).isEmpty {
                    showReputation(alarm)
                }
            }
            .sheet(item: $abuseReport) { req in AbuseReportSheet(request: req) }
            .sheet(item: $reputationAlarm) { alarm in
                ReputationSheet(alarm: alarm) { action in
                    // Let the sheet close before showing the confirmation dialog
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { requestAction(action) }
                }
            }
            .onChange(of: selection) { _, ids in store.markSeen(ids) }
            .confirmationDialog(pendingAction?.confirmTitle ?? "", isPresented: $confirmAction, presenting: pendingAction) { action in
                let matching = store.matchingAlarms(for: action)
                Button(action.verb) {
                    Task { await store.perform(action, archiveMatching: false) }
                }
                if !matching.isEmpty {
                    Button("\(action.verb) and Archive \(matching.count + (action.kind == .block ? 1 : 0)) Matching") {
                        selection.subtract(matching.map(\.id))
                        Task { await store.perform(action, archiveMatching: true) }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { action in
                let matching = store.matchingAlarms(for: action)
                Text(action.confirmMessage + (matching.isEmpty ? "" : "\n\n\(matching.count) other active alarm(s) match."))
            }
            .onDeleteCommand { requestArchive(selectedAlarms) }

            if let progress = store.archiveProgress {
                HStack {
                    ProgressView(value: Double(progress.done), total: Double(max(progress.total, 1)))
                    Text("Archiving \(progress.done) of \(progress.total)…").font(.caption).monospacedDigit()
                }
                .padding(8)
            }
        }
        .searchable(text: $search, prompt: "Search alarms")
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                Picker("Show", selection: $seenFilter) {
                    Text("All").tag(0)
                    Text("New").tag(1)
                    Text("Seen").tag(2)
                }
                .pickerStyle(.segmented)
                .frame(width: 150)
                Picker("Type", selection: $typeFilter) {
                    Text("All types").tag(0)
                    ForEach(AlarmType.all.filter { presentTypes.contains($0.0) }, id: \.0) { t in
                        Text(t.1).tag(t.0)
                    }
                }
                .frame(width: 180)
            }
            ToolbarItemGroup {
                Button {
                    store.markAllSeen()
                } label: { Label("Mark All as Seen", systemImage: "eye") }
                .help("Mark all alarms as seen")
                .disabled(seenCount == store.activeAlarms.count)

                Button {
                    requestArchive(selectedAlarms)
                } label: { Label("Archive Selected", systemImage: "archivebox") }
                .help("Archive the selected alarms (⌫)")
                .disabled(selection.isEmpty || store.archiveProgress != nil)

                Button {
                    requestArchive(store.seenActiveAlarms)
                } label: { Label("Archive Seen (\(seenCount))", systemImage: "archivebox.fill") }
                .help("Archive every alarm you have already seen")
                .disabled(seenCount == 0 || store.archiveProgress != nil)
            }
        }
        .confirmationDialog(
            pendingArchive.count == 1 ? "Archive this alarm?" : "Archive \(pendingArchive.count) alarms?",
            isPresented: $confirmArchive
        ) {
            Button(pendingArchive.count == 1 ? "Archive" : "Archive \(pendingArchive.count)") {
                let alarms = pendingArchive
                selection.subtract(alarms.map(\.id))
                Task { await store.archive(alarms) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Archived alarms leave the active list but stay available as archived in Firewalla. This requires a Full Access API token.")
        }
        .overlay {
            if store.activeAlarms.isEmpty && !store.isLoading {
                ContentUnavailableView("No active alarms", systemImage: "checkmark.shield")
            } else if filtered.isEmpty {
                ContentUnavailableView.search
            }
        }
    }
}

// MARK: - Devices

struct DevicesView: View {
    @EnvironmentObject var store: Store
    @State private var search = ""
    @State private var onlineOnly = false
    @State private var sortOrder = [KeyPathComparator(\Device.totalDownload, order: .reverse)]

    var filtered: [Device] {
        store.devices.filter { d in
            (!onlineOnly || d.online) &&
            (search.isEmpty || d.name.localizedCaseInsensitiveContains(search)
                || d.ip.contains(search)
                || d.id.localizedCaseInsensitiveContains(search)
                || d.macVendor.localizedCaseInsensitiveContains(search))
        }
        .sorted(using: sortOrder)
    }

    var body: some View {
        Table(filtered, sortOrder: $sortOrder) {
            TableColumn("", value: \.onlineSort) { d in
                Circle().fill(d.online ? .green : .gray.opacity(0.5)).frame(width: 8, height: 8)
            }.width(16)
            TableColumn("Name", value: \.name)
            TableColumn("IP", value: \.ip) { d in
                HStack(spacing: 4) {
                    Text(d.ip).monospacedDigit()
                    if d.ipReserved { Image(systemName: "pin.fill").font(.caption2).foregroundStyle(.secondary) }
                }
            }.width(min: 100, ideal: 120)
            TableColumn("MAC", value: \.id) { d in Text(d.id).font(.system(.body, design: .monospaced)) }
                .width(min: 130, ideal: 150)
            TableColumn("Vendor", value: \.macVendor)
            TableColumn("Network", value: \.networkName).width(min: 70, ideal: 100)
            TableColumn("↓ Download", value: \.totalDownload) { d in Text(Fmt.bytes(d.totalDownload)).monospacedDigit() }
                .width(min: 80, ideal: 90)
            TableColumn("↑ Upload", value: \.totalUpload) { d in Text(Fmt.bytes(d.totalUpload)).monospacedDigit() }
                .width(min: 80, ideal: 90)
            TableColumn("Last Seen", value: \.lastSeenSort) { d in
                if d.online {
                    Text("Online now").foregroundStyle(.green)
                } else {
                    Text(d.lastSeen.map { Fmt.relative($0.asDate) } ?? "—")
                }
            }.width(min: 70, ideal: 90)
        }
        .searchable(text: $search, prompt: "Name, IP, MAC, vendor")
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Toggle("Online only", isOn: $onlineOnly).toggleStyle(.checkbox)
            }
        }
    }
}

// MARK: - Flows

struct FlowsView: View {
    @EnvironmentObject var store: Store
    @State private var mode = 0 // 0 all, 1 blocked
    @State private var customQuery = ""
    @State private var sortOrder = [KeyPathComparator(\Flow.tsSort, order: .reverse)]
    @State private var flowSelection = Set<Flow.ID>()

    var effectiveQuery: String {
        var parts: [String] = []
        if mode == 1 { parts.append("block:true") }
        let q = customQuery.trimmingCharacters(in: .whitespaces)
        if !q.isEmpty { parts.append(q) }
        return parts.joined(separator: " ")
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("", selection: $mode) {
                    Text("All").tag(0)
                    Text("Blocked").tag(1)
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
                TextField("Advanced query (e.g. device.name:*iphone* category:video)", text: $customQuery)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { reload() }
                Button("Search") { reload() }
                if store.isLoadingFlows { ProgressView().controlSize(.small) }
            }
            .padding(10)

            if let err = store.flowsError { ErrorBanner(message: err) { store.flowsError = nil } }

            Table(store.flows.sorted(using: sortOrder), selection: $flowSelection, sortOrder: $sortOrder) {
                TableColumn("", value: \.tsSort) { f in
                    Image(systemName: f.block ? "hand.raised.fill" : "checkmark.circle")
                        .foregroundStyle(f.block ? .red : .green)
                }.width(20)
                TableColumn("When", value: \.tsSort) { f in Text(Fmt.relative(f.date)).help(Fmt.dateTime(f.date)) }
                    .width(min: 80, ideal: 90)
                TableColumn("Device", value: \.deviceName)
                TableColumn("Destination", value: \.destinationName)
                TableColumn("Category", value: \.categoryName).width(min: 70, ideal: 90)
                TableColumn("Country", value: \.regionName).width(50)
                TableColumn("Traffic", value: \.total) { f in
                    Text(f.block ? "\(f.count ?? 1)×" : Fmt.bytes(f.total)).monospacedDigit()
                }.width(min: 70, ideal: 80)
            }
            .contextMenu(forSelectionType: Flow.ID.self) { ids in
                if ids.count == 1, let f = store.flows.first(where: { ids.contains($0.id) }) {
                    TraceMenuItems(ip: f.destination?.ip, domain: f.destination?.name)
                    if let src = f.source?.ip, Indicator.isPublicIP(src), src != f.destination?.ip {
                        TraceMenuItems(ip: src, domain: nil)
                    }
                }
            } primaryAction: { ids in
                if ids.count == 1, let f = store.flows.first(where: { ids.contains($0.id) }),
                   let t = TraceMenuItems.target(ip: f.destination?.ip, domain: f.destination?.name) {
                    IPTracer.shared.trace(t, store: store)
                }
            }
            .overlay {
                if store.flows.isEmpty && !store.isLoadingFlows && store.flowsError == nil {
                    ContentUnavailableView {
                        Label("No flows", systemImage: "arrow.left.arrow.right")
                    } description: {
                        Text(customQuery.isEmpty && mode == 0
                             ? "The MSP API returned no flows for the last 24 hours. Flow data is a paid feature: it is only available on some Firewalla MSP plans and must be enabled there."
                             : "No flows match this filter in the last 24 hours.")
                    }
                }
            }
        }
        .onAppear { if store.flows.isEmpty { reload() } }
        .onChange(of: mode) { reload() }
    }

    private func reload() {
        let q = effectiveQuery
        Task { await store.loadFlows(query: q) }
    }
}

// MARK: - Settings

struct SettingsView: View {
    @EnvironmentObject var store: Store
    @State private var tokenDraft = ""
    @State private var urlDraft = ""
    @State private var testResult: String?
    @State private var testing = false
    @AppStorage(SettingsKey.showMenuBar) private var showMenuBar = true
    @AppStorage(SettingsKey.showDockIcon) private var showDockIcon = true
    @State private var openAtLogin = LoginItem.isEnabled
    @State private var loginNeedsApproval = LoginItem.needsApproval
    @State private var loginError: String?

    var body: some View {
        Form {
            Section("Firewalla MSP Connection") {
                TextField("API base URL", text: $urlDraft, prompt: Text("https://yourdomain.firewalla.net"))
                Text("Use https://<yourdomain>.firewalla.net or https://firewalla.net/api")
                    .font(.caption).foregroundStyle(.secondary)
                SecureField("API token", text: $tokenDraft)
                Text("MSP → Settings → MSP API → Create New Token. \"Read Only\" is enough for viewing; \"Full Access\" is required to archive alarms. The token is stored in the Keychain.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Button("Save and Test") {
                        store.baseURL = urlDraft
                        store.token = tokenDraft
                        testing = true
                        Task {
                            testResult = await store.testConnection()
                            testing = false
                            await store.refresh()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    if testing { ProgressView().controlSize(.small) }
                }
                if let result = testResult { Text(result).font(.callout).textSelection(.enabled) }
            }

            Section("Behavior") {
                Picker("Refresh every", selection: $store.refreshMinutes) {
                    ForEach([1, 2, 5, 10, 15, 30, 60], id: \.self) { Text("\($0) min").tag($0) }
                }
                Toggle("Notify about new alarms", isOn: $store.notifyNewAlarms)
                Toggle("Dock badge for security alarms only", isOn: $store.badgeSecurityOnly)
            }

            Section("Menu Bar and Dock") {
                Toggle("Show in menu bar", isOn: $showMenuBar)
                Toggle("Show alarm count next to the icon", isOn: $store.menuBarShowsCount)
                    .disabled(!showMenuBar)
                Text("The count follows the Dock badge setting above.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Show icon in the Dock", isOn: $showDockIcon)
                    .disabled(!showMenuBar)
                Text(showMenuBar
                     ? "Turn this off to use FirewallaDock only from the menu bar."
                     : "The Dock icon can only be hidden while the menu bar icon is shown.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            AIAnalysisSettings()

            ThreatIntelSettings()

            RedPillSettings()

            Section("Startup") {
                Toggle("Open at login", isOn: $openAtLogin)
                if loginNeedsApproval {
                    HStack {
                        Text("macOS needs your approval in Login Items.")
                            .font(.caption).foregroundStyle(.orange)
                        Spacer()
                        Button("Open Login Items") { LoginItem.openSystemSettings() }
                    }
                }
                if let loginError {
                    Text(loginError).font(.caption).foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
        .onChange(of: showMenuBar) { _, visible in
            // Never leave the app with neither a Dock nor a menu bar icon
            if !visible && !showDockIcon { showDockIcon = true }
        }
        .onChange(of: showDockIcon) { _, visible in DockIcon.apply(visible) }
        .onChange(of: openAtLogin) { _, enabled in
            guard enabled != LoginItem.isEnabled else { return }
            do {
                try LoginItem.set(enabled)
                loginError = nil
            } catch {
                loginError = "Could not change Open at login: \(error.localizedDescription)"
                openAtLogin = LoginItem.isEnabled
            }
            loginNeedsApproval = LoginItem.needsApproval
        }
        .frame(width: 520)
        .padding(.vertical, 8)
        .onAppear {
            // Login Items can be changed in System Settings too
            openAtLogin = LoginItem.isEnabled
            loginNeedsApproval = LoginItem.needsApproval
            tokenDraft = store.token
            urlDraft = store.baseURL
        }
    }
}

