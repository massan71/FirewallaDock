import SwiftUI

extension AIFinding.Severity {
    var color: Color {
        switch self {
        case .info: return .secondary
        case .low: return .blue
        case .medium: return .yellow
        case .high: return .orange
        case .critical: return .red
        }
    }
    var label: String { rawValue.capitalized }
}

extension AIReport.Overall {
    var color: Color { self == .ok ? .green : (self == .attention ? .orange : .red) }
    var icon: String { self == .ok ? "checkmark.shield.fill" : (self == .attention ? "exclamationmark.shield.fill" : "xmark.shield.fill") }
    var label: String { self == .ok ? "All good" : (self == .attention ? "Needs attention" : "Critical") }
}

/// The AI's review of alarms, devices and rules, with actions on the alarms it points to.
struct AIAnalysisView: View {
    @EnvironmentObject var store: Store
    @ObservedObject private var ai = AIAnalyst.shared
    @State private var pendingAction: AlarmAction?
    @State private var confirmAction = false
    @State private var pendingArchive: [Alarm] = []
    @State private var confirmArchive = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                if let err = ai.error {
                    ErrorBanner(message: err) { ai.error = nil }
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                if !ai.isConfigured {
                    ContentUnavailableView {
                        Label("Set up AI analysis", systemImage: "sparkles")
                    } description: {
                        Text("Add your Ollama API key (or a local Ollama server) in Settings → AI Analysis.")
                    } actions: {
                        SettingsLink { Text("Open Settings") }.buttonStyle(.borderedProminent)
                    }
                } else if let report = ai.report {
                    overview(report)
                    ForEach(report.findings) { FindingCard(finding: $0, onAction: request, onArchive: requestArchive) }
                    Text("Sent to \(report.host): \(report.alarmsSent) alarms, \(report.devicesSent) devices and the rule list, with MAC addresses replaced by labels. The AI can be wrong: check before acting.")
                        .font(.caption).foregroundStyle(.secondary)
                } else if !ai.isRunning {
                    ContentUnavailableView("No analysis yet", systemImage: "sparkles",
                                           description: Text("Click Analyze Now to have the AI review your alarms, devices and rules."))
                }
            }
            .padding(20)
        }
        .confirmationDialog(pendingAction?.confirmTitle ?? "", isPresented: $confirmAction, presenting: pendingAction) { action in
            Button(action.verb) { Task { await store.perform(action, archiveMatching: false) } }
            let matching = store.matchingAlarms(for: action)
            if !matching.isEmpty {
                Button("\(action.verb) and Archive \(matching.count + (action.kind == .block ? 1 : 0)) Matching") {
                    Task { await store.perform(action, archiveMatching: true) }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { action in
            Text(action.confirmMessage)
        }
        .confirmationDialog("Archive \(pendingArchive.count) alarm(s)?", isPresented: $confirmArchive) {
            Button("Archive") { let alarms = pendingArchive; Task { await store.archive(alarms) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("They leave the active list but stay available as archived in Firewalla. Requires a Full Access API token.")
        }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text("AI Analysis").font(.title2.bold())
                if let r = ai.report {
                    Text("Last analysis \(Fmt.relative(r.generatedAt)) · \(r.model) on \(r.host)")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if ai.isRunning {
                ProgressView().controlSize(.small)
                Text("Analyzing…").font(.callout).foregroundStyle(.secondary)
            }
            Button {
                Task { await ai.analyze(store) }
            } label: { Label("Analyze Now", systemImage: "sparkles") }
            .buttonStyle(.borderedProminent)
            .disabled(ai.isRunning || !ai.isConfigured || !store.isConfigured)
        }
    }

    private func overview(_ r: AIReport) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: r.overall.icon).font(.title).foregroundStyle(r.overall.color)
            VStack(alignment: .leading, spacing: 4) {
                Text(r.overall.label).font(.headline).foregroundStyle(r.overall.color)
                Text(r.summary).textSelection(.enabled)
            }
            Spacer()
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(r.overall.color.opacity(0.10)))
    }

    private func request(_ action: AlarmAction) {
        pendingAction = action
        confirmAction = true
    }

    private func requestArchive(_ alarms: [Alarm]) {
        guard !alarms.isEmpty else { return }
        pendingArchive = alarms
        confirmArchive = true
    }
}

struct FindingCard: View {
    let finding: AIFinding
    let onAction: (AlarmAction) -> Void
    let onArchive: ([Alarm]) -> Void
    @EnvironmentObject var store: Store
    @ObservedObject private var ai = AIAnalyst.shared
    @State private var expanded = false

    var body: some View {
        let alarms = ai.alarms(for: finding, in: store)
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(finding.severity.label)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background(Capsule().fill(finding.severity.color.opacity(0.2)))
                    .foregroundStyle(finding.severity.color)
                Text(finding.title).font(.headline)
                Spacer()
            }
            Text(finding.explanation).textSelection(.enabled)
            if !finding.recommendation.isEmpty {
                Label(finding.recommendation, systemImage: "lightbulb").foregroundStyle(.secondary)
            }
            if !alarms.isEmpty {
                DisclosureGroup(isExpanded: $expanded) {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(alarms.prefix(20)) { a in
                            HStack(alignment: .top, spacing: 6) {
                                Image(systemName: AlarmType.icon(a.type)).foregroundStyle(AlarmType.isSecurity(a.type) ? .red : .orange)
                                Text(a.message).font(.caption).lineLimit(2)
                                Spacer()
                                Text(Fmt.relative(a.date)).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                        if alarms.count > 20 { Text("+\(alarms.count - 20) more").font(.caption).foregroundStyle(.secondary) }
                    }
                } label: {
                    Text("\(alarms.count) related alarm(s)").font(.callout)
                }
            } else if !finding.alarmIDs.isEmpty {
                Text("The related alarms are no longer active.").font(.caption).foregroundStyle(.secondary)
            }
            actions(alarms)
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(.background.secondary))
        .overlay(alignment: .leading) {
            RoundedRectangle(cornerRadius: 2).fill(finding.severity.color).frame(width: 4).padding(.vertical, 10)
        }
    }

    /// Buttons for the action the AI suggests, reusing the app's archive / mute / block flows.
    @ViewBuilder
    private func actions(_ alarms: [Alarm]) -> some View {
        if let first = alarms.first {
            HStack {
                switch finding.suggestedAction {
                case .archive:
                    Button("Archive \(alarms.count) Alarm(s)") { onArchive(alarms) }
                case .muteType:
                    if let a = AlarmAction.muteOptions(for: first).first(where: { $0.targetType == "alarmType" && $0.deviceID == nil }) {
                        Button(a.menuTitle.replacingOccurrences(of: "All ", with: "Mute All ")) { onAction(a) }
                    }
                case .muteRemote:
                    if let a = AlarmAction.muteOptions(for: first).first(where: { $0.targetType != "alarmType" && $0.deviceID == nil }) {
                        Button("Mute \(a.targetValue ?? "remote")") { onAction(a) }
                    }
                case .blockRemote:
                    ForEach(AlarmAction.blockOptions(for: first)) { a in
                        Button(a.menuTitle) { onAction(a) }
                    }
                case .investigate, .none:
                    EmptyView()
                }
                if finding.suggestedAction != .archive && alarms.count > 0 {
                    Button("Archive Related") { onArchive(alarms) }.buttonStyle(.borderless)
                }
                Spacer()
            }
        }
    }
}

/// Settings → AI Analysis.
struct AIAnalysisSettings: View {
    @ObservedObject private var ai = AIAnalyst.shared
    @State private var keyDraft = ""
    @State private var testResult: String?
    @State private var testing = false

    var body: some View {
        Section {
            TextField("Ollama server", text: $ai.baseURL, prompt: Text("https://ollama.com"))
            Text("Ollama Cloud: https://ollama.com with an API key. A local or home server (e.g. http://localhost:11434): no key needed, and the data stays on your network.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                SecureField("API key", text: $keyDraft).onSubmit { ai.setKey(keyDraft) }
                Button("Save") { ai.setKey(keyDraft) }.disabled(keyDraft == ai.apiKey)
                Link("Get a key", destination: URL(string: "https://ollama.com/settings/keys")!).font(.caption)
            }
            HStack {
                if ai.availableModels.isEmpty {
                    TextField("Model", text: $ai.model, prompt: Text("gpt-oss:120b"))
                } else {
                    Picker("Model", selection: $ai.model) {
                        if !ai.availableModels.contains(ai.model) { Text(ai.model).tag(ai.model) }
                        ForEach(ai.availableModels, id: \.self) { Text($0).tag($0) }
                    }
                }
                Button("Load Models") { Task { await ai.loadModels() } }
            }
            Toggle("Analyze automatically once a day", isOn: $ai.dailyEnabled)
            Text("A notification is sent when the daily analysis finds serious issues. You can always run it with Analyze Now.")
                .font(.caption).foregroundStyle(.secondary)
            Text("Sent to \(ai.client.host.isEmpty ? "the server" : ai.client.host) for each analysis: active alarms (up to \(AISnapshot.maxAlarms)), device names and IPs, remote domains and IPs, rules and alarm trends. MAC addresses are replaced by labels.")
                .font(.caption).foregroundStyle(.secondary)
        } header: {
            Text("AI Analysis")
        }
        .onAppear {
            keyDraft = ai.apiKey
            if ai.availableModels.isEmpty { Task { await ai.loadModels() } }
        }
    }
}
