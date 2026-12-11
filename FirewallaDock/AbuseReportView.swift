import SwiftUI

/// Identifies what to report: an IP and, when known, the alarm it came from.
struct AbuseReportRequest: Identifiable {
    var ip: String
    var alarm: Alarm?
    var id: String { ip + (alarm?.id ?? "") }

    /// A report for an alarm's remote IP, when it is public.
    static func from(_ alarm: Alarm) -> AbuseReportRequest? {
        guard let ip = alarm.remote?.ip, Indicator.isPublicIP(ip) else { return nil }
        return AbuseReportRequest(ip: ip, alarm: alarm)
    }
}

/// Reviews and sends a report to AbuseIPDB. Nothing is sent until you click Report.
struct AbuseReportSheet: View {
    let request: AbuseReportRequest
    @EnvironmentObject var store: Store
    @ObservedObject private var reports = AbuseReports.shared
    @Environment(\.dismiss) private var dismiss
    @State private var draft: AbuseReportDraft
    @State private var includeTime = true
    @State private var error: String?
    @State private var done: Int??

    init(request: AbuseReportRequest) {
        self.request = request
        _draft = State(initialValue: AbuseReportDraft(ip: request.ip, alarm: request.alarm))
    }

    private var problems: [String] { draft.privacyProblems(deviceNames: store.devices.map(\.name)) }
    private var wait: TimeInterval { reports.waitTime(for: draft.ip) }
    private var canSend: Bool {
        reports.hasKey && !draft.categories.isEmpty && problems.isEmpty && wait == 0
            && !reports.sending.contains(draft.ip)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Label("Report to AbuseIPDB", systemImage: "exclamationmark.bubble").font(.headline)
                Spacer()
                Text(draft.ip).font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
            if let a = request.alarm {
                Text("From the alarm of \(Fmt.dateTime(a.date)): \(a.typeName)\(a.direction.map { ", \($0)" } ?? "")")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let last = reports.last(for: draft.ip) {
                Text("You reported this IP \(Fmt.relative(last.date)) (\(last.categories.map(AbuseCategory.name).joined(separator: ", "))).")
                    .font(.callout).foregroundStyle(.secondary)
            }

            if let score = done {
                Label("Reported. \(score.map { "AbuseIPDB confidence of abuse is now \($0)%." } ?? "")", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                if let url = URL(string: "https://www.abuseipdb.com/check/\(draft.ip)") {
                    Link("Open on AbuseIPDB", destination: url)
                }
                HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
            } else {
                form
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    @ViewBuilder
    private var form: some View {
        Text("Categories").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), alignment: .leading, spacing: 4) {
            ForEach(AbuseCategory.all) { c in
                Toggle(c.name, isOn: Binding(
                    get: { draft.categories.contains(c.id) },
                    set: { on in if on { draft.categories.insert(c.id) } else { draft.categories.remove(c.id) } }
                ))
                .toggleStyle(.checkbox)
            }
        }

        Text("Comment (public on AbuseIPDB)").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        TextEditor(text: $draft.comment)
            .font(.callout)
            .frame(height: 70)
            .overlay(RoundedRectangle(cornerRadius: 5).stroke(.separator))
        if !problems.isEmpty {
            Label("Remove \(problems.joined(separator: ", ")) from the comment: it would be published.", systemImage: "hand.raised.fill")
                .font(.caption).foregroundStyle(.red)
        }
        if request.alarm != nil {
            Toggle("Include the time of the alarm", isOn: $includeTime).toggleStyle(.checkbox)
        }

        Text("Reports are public and anonymous only if the comment holds nothing about you. Report only addresses that really attacked or probed your network: AbuseIPDB allows one report per IP every 15 minutes.")
            .font(.caption).foregroundStyle(.secondary)

        if !reports.hasKey {
            Text("Add your AbuseIPDB API key in Settings → Threat Intelligence to send reports.")
                .font(.callout).foregroundStyle(.orange)
        } else if wait > 0 {
            Text("AbuseIPDB accepts a new report for this IP in \(Int(wait / 60) + 1) min.").font(.callout).foregroundStyle(.orange)
        }
        if let error { Text(error).font(.callout).foregroundStyle(.red).textSelection(.enabled) }

        HStack {
            if draft.categories.isEmpty { Text("Choose at least one category.").font(.caption).foregroundStyle(.secondary) }
            Spacer()
            Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
            Button {
                send()
            } label: {
                if reports.sending.contains(draft.ip) { ProgressView().controlSize(.small) } else { Text("Report") }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(!canSend)
        }
    }

    private func send() {
        error = nil
        var d = draft
        if !includeTime { d.timestamp = nil }
        if let t = d.timestamp, t > Date() { d.timestamp = nil }   // clock skew: never send a future time
        Task {
            do { done = .some(try await reports.send(d)) } catch { self.error = error.localizedDescription }
        }
    }
}
