# FirewallaDock

A macOS Dock app that shows the status of your Firewalla network, reading data through the [Firewalla MSP API v2](https://docs.firewalla.net).

> Independent project, not affiliated with or endorsed by Firewalla Inc.

## Features

- **Dock icon badge** with the number of active alarms (optionally security alarms only); `!` when the connection fails
- **Dock menu** (right-click): box status, active alarms, devices online, recent alarms, manual refresh
- **Menu bar icon** (optional): shield with the alarm count and a panel with box status, alarm and device counts, recent alarms and quick actions; the Dock icon can be hidden to use the app only from the menu bar
- **Overview**: stats, box list, daily charts of alarms and blocked flows, alarms by type
- **Alarms**: search, filter by type, new/seen tracking, archive selected or all seen alarms; right-click to **mute** an alarm type, domain or IP (everywhere or for one device) or **block** the remote domain or IP with a new rule (requires a *Full Access* token)
- **Devices**: sortable table with IP, MAC, vendor, network, traffic
- **Rules**: every Firewalla rule with its target, scope and hit count, a switch to pause or resume it, and right-click to delete it (requires a *Full Access* token)
- **Threat intelligence**: checks the remote IP and domain of alarms against [VirusTotal](https://www.virustotal.com), [AbuseIPDB](https://www.abuseipdb.com), [Shodan InternetDB](https://internetdb.shodan.io) and [abuse.ch](https://abuse.ch) (ThreatFox and URLhaus). New security alarms are checked automatically, with a notification for malicious ones; any alarm can be checked from its context menu or by double-clicking it. Results show per service with links, and a Block shortcut — nothing is ever blocked automatically
- **Red Pill**: matches the remote IPs and domains of your alarms and flows against the free [Red Pill](https://massan71.github.io/breach-monitor/) threat intelligence feed, locally on your Mac, and explains each match: the threat (malware, C2, phishing…), Red Pill's confidence score, Admiralty code and TLP, the sources, and the threat groups and CVEs linked to it, with links to Red Pill's pages. Matches show in their own section, in the Reputation column and sheet, and in the AI analysis; new ones can send a notification. See [Red Pill integration](#red-pill-integration)
- **IP Trace**: traces an IP address or domain from your logs — right-click an alarm, flow or Red Pill match and choose *Trace*, or type it in the IP Trace section. Shows who owns it (**whois via RDAP**: network name and range, holder, abuse contact, registration dates; for domains the registrar, expiry, name servers and DNSSEC), its reverse DNS or resolved addresses, its approximate location on a map with the network (ASN), its reputation (Red Pill and the threat intelligence services), and everything your Firewalla saw about it: **every alarm, active and archived**, with first and last sighting, the devices involved, the matching rules and flows. See [IP Trace and privacy](#ip-trace-and-privacy)
- **Report to AbuseIPDB**: report an attacking IP from the alarm's context menu or from IP Trace. Categories (e.g. Port Scan, Hacking, Brute-Force, SSH) and a comment are suggested from the alarm and can be edited; nothing is sent until you click Report. The comment never includes the alarm text, and the app refuses to send one containing private IPs, MAC addresses, e-mail addresses or your device names. Uses your AbuseIPDB key (the free one can report); past reports are remembered and the 15-minute limit per IP is respected
- **AI analysis** with [Ollama](https://ollama.com) (Ollama Cloud with an API key, or a local/home Ollama server): reviews alarms, devices, rules and alarm trends, and reports what needs attention and what is noise, with findings ordered by severity and the related alarms. Suggested actions (archive, mute, block) reuse the app's own actions and always ask for confirmation. Runs on demand and, optionally, once a day with a notification for serious issues
- **Flows**: all or blocked only, with advanced [search queries](https://docs.firewalla.net/api-reference/search/) (requires a paid MSP plan, see below)
- Automatic refresh (1–60 min, and right after the Mac wakes up or the network comes back) and notifications for new alarms
- Optional open at login
- API token stored in the Keychain and only ever sent over HTTPS; sandboxed app with outgoing network access only

> The MSP API has no endpoint to switch box services (ad block, family protection, VPN server…) on or off, so the app controls rules instead.

### AI analysis and privacy

Set it up in **Settings → AI Analysis**: the server (`https://ollama.com` for Ollama Cloud, or e.g. `http://localhost:11434` for a local Ollama — plain `http://` is only allowed on your local network), the API key (Ollama Cloud only, stored in the Keychain; create one at [ollama.com/settings/keys](https://ollama.com/settings/keys)) and the model (`gpt-oss:120b` by default; **Load Models** lists what the server offers). Each analysis sends the server the active alarms (up to 150, newest first, with reputation verdicts), alarm counts by type and per day, device names and IPs, remote domains and IPs and the rules; **MAC addresses are replaced by labels** (`device-1`, …), also inside alarm texts. With a local Ollama server nothing leaves your network. Ollama Cloud doesn't support structured outputs, so the expected JSON is described in the instructions and read tolerantly; a local server also gets the JSON schema. The AI can be wrong — check before acting.

### Threat intelligence and privacy

Each service is off until you enable it in **Settings → Threat Intelligence** (VirusTotal, AbuseIPDB and abuse.ch need a free API key, stored in the Keychain; Shodan InternetDB needs none). Only the alarm's remote IP or domain is sent — local, private and reserved addresses and `.local`/`.lan` names are filtered out, and nothing about your devices is ever sent. Note that VirusTotal adds looked-up IPs and domains to its dataset, and that the free VirusTotal, Shodan InternetDB and abuse.ch APIs are for non-commercial use only. The app spaces requests to stay within the free limits (VirusTotal: 4/min and 500/day; AbuseIPDB: 1,000/day) and keeps results for 24 hours.

### IP Trace and privacy

Lookups run only when you trace something, and only for public addresses and domains (for private ones the app shows just what your Firewalla knows). They send only the traced IP or domain: registration data comes from [rdap.org](https://rdap.org), which forwards to the registry in charge (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC, or the domain's registry), reverse DNS and domain addresses from [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/), location and network from [ipinfo.io](https://ipinfo.io) (free, no key; the location is approximate, and for anycast addresses it is only one of many). Results are kept for an hour. The alarm history uses the Firewalla search `remote.ip:` / `remote.domain:` (up to 500 alarms, active and archived); flows are matched among those loaded in the Flows section.

### Red Pill integration

[Red Pill](https://massan71.github.io/breach-monitor/) is a free, public threat intelligence site (ransomware victims, exploited CVEs, indicators of compromise) by the same author. Its Firewalla integration lives here, in FirewallaDock: Red Pill itself is a static website and has no access to your network.

**What you need**

- **FirewallaDock** (this app), version with the Red Pill section
- **A Firewalla box** managed through **Firewalla MSP**, with an MSP API token (*Read Only* is enough; *Full Access* only if you want to block from a match)
- **A Mac** with macOS 14 or later, where FirewallaDock runs: the matching happens on the Mac, so it works only while the app is open (it keeps running in the Dock or menu bar)

No Red Pill account or API key is needed.

**How it works**

1. Turn it on in the **Red Pill** section or in **Settings → Red Pill**. It is off by default.
2. FirewallaDock downloads two public files from Red Pill: `api/iocs.json` (IPs, network ranges, domains and URLs, each with confidence 0-100, Admiralty code, TLP and sources) and `graph.json` (threat groups, malware and CVEs). It checks for a new version about every 6 hours, when Red Pill refreshes, and skips the download when nothing changed.
3. After every Firewalla refresh it compares the feed with the remote IPs and domains of the active alarms and of the flows loaded in **Flows** (flow data needs a paid MSP plan). A subdomain matches a listed domain; an IP matches a listed IP, IP:port or network range. A host where Red Pill only lists one URL (phishing pages on shared hosting) is a *weak* match: shown when you ask for it, never notified.
4. Matches appear in the **Red Pill** section, with the details and context of each indicator, and in the alarm's **Reputation** column and sheet. New matches at or above the confidence you choose (50% by default) send a notification. The AI analysis sees them as reputation verdicts.

**Privacy and safety**: only Red Pill's public files are downloaded; your alarms, flows, devices and IPs never leave the Mac. Only TLP:CLEAR indicators are used. Nothing is blocked automatically: a match on an alarm offers the app's usual **Block** action, which asks for confirmation and needs a *Full Access* token. File hashes and TLS certificate fingerprints in the feed can't be seen in Firewalla data and are ignored. The feed address can be changed in Settings for a self-hosted copy of Red Pill (HTTPS only).

To check the matcher without the app: `swiftc -O FirewallaDock/RedPillFeed.swift scripts/redpill_check.swift -o build/redpill_check && build/redpill_check 1.2.3.4 example.com` runs a self-test, summarizes the live feed and shows what Red Pill knows about the values you pass (matched locally).

## Requirements

- macOS 14 or later
- Xcode 16 or later
- A [Firewalla MSP](https://firewalla.net) account with an API token

> **Note:** flow data (the Flows section and the "Blocked flows per day" chart) is a paid feature. It is only available on some Firewalla MSP plans and must be enabled there; otherwise the API returns no flows.

## Install

With [Homebrew](https://brew.sh):

```bash
brew install --cask massan71/tap/firewalladock
```

Update with `brew upgrade --cask firewalladock`. Or download the zip from [Releases](https://github.com/massan71/FirewallaDock/releases/latest) and move `FirewallaDock.app` to `/Applications`.

The app is ad-hoc signed and not notarized. The Homebrew cask removes the quarantine flag so it opens directly; with the zip, macOS blocks the first launch until you click **Open Anyway** in System Settings → Privacy & Security.

## Building

```bash
git clone https://github.com/massan71/FirewallaDock.git
cd FirewallaDock
open FirewallaDock.xcodeproj
```

Then press ⌘R in Xcode. From the command line:

```bash
xcodebuild -project FirewallaDock.xcodeproj -scheme FirewallaDock -configuration Release -derivedDataPath build/DerivedData build
cp -R build/DerivedData/Build/Products/Release/FirewallaDock.app /Applications/
```

The app is ad-hoc signed ("Sign to Run Locally"); to distribute it, set your development Team in Xcode.

### Publishing a release

```bash
scripts/release.sh 1.3 notes.md
```

Sets the version (and bumps the build number), builds a clean universal Release, zips and verifies it, then asks for confirmation before committing, tagging, pushing and creating the GitHub release. If [massan71/homebrew-tap](https://github.com/massan71/homebrew-tap) is checked out next to this repository, its cask is updated and pushed too. `notes.md` holds the "What's new" text; install steps and the zip's SHA-256 are added automatically. It stops before pushing anything if the working tree isn't clean, `main` isn't in sync with GitHub, the tag exists or a check fails.

## Setup

1. In Firewalla MSP: **Settings → MSP API → Create New Token**. *Read Only* is enough for viewing; *Full Access* is needed to archive or mute alarms and to create, pause, resume or delete rules.
2. Open the app → **Settings** (⌘,).
3. Enter the base URL (`https://<yourdomain>.firewalla.net` or `https://firewalla.net/api`) and the token, then click **Save and Test**.

## Troubleshooting

`scripts/probe.py` checks what the MSP API actually returns for your account. It asks for the base URL and token (the token is hidden and never stored) and saves the responses to `build/probe/`, which is ignored by git:

```bash
python3 scripts/probe.py                  # one request per endpoint, with the response structure
python3 scripts/probe.py --count-alarms   # count all active alarms by type, to compare with the Dock badge
```

The saved responses contain your device names and MAC addresses, so do not share them.

## Project structure

| File | Contents |
|---|---|
| `FirewallaDock/FirewallaAPI.swift` | HTTP client for the `/v2/boxes`, `/v2/devices`, `/v2/alarms`, `/v2/flows`, `/v2/rules`, `/v2/trends/*` endpoints, plus alarm archive/mute and rule create/pause/resume/delete |
| `FirewallaDock/Models.swift` | Data models with lenient decoding |
| `FirewallaDock/Store.swift` | State, periodic refresh, Dock badge, notifications |
| `FirewallaDock/App.swift` | Entry point and Dock menu |
| `FirewallaDock/Views.swift` | SwiftUI interface |
| `FirewallaDock/MenuBarView.swift` | Menu bar icon and panel |
| `FirewallaDock/AppPresence.swift` | Open at login and Dock icon visibility |
| `FirewallaDock/RulesView.swift` | Rules list with pause/resume and delete |
| `FirewallaDock/AlarmActions.swift` | Mute and block options offered for an alarm |
| `FirewallaDock/ThreatIntel.swift` | Reputation service clients and the public-address filter |
| `FirewallaDock/ThreatIntelStore.swift` | Lookup queue, rate limits, cache and automatic checks |
| `FirewallaDock/ReputationViews.swift` | Reputation column, details sheet and settings |
| `FirewallaDock/AISnapshot.swift` | The data sent to the AI, with MAC addresses replaced by labels |
| `FirewallaDock/AIAnalyst.swift` | Ollama client, analysis, daily run and saved report |
| `FirewallaDock/AIAnalysisView.swift` | AI Analysis section and settings |
| `FirewallaDock/RedPillFeed.swift` | Red Pill feed parsing, indicator index, local matching and graph context (Foundation only) |
| `FirewallaDock/RedPill.swift` | Red Pill settings, feed download and cache, matches against alarms and flows, notifications |
| `FirewallaDock/RedPillView.swift` | Red Pill section, match details and settings |
| `FirewallaDock/IPTrace.swift` | IP Trace lookups (RDAP, DNS over HTTPS, ipinfo), alarm history search and matching of rules and flows |
| `FirewallaDock/AbuseReport.swift` | AbuseIPDB categories, report drafts from alarms, privacy check of the comment, report client and history |
| `FirewallaDock/AbuseReportView.swift` | Report to AbuseIPDB sheet |
| `FirewallaDock/IPTraceView.swift` | IP Trace section and the Trace context-menu items |
| `scripts/redpill_check.swift` | Command-line self-test of the Red Pill matcher |
| `FirewallaDock/Keychain.swift` | Keychain storage for the token |

## License

Released under the [MIT](LICENSE) license.
