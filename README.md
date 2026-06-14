> **Classification:** `TLP:RED — CONFIDENTIAL`
> **Report ID:** `IR-2025-006`
> **Analyst:** `Michael Kirby`
> **Date:** `2026-05-XX`
> **Version:** `1.0`

---

# 🛡️ Threat Hunt Report — Signals Before the Noise

---

## 📌 Executive Summary

A single internet-exposed Windows workstation, `azwks-phtg-02`, was found to have an actively running Meterpreter implant communicating with attacker-controlled infrastructure. Over a two-week window, the device was scanned by 173 distinct internet sources targeting Remote Desktop (port 3389). One source successfully brute-forced the `vmadminusername` administrative account from infrastructure based in Uruguay, authenticating 23 times. The attacker reviewed internal documents, staged a disguised payload inside a legitimate application directory, deliberately weakened Windows Defender, and established a confirmed Meterpreter command-and-control channel. No data exfiltration was confirmed during this hunt, but the active C2 session represents an immediate and severe ongoing risk.

### 🔑 Key Findings at a Glance

| Category | Detail |
|----------|--------|
| 🔴 **Risk Rating** | `CRITICAL` |
| ⏱️ **Attacker Dwell Time** | `~2 days confirmed interactive activity (2025-12-12 to 2025-12-13), with scanning/brute force activity across the full 2-week window` |
| 🖥️ **Systems Compromised** | `1 — azwks-phtg-02` |
| 👤 **Users Affected** | `vmadminusername (compromised administrative account)` |
| 📦 **Data Exfiltrated** | `Not confirmed in this hunt — attacker accessed internal documents (PHTG_ToDo, notes_sarah.txt) and an active C2 session was established, representing ongoing exfiltration risk` |
| 🔑 **Credentials Exposed** | `vmadminusername — compromised via RDP brute force` |
| 🌐 **Exfil Destination** | `N/A — no confirmed exfiltration; C2 channel active` |
| 🕵️ **Attacker Infrastructure** | `173.244.55.128/28 (Uruguay) — RDP access via .131 and .128, C2 via .130:4444` |
| 📋 **Breach Notification Required** | `PENDING ASSESSMENT — administrative account compromised and active C2 confirmed; scope of data accessed requires further investigation` |

---

## 🎯 Hunt Objectives

- Identify malicious activity across endpoints and network telemetry
- Reconstruct the full attack chain from initial access to exfiltration
- Correlate attacker behaviour to MITRE ATT&CK techniques
- Determine the full scope of compromise for breach notification
- Document evidence, detection gaps, and remediation requirements

---

## 🧭 Scope & Environment

| Field | Detail |
|-------|--------|
| **Platform** | `Microsoft Sentinel / Microsoft Defender for Endpoint` |
| **Workspace / Table** | `LAW-Cyber-Range — DeviceNetworkEvents, DeviceLogonEvents, DeviceProcessEvents, DeviceFileEvents, DeviceEvents` |
| **Domain** | `PHTG — single internet-exposed Azure Windows workstation` |
| **Hosts In Scope** | `azwks-phtg-02 (Windows 11 Virtual Machine, Microsoft Azure)` |
| **Data Sources** | `Microsoft Defender for Endpoint telemetry — network, logon, process, file, and antivirus detection events` |
| **Investigation Window** | `2025-12-09 00:00 → 2025-12-23 23:59 UTC` |
| **Hunt Triggered By** | `Proactive threat hunt — no prior alerts, no prior compromise established; clean-slate hunt against an internet-exposed asset` |

---

## 📚 Table of Contents

- [📌 Executive Summary](#-executive-summary)
- [🎯 Hunt Objectives](#-hunt-objectives)
- [🧭 Scope & Environment](#-scope--environment)
- [🧠 Hunt Overview](#-hunt-overview)
- [⏱️ Attack Timeline](#️-attack-timeline)
- [👤 Attacker Profile](#-attacker-profile)
- [🔴 IOC Summary](#-ioc-summary)
- [🧬 MITRE ATT&CK Summary](#-mitre-attck-summary)
- [🔍 Flag Analysis](#-flag-analysis)
- [🚨 Detection Gaps & Recommendations](#-detection-gaps--recommendations)
- [🛠️ Remediation & Containment Checklist](#️-remediation--containment-checklist)
- [🧾 Final Assessment](#-final-assessment)
- [📎 Analyst Notes](#-analyst-notes)

---

## 🧠 Hunt Overview

The hunt began with no prior indication of compromise — a clean-slate investigation against `azwks-phtg-02`, a single Windows workstation exposed to the public internet. Starting at the perimeter, the investigation found port 3389 (RDP) drawing significant attention: 194 connection events from 173 distinct public IP addresses over the two-week window, a textbook signature of automated internet-wide scanning rather than targeted activity. Of those 173 sources, 57 received a TCP response from the service, and GeoIP enrichment placed those sources across 11 countries.

Switching to authentication telemetry, 693 external logon events were recorded, with 675 tied specifically to RDP (Network and RemoteInteractive logon types combined). The overwhelming majority — 640 of 653 failures — were `InvalidUserNameOrPassword`, consistent with sustained credential brute forcing. Geographic enrichment of all RDP-related authentication sources returned 17 countries, broader than the scanning footprint, but narrowing to **successful** authentications only returned just 2 countries: the United States and Uruguay. PHTG operates exclusively within the United States with no international workforce — a successful RDP authentication from Uruguay had no legitimate business justification and became the anchor for the remainder of the hunt.

That Uruguay access — from IPs `173.244.55.131` and `173.244.55.128`, both within the same `/28` subnet — successfully authenticated as `vmadminusername` 23 times. Pivoting through the first `RemoteInteractive` LogonId (671181) into process telemetry revealed the attacker's first action: opening a to-do file via `notepad.exe`, immediately followed by accessing `notes_sarah.txt`, personal notes belonging to a named staff member. The attacker then staged a payload through a multi-step rename chain — delivered as `Sarah_Chen_Notes.exe.Txt` (a double-extension evasion technique), renamed to an executable, copied into the legitimate `C:\ProgramData\PHTG\HealthCloud\` application directory, and finally renamed to `PHTG.exe` to blend in with the existing PHTG HealthCloud service.

Before executing the payload, the attacker switched Windows Defender to passive mode — Defender had already quarantined the payload three times between 14:11 and 14:17 on 12 December, but in passive mode it would detect without blocking. The payload, classified by Defender as `Trojan:Win32/Meterpreter.RPZ!MTB`, then executed successfully in two phases: first as `Sarah_Chen_Notes.exe` via `explorer.exe` (manual, interactive execution), and again the following day as `PHTG.exe` via a `cmd.exe`-launched batch file (`Launch.bat`), indicating a transition to scripted, repeatable execution. Network telemetry confirmed the payload connecting outbound to `173.244.55.130:4444` — the default Meterpreter listener port — geolocating to the same Uruguay `/28` subnet used for initial RDP access. One operator, one infrastructure block, used for both access and control.

---

## ⏱️ Attack Timeline

| Timestamp (UTC) | Host | Action | MITRE Technique |
|----------------|------|--------|----------------|
| 2025-12-09 – 2025-12-23 | azwks-phtg-02 | 173 unique public IPs scan port 3389; 57 receive TCP response; activity spans 11 countries | T1595.001 |
| 2025-12-09 – 2025-12-23 | azwks-phtg-02 | 675 RDP-related authentication events recorded; 640 `InvalidUserNameOrPassword` failures | T1110.001 |
| 2025-12-12 05:47 | azwks-phtg-02 | First successful RDP authentication from `173.244.55.131` (Uruguay) as `vmadminusername` | T1078, T1021.001 |
| 2025-12-12 13:31 | azwks-phtg-02 | Second Uruguay IP `173.244.55.128` begins authenticating as `vmadminusername` | T1078, T1021.001 |
| 2025-12-12 13:32 | azwks-phtg-02 | First `RemoteInteractive` session established (LogonId 671181) — attacker reaches the desktop | T1021.001 |
| 2025-12-12 ~13:32–14:00 | azwks-phtg-02 | `notepad.exe` opens `PHTG_ToDo_azwks-phtg-02.txt`, `notes_sarah.txt`, and `Notes 12122025.txt` | T1083, T1005 |
| 2025-12-12 14:11–14:17 | azwks-phtg-02 | Windows Defender quarantines the payload three times | — |
| 2025-12-12 (post 14:17) | azwks-phtg-02 | Windows Defender switched to passive mode | T1562.001 |
| 2025-12-12 ~14:18 | azwks-phtg-02 | File rename chain: `Sarah_Chen_Notes.exe.Txt` → `Sarah_Chen_Notes.exe` → copied to `C:\ProgramData\PHTG\HealthCloud\` → renamed to `PHTG.exe`; `Launch.txt` → `Launch.bat` | T1036, T1036.007, T1105 |
| 2025-12-12 ~14:18 | azwks-phtg-02 | Phase 1 execution — `Sarah_Chen_Notes.exe` run three times via `explorer.exe` (Meterpreter, SHA256 `224462ce...`) | T1059, T1204 |
| 2025-12-12 ~14:19 | azwks-phtg-02 | First confirmed C2 callback to `173.244.55.130:4444` | T1071.001, T1041 |
| 2025-12-13 | azwks-phtg-02 | Phase 2 execution — `PHTG.exe` run via `cmd.exe` through `C:\ProgramData\PHTG\HealthCloud\Launch.bat` | T1059.003, T1105 |
| 2025-12-13 | azwks-phtg-02 | Additional C2 callbacks to `173.244.55.130:4444` confirmed | T1071.001, T1041 |

---

## 👤 Attacker Profile

| Attribute | Detail |
|-----------|--------|
| **Attacker Handle / ID** | `Not identified — no email, alias, or named persona observed in telemetry` |
| **Email / Account** | `N/A — not observed` |
| **Cloud Account** | `N/A — not observed` |
| **C2 Infrastructure** | `173.244.55.130:4444 (Uruguay) — Meterpreter default listener port` |
| **Staging Server** | `N/A — payload delivery mechanism (initial drop of Sarah_Chen_Notes.exe.Txt) not captured in this hunt's telemetry window` |
| **Tools Used** | `Meterpreter (Metasploit), RDP, notepad.exe, explorer.exe, cmd.exe, batch scripting` |
| **TTPs** | `RDP brute force against admin-named account, double-extension payload disguise, masquerading inside a legitimate application directory, Defender passive-mode evasion, batch-file execution wrapper for repeatable C2 launch` |
| **Targeting** | `Opportunistic initial access (broad internet-wide RDP scanning hit this host among many), followed by targeted, hands-on post-exploitation once access was obtained` |
| **Sophistication Level** | `Medium — used a known framework (Meterpreter) on a default port without further obfuscation, but demonstrated deliberate tradecraft in payload disguise, directory masquerading, and Defender evasion` |
| **Credential OPSEC Failures** | `vmadminusername — compromised via brute force; account name itself is an OPSEC weakness for the victim organization, not the attacker` |

### 🔍 OPSEC Mistakes Observed
- C2 used the default Meterpreter port (4444) without changing it to blend with common traffic (e.g. 443)
- No further obfuscation of the Meterpreter payload beyond renaming — Defender still classified it correctly as `Trojan:Win32/Meterpreter.RPZ!MTB` even after disguise
- Reused the same `/28` infrastructure block (`173.244.55.128/28`) for both RDP brute-force access and C2 callbacks, tying the two phases together for defenders

---

## 🔴 IOC Summary

### 🌐 Network Indicators

| Type | Indicator | Context | Action |
|------|-----------|---------|--------|
| IP | `173.244.55.131` | RDP brute-force access source (first successful auth, Uruguay) | `BLOCK` |
| IP | `173.244.55.128` | RDP brute-force access source (second IP, same /28, Uruguay) | `BLOCK` |
| IP | `173.244.55.130` | Meterpreter C2 — port 4444 (Uruguay) | `BLOCK` |
| Subnet | `173.244.55.128/28` | Single infrastructure block used for both RDP access and C2 | `BLOCK / MONITOR` |
| Port | `4444` (outbound) | Default Meterpreter listener port — confirmed C2 channel | `MONITOR / ALERT` |
| Port | `3389` (inbound) | RDP — internet-exposed, target of broad scanning and successful brute force | `RESTRICT EXPOSURE` |

### 📁 File Indicators

| Type | Indicator | Location | Hash (SHA256) |
|------|-----------|----------|--------------|
| Executable (initial form) | `Sarah_Chen_Notes.exe.Txt` | `Unknown — original drop location not captured in window` | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| Executable (renamed, Phase 1) | `Sarah_Chen_Notes.exe` | `Unknown initial path → copied to C:\ProgramData\PHTG\HealthCloud\` | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| Executable (final form, Phase 2) | `PHTG.exe` | `C:\ProgramData\PHTG\HealthCloud\` | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| Batch wrapper | `Launch.bat` (renamed from `Launch.txt`) | `C:\ProgramData\PHTG\HealthCloud\` | `N/A — not captured` |
| Script | `_.ps1` (renamed from `_.txt`) | `C:\ProgramData\PHTG\HealthCloud\Cache\` | `N/A — not captured` |

### 👤 Account Indicators

| Account | Type | Action Required |
|---------|------|----------------|
| `vmadminusername` | `Compromised administrative account` | `Password reset + full audit of all activity under this account` |

### 🔑 Credential Exposure

| Credential | Where Found | Reset Required |
|------------|-------------|---------------|
| `vmadminusername` password | Compromised via RDP brute force (640 `InvalidUserNameOrPassword` attempts preceded success) | `YES — IMMEDIATE` |

---

## 🧬 MITRE ATT&CK Summary

| # | Flag Name | Tactic | Technique ID | Technique Name | Priority |
|--:|-----------|--------|-------------|----------------|----------|
| 1 | Broad Scanning Indicators | Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | 🟡 Medium |
| 2 | Exposure Activity Volume | Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | 🟡 Medium |
| 3 | Source Diversity | Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | 🟡 Medium |
| 4 | Connection Outcomes | Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | 🟡 Medium |
| 5 | Countries With RDP Activity | Reconnaissance | T1595.001 | Active Scanning: Scanning IP Blocks | 🟡 Medium |
| 6 | Total External Auth Volume | Credential Access | T1110 | Brute Force | 🟠 High |
| 7 | RDP Auth Volume | Initial Access | T1021.001 | Remote Services: Remote Desktop Protocol | 🟠 High |
| 8 | Dominant Auth Outcome | Credential Access | T1110 | Brute Force | 🟠 High |
| 9 | Dominant Failure Reason | Credential Access | T1110.001 | Brute Force: Password Guessing | 🔴 Critical |
| 10 | Countries From Auth Activity | Credential Access | T1110.001 | Brute Force: Password Guessing | 🟡 Medium |
| 11 | Countries With Successful Auth | Initial Access | T1078 | Valid Accounts | 🔴 Critical |
| 12 | Successful Countries | Initial Access | T1078 | Valid Accounts | 🔴 Critical |
| 13 | Unexpected Country | Initial Access | T1078 | Valid Accounts | 🔴 Critical |
| 14 | Account Used | Initial Access | T1078 | Valid Accounts | 🔴 Critical |
| 15 | Uruguay Success Count | Initial Access | T1021.001 | Remote Services: Remote Desktop Protocol | 🔴 Critical |
| 16 | First RemoteIP From Uruguay | Initial Access | T1021.001 | Remote Services: Remote Desktop Protocol | 🟠 High |
| 17 | Second RemoteIP From Uruguay | Initial Access | T1021.001 | Remote Services: Remote Desktop Protocol | 🟠 High |
| 18 | First Notable Process | Discovery | T1083 | File and Directory Discovery | 🟠 High |
| 19 | Sensitive Text File | Collection | T1005 | Data from Local System | 🔴 Critical |
| 20 | First Executable Form | Defense Evasion | T1036.007 | Masquerading: Double File Extension | 🔴 Critical |
| 21 | Double-Extension Evasion | Defense Evasion | T1036.007 | Masquerading: Double File Extension | 🔴 Critical |
| 22 | File SHA256 | Collection | T1105 | Ingress Tool Transfer | 🟠 High |
| 23 | Final File Name | Defense Evasion | T1036 | Masquerading | 🔴 Critical |
| 24 | File Classification | Execution | T1059 | Command and Scripting Interpreter | 🔴 Critical |
| 25 | Why Did It Run? | Defense Evasion | T1562.001 | Impair Defenses: Disable or Modify Tools | 🔴 Critical |
| 26 | First Execution | Execution | T1204 | User Execution | 🔴 Critical |
| 27 | Batch File Wrapper | Execution | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | 🟠 High |
| 28 | C2 IP | Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | 🔴 Critical |
| 29 | C2 Geography | Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | 🟡 Medium |
| 30 | C2 Remote Port | Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | 🔴 Critical |
| 31 | Repurposed Baseline | Defense Evasion | T1036.005 | Masquerading: Match Legitimate Name or Location | 🟠 High |

---

## 🔍 Flag Analysis

---

<details>
<summary>🚩 <strong>Flag: Broad Scanning Indicators</strong> — <code>T1595.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Identify which local port shows the strongest indicator of broad automated scanning against the VM.

### 📌 Finding
Port 3389 (RDP) showed by far the highest external connection count — 194 connection events from public IPs over the investigation window.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Local Port** | `3389` |
| **Connection Count** | `194` |
| **Source** | `RemoteIPType == "Public"` |

### 💡 Why It Matters
Port 3389 (RDP) is one of the most aggressively scanned ports on the internet. A high external connection count on this port confirms the device is internet-exposed and being indexed by automated scanning infrastructure.

### 🔗 Attack Chain Position
Starting point — establishes the exposure surface before drilling into authentication activity.

### 🔧 KQL Query Used

```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where RemoteIPType == "Public"
| where DeviceName == "azwks-phtg-02"
| summarize ConnectionCount = count() by LocalPort
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`RemoteIPType == "Public"` and `ipv4_is_private()` are NOT equivalent. MDE's built-in `RemoteIPType` classification covers additional non-routable ranges beyond standard RFC1918 private ranges. Always prefer `RemoteIPType` over manual private IP filtering in MDE tables.

**MITRE Reference:** [T1595.001](https://attack.mitre.org/techniques/T1595/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Exposure Activity Volume</strong> — <code>T1595.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Count the total number of network events that targeted port 3389 during the investigation window.

### 📌 Finding
194 total connection events from public IPs targeted port 3389 on `azwks-phtg-02`.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Local Port** | `3389` |
| **Total Events** | `194` |

### 💡 Why It Matters
Quantifies the raw volume of exposure-related traffic — the baseline against which source diversity and outcome rates are measured.

### 🔧 KQL Query Used

```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where RemoteIPType == "Public"
| where DeviceName == "azwks-phtg-02"
| where LocalPort == 3389
| count
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
Using `ipv4_is_private()` instead of `RemoteIPType == "Public"` returns a different dataset, and summarizing by `ActionType` splits the count into rows instead of a single total. When a question asks for a single number, end with `count`.

**MITRE Reference:** [T1595.001](https://attack.mitre.org/techniques/T1595/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Source Diversity</strong> — <code>T1595.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Count how many unique public source IP addresses targeted port 3389 during the investigation window.

### 📌 Finding
173 unique public source IPs targeted port 3389 — strong evidence of broad automated scanning rather than targeted activity.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Local Port** | `3389` |
| **Unique Source IPs** | `173` |

### 💡 Why It Matters
173 distinct sources hitting one port on one device over two weeks confirms the host has been indexed by internet-wide scanning infrastructure.

### 🔧 KQL Query Used

```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where RemoteIPType == "Public"
| where DeviceName == "azwks-phtg-02"
| where LocalPort == 3389
| summarize dcount(RemoteIP)
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`count` gives total events, `dcount` gives unique values. When a question asks "how many unique," always use `dcount`.

**MITRE Reference:** [T1595.001](https://attack.mitre.org/techniques/T1595/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Connection Outcomes</strong> — <code>T1595.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Identify how many source IPs show both a connection attempt and an accepted connection against port 3389.

### 📌 Finding
57 source IPs produced more than one distinct connection outcome — meaning they received a TCP response confirming the port was open and listening.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Local Port** | `3389` |
| **IPs With Multiple Outcomes** | `57` |

### 💡 Why It Matters
Scanners that receive a response know the service is open and listening — a different (and more concerning) class of activity than raw, unanswered probes.

### 🔧 KQL Query Used

```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where DeviceName == "azwks-phtg-02"
| where LocalPort == 3389
| summarize ActionTypes = make_set(ActionType), ActionCount = dcount(ActionType) by RemoteIP
| where ActionCount > 1
| count
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`RemoteIPType == "Public"` is not always the right filter — it can exclude some `ConnectionAttempt` events depending on how MDE classifies the connection. When a query returns unexpected zeros, try dropping filters one at a time to isolate what's causing the gap.

**MITRE Reference:** [T1595.001](https://attack.mitre.org/techniques/T1595/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Countries With RDP Activity</strong> — <code>T1595.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Enrich the 57 source IPs from the previous flag with geographic data to find how many distinct countries were responsible for the RDP connection activity.

### 📌 Finding
The 57 source IPs span 11 distinct countries.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Distinct Countries (network-level scanning)** | `11` |

### 💡 Why It Matters
Confirms the scanning activity is globally distributed and automated — consistent with internet-wide RDP scanning rather than a single actor's reconnaissance.

### 🔧 KQL Query Used

```kql
let GeoTable =
    externaldata(network:string, geoname_id:long, continent_code:string,
                 continent_name:string, country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where DeviceName == "azwks-phtg-02"
| where LocalPort == 3389
| summarize ActionTypes = make_set(ActionType), ActionCount = dcount(ActionType) by RemoteIP
| where ActionCount > 1
| evaluate ipv4_lookup(GeoTable, RemoteIP, network)
| summarize dcount(country_name)
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
GeoIP enrichment in KQL uses an external CSV dataset loaded via `externaldata`. Prepend the `GeoTable` block, pipe your IP column through `ipv4_lookup`, and the country fields become available. This pattern is reusable across any flag needing geographic context.

**MITRE Reference:** [T1595.001](https://attack.mitre.org/techniques/T1595/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Total External Auth Volume</strong> — <code>T1110</code> — 🟠 High</summary>

### 🎯 Objective
Count how many externally sourced authentication events were recorded against the device during the investigation window.

### 📌 Finding
693 externally sourced authentication events were recorded.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **External Auth Events** | `693` |

### 💡 Why It Matters
Marks the transition from network-level scanning to authentication-level activity — a much higher-fidelity signal of intent.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where DeviceName == "azwks-phtg-02"
| where RemoteIPType == "Public"
| count
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
Network events and authentication events live in separate tables. `DeviceNetworkEvents` captures connection-level activity; `DeviceLogonEvents` captures authentication attempts. When a question shifts from "how many connections" to "how many auth events," switch tables.

**MITRE Reference:** [T1110](https://attack.mitre.org/techniques/T1110)

</details>

---

<details>
<summary>🚩 <strong>Flag: RDP Auth Volume</strong> — <code>T1021.001</code> — 🟠 High</summary>

### 🎯 Objective
Narrow the 693 external auth events down to those related to Remote Desktop.

### 📌 Finding
675 events were RDP-related (667 `Network` logon type for NLA pre-authentication + 8 `RemoteInteractive` for actual sessions).

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Network logons** | `667` |
| **RemoteInteractive logons** | `8` |
| **Unknown** | `13` |
| **Unlock** | `5` |
| **RDP-Related Total** | `675` |

### 💡 Why It Matters
RDP authentication is a two-phase process — `Network` for NLA pre-auth, `RemoteInteractive` for the actual session. Counting both gives the full picture of RDP-directed activity.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-23T23:59:59Z))
| where DeviceName == "azwks-phtg-02"
| where RemoteIPType == "Public"
| where LogonType in ("RemoteInteractive", "Network")
| count
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
In a real investigation, `RemoteInteractive` alone is the more precise filter for true RDP sessions, since `Network` also covers SMB, WinRM, and other protocols. Context matters when choosing how broad to cast the filter.

**MITRE Reference:** [T1021.001](https://attack.mitre.org/techniques/T1021/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Dominant Auth Outcome</strong> — <code>T1110</code> — 🟠 High</summary>

### 🎯 Objective
Determine which authentication outcome (ActionType) was most frequently recorded across RDP-related logon activity.

### 📌 Finding
`LogonFailed` was the dominant outcome by a wide margin.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Dominant ActionType** | `LogonFailed` |

### 💡 Why It Matters
The vast majority of RDP authentication attempts against an exposed service are failures — expected behavior for a brute-force or credential-stuffing pattern.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| summarize count() by ActionType
| order by count_ desc
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
When a question asks for an "ActionType value," it's asking for the string name of the field, not a count. Summarize by the field in question and sort descending — the top row is the dominant outcome. Drop the `RemoteIPType == "Public"` filter here — it isn't needed and may exclude relevant events.

**MITRE Reference:** [T1110](https://attack.mitre.org/techniques/T1110)

</details>

---

<details>
<summary>🚩 <strong>Flag: Dominant Failure Reason</strong> — <code>T1110.001</code> — 🔴 Critical</summary>

### 🎯 Objective
Drill into `LogonFailed` events to identify which failure reason was most frequently recorded.

### 📌 Finding
`InvalidUserNameOrPassword` accounted for 640 of the failures, vs 13 `UnauthorizedLogonType`.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **InvalidUserNameOrPassword** | `640` |
| **UnauthorizedLogonType** | `13` |
| **Dominant Failure Reason** | `InvalidUserNameOrPassword` |

### 💡 Why It Matters
640 vs 13 confirms this is credential stuffing or brute force activity — attackers actively cycling through username/password combinations — rather than a policy or configuration rejection.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where ActionType == "LogonFailed"
| summarize count() by FailureReason
| order by count_ desc
```

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceLogonEvents
AND LogonType in ("RemoteInteractive", "Network")
AND FailureReason == "InvalidUserNameOrPassword"
AND count() by RemoteIP > threshold (e.g. 20 in 1 hour)
THEN ALERT — HIGH (Brute Force)
```

**Hunting Tip:**
Same pattern as the previous flag — when asked for a field "value," summarize by that field and sort descending.

**MITRE Reference:** [T1110.001](https://attack.mitre.org/techniques/T1110/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Countries From Auth Activity</strong> — <code>T1110.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Identify how many distinct countries were responsible for RDP-related authentication attempts against the device.

### 📌 Finding
17 distinct countries were responsible for RDP-related authentication attempts — broader than the 11 countries seen in network-level scanning.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Distinct Countries (auth activity)** | `17` |

### 💡 Why It Matters
The authentication attack surface extended further than the scanning footprint suggested — sources that hadn't appeared in connection-level data showed up at the authentication layer.

### 🔧 KQL Query Used

```kql
let GeoTable =
    externaldata(network:string, geoname_id:long, continent_code:string,
                 continent_name:string, country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| summarize by RemoteIP
| evaluate ipv4_lookup(GeoTable, RemoteIP, network)
| summarize dcount(country_name)
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
Always deduplicate IPs with `summarize by RemoteIP` before the geo lookup to avoid inflating counts from repeated connections from the same source. The GeoIP pattern is reusable across any table containing an IP field — swap the source table and filters, keep the `GeoTable` block and `ipv4_lookup` pattern identical.

**MITRE Reference:** [T1110.001](https://attack.mitre.org/techniques/T1110/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Countries With Successful Auth</strong> — <code>T1078</code> — 🔴 Critical</summary>

### 🎯 Objective
Filter to only successful authentication events to identify how many countries actually got a foot in the door.

### 📌 Finding
Only 2 countries had successful RDP authentications — a dramatic narrowing from 17.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Countries With Successful Auth** | `2` |

### 💡 Why It Matters
A large number of source countries with failures is expected scanning noise; successful authentications from even a small number of foreign countries is a high-fidelity indicator of compromise.

### 🔧 KQL Query Used

```kql
let GeoTable =
    externaldata(network:string, geoname_id:long, continent_code:string,
                 continent_name:string, country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| summarize by RemoteIP
| evaluate ipv4_lookup(GeoTable, RemoteIP, network)
| summarize dcount(country_name)
```

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceLogonEvents
AND ActionType == "LogonSuccess"
AND LogonType in ("RemoteInteractive", "Network")
AND RemoteIPType == "Public"
AND country_name not in (approved_countries)
THEN ALERT — CRITICAL
```

**Hunting Tip:**
Layering filters progressively — from all auth events down to successes only — is a core triage technique.

**MITRE Reference:** [T1078](https://attack.mitre.org/techniques/T1078)

</details>

---

<details>
<summary>🚩 <strong>Flag: Successful Countries</strong> — <code>T1078</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify exactly which two countries had successful RDP authentication against the device.

### 📌 Finding
United States and Uruguay.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Countries** | `United States, Uruguay` |

### 💡 Why It Matters
The United States is expected for an organization operating solely in the US. Uruguay is not. Geographic context alone doesn't confirm malicious activity, but it focuses the next step: correlating which accounts were used and what followed.

### 🔧 KQL Query Used

```kql
let GeoTable =
    externaldata(network:string, geoname_id:long, continent_code:string,
                 continent_name:string, country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| summarize by RemoteIP
| evaluate ipv4_lookup(GeoTable, RemoteIP, network)
| distinct country_name
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
When a question asks for names instead of a count, swap `dcount()` for `distinct`.

**MITRE Reference:** [T1078](https://attack.mitre.org/techniques/T1078)

</details>

---

<details>
<summary>🚩 <strong>Flag: Unexpected Country</strong> — <code>T1078</code> — 🔴 Critical</summary>

### 🎯 Objective
Apply business context to the two countries identified to determine which is anomalous.

### 📌 Finding
Uruguay — PHTG operates exclusively in the United States with no international workforce, making any successful RDP authentication from outside the US an immediate high-fidelity indicator of unauthorized access.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Expected Country** | `United States` |
| **Unexpected Country** | `Uruguay` |

### 💡 Why It Matters
The same data point can be benign or malicious depending on what "normal" looks like for the organization. A successful RDP auth from the US might be legitimate admin activity; the same event from Uruguay is an anomaly demanding investigation.

### 🔧 KQL Query Used

No additional query needed — contextual analysis of the previous flag's results.

### 🛡️ Detection Recommendation

**Hunting Tip:**
Not every flag requires a new query. Business context is a critical layer in threat hunting — always layer organizational context (expected geographies, working hours, account roles) on top of raw telemetry.

**MITRE Reference:** [T1078](https://attack.mitre.org/techniques/T1078)

</details>

---

<details>
<summary>🚩 <strong>Flag: Account Used</strong> — <code>T1078</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify which account was used in the successful RDP authentication originating from Uruguay.

### 📌 Finding
`vmadminusername` — an administrative account.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Account** | `vmadminusername` |
| **Source IPs** | `173.244.55.131, 173.244.55.128` |

### 💡 Why It Matters
Admin-named accounts are commonly brute forced because attackers know they carry elevated privileges. This account must be treated as compromised and investigated for all subsequent activity.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| project TimeGenerated, AccountName, RemoteIP, LogonType, ActionType
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
Once you have a suspicious IP from geo enrichment, pivot back to the base table and filter directly on that IP — no need to re-run the full geo pipeline.

**MITRE Reference:** [T1078](https://attack.mitre.org/techniques/T1078)

</details>

---

<details>
<summary>🚩 <strong>Flag: Uruguay Success Count</strong> — <code>T1021.001</code> — 🔴 Critical</summary>

### 🎯 Objective
Count the total number of successful RDP authentication events originating from the Uruguay IPs.

### 📌 Finding
23 successful authentications from Uruguay across the investigation window — sustained, repeated access.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Account** | `vmadminusername` |
| **Successful Auths from Uruguay** | `23` |

### 💡 Why It Matters
23 successful authentications indicates sustained, repeated access rather than a one-off login — suggesting the attacker had reliable access and was likely conducting hands-on activity on the device.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| count
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
When you already have a `project` query returning the right rows, swapping to `count` is the fastest way to get a total — no restructuring needed.

**MITRE Reference:** [T1021.001](https://attack.mitre.org/techniques/T1021/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: First RemoteIP From Uruguay</strong> — <code>T1021.001</code> — 🟠 High</summary>

### 🎯 Objective
Determine which of the two Uruguay IPs was responsible for the first successful RDP authentication.

### 📌 Finding
`173.244.55.131` — first seen 12/12/2025 5:47 AM.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **First IP** | `173.244.55.131` |
| **First Seen** | `2025-12-12 05:47 UTC` |
| **Second IP (for comparison)** | `173.244.55.128 — first seen 2025-12-12 13:31 UTC` |

### 💡 Why It Matters
Establishes the initial access timestamp and entry point — the anchor for the rest of the timeline.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| project TimeGenerated, AccountName, RemoteIP, LogonType, ActionType
| order by TimeGenerated asc
| take 1
| project RemoteIP
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
When asking "what was first," always use `order by TimeGenerated asc` and `take 1` together. Sorting alone leaves room for misreading rows — `take 1` forces a single definitive result.

**MITRE Reference:** [T1021.001](https://attack.mitre.org/techniques/T1021/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Second RemoteIP From Uruguay</strong> — <code>T1021.001</code> — 🟠 High</summary>

### 🎯 Objective
Identify the second Uruguay IP by order of first appearance.

### 📌 Finding
`173.244.55.128` — first seen 12/12/2025 1:31 PM, confirming it as the second IP by elimination and timestamp.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Second IP** | `173.244.55.128` |
| **First Seen** | `2025-12-12 13:31 UTC` |

### 💡 Why It Matters
Confirms both IPs as part of the same operator's infrastructure and establishes the order of access for the timeline.

### 🔧 KQL Query Used

```kql
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonType in ("RemoteInteractive", "Network")
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| summarize FirstSeen = min(TimeGenerated) by RemoteIP
| order by FirstSeen asc
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`summarize min(TimeGenerated) by <entity>` is the cleanest way to compare first appearance across multiple entities — it collapses all events per entity down to a single earliest timestamp, removing row-level noise.

**MITRE Reference:** [T1021.001](https://attack.mitre.org/techniques/T1021/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: First Notable Process</strong> — <code>T1083</code> — 🟠 High</summary>

### 🎯 Objective
Identify the first process that indicates the attacker began interacting with the system purposefully.

### 📌 Finding
`notepad.exe`, opening `C:\Users\vmAdminUsername\Documents\PHTG\PHTG_ToDo_azwks-phtg-02.txt`, spawned by `explorer.exe` — the first human-initiated action after gaining desktop access.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **LogonId** | `671181` |
| **RemoteIP** | `173.244.55.128` |
| **Timestamp** | `2025-12-12 13:32 UTC` |
| **Process** | `notepad.exe` |
| **Initiating Process** | `explorer.exe` |
| **File Opened** | `C:\Users\vmAdminUsername\Documents\PHTG\PHTG_ToDo_azwks-phtg-02.txt` |

### 💡 Why It Matters
An attacker opening a to-do file immediately after RDP access suggests they were orienting themselves to the environment — a classic first action after initial access.

### 🔗 Attack Chain Position
First confirmed human interaction following the successful RDP session — bridges authentication evidence to process-level evidence.

### 🔧 KQL Query Used

```kql
// Step 1 - Find the first RemoteInteractive session
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| summarize FirstSeen = min(TimeGenerated), count() by RemoteIP, LogonId, LogonType
| order by FirstSeen asc

// Step 2 - Pivot into process telemetry using that LogonId
DeviceProcessEvents
| where TimeGenerated >= datetime(2025-12-12T13:32:05Z)
| where DeviceName == "azwks-phtg-02"
| where LogonId == 671181
| project TimeGenerated, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
The pivot from auth telemetry to process telemetry goes through `LogonId`, but only `RemoteInteractive` LogonIds represent actual desktop sessions where a human can run processes. Once in the process table, use the initiating process to separate noise from operator activity — `svchost.exe` spawning processes is Windows doing its job automatically; `explorer.exe` spawning processes means a human clicked something.

**MITRE Reference:** [T1083](https://attack.mitre.org/techniques/T1083)

</details>

---

<details>
<summary>🚩 <strong>Flag: Sensitive Text File</strong> — <code>T1005</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify which of the files opened during the attacker's RDP sessions contains internally security-relevant content.

### 📌 Finding
`notes_sarah.txt` — personal notes tied to a named internal staff member (Sarah Chen), whose name later appears in the payload staging chain.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Files Opened** | `Notes 12122025.txt, notes_sarah.txt, PHTG_ToDo_azwks-phtg-02.txt` |
| **Security-Relevant File** | `notes_sarah.txt` |

### 💡 Why It Matters
Personal notes from internal staff often contain credentials, access details, or security configurations that wouldn't appear in formal documentation — giving an attacker a significant operational advantage.

### 🔗 Attack Chain Position
Continues the reconnaissance phase begun with the to-do file — the attacker is mapping both the system and the people who use it.

### 🔧 KQL Query Used

```kql
// Step 1 - Get the 7 attacker RemoteInteractive LogonIds
DeviceLogonEvents
| where TimeGenerated between (datetime(2025-12-09T00:00:00Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where RemoteIPType == "Public"
| where ActionType == "LogonSuccess"
| where LogonType == "RemoteInteractive"
| where RemoteIP in ("173.244.55.131", "173.244.55.128")
| distinct LogonId

// Step 2 - Find all notepad activity under those sessions
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where LogonId in (671181, 1498761, 3135498, 3640289, 407787, 3293050, 40973360)
| where FileName == "notepad.exe"
| project TimeGenerated, ProcessCommandLine, InitiatingProcessCommandLine
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
When hunting for data accessed during an attacker session, filter to document-opening processes (`notepad.exe`, `wordpad.exe`, `msedge.exe`) and inspect the full `ProcessCommandLine` — it contains the file path and name of what was opened. Always derive LogonIds dynamically from the auth table rather than hardcoding them.

**MITRE Reference:** [T1005](https://attack.mitre.org/techniques/T1005)

</details>

---

<details>
<summary>🚩 <strong>Flag: First Executable Form</strong> — <code>T1036.007</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify the first FileRenamed event under the attacker's account that results in a Windows executable extension.

### 📌 Finding
`Sarah_Chen_Notes.exe.Txt` → `Sarah_Chen_Notes.exe` — the first rename to an executable form, beginning the payload staging chain.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Account** | `vmadminusername` |
| **PreviousFileName** | `Sarah_Chen_Notes.exe.Txt` |
| **FileName** | `Sarah_Chen_Notes.exe` |

### 💡 Why It Matters
Marks the beginning of payload weaponization — a file disguised as a text document is renamed into its true executable form.

### 🔗 Attack Chain Position
Transitions from reconnaissance (reading files) to active payload staging.

### 🔧 KQL Query Used

```kql
DeviceFileEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where InitiatingProcessAccountName == "vmadminusername"
| where ActionType == "FileRenamed"
| where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".bat" or FileName endswith ".ps1" or FileName endswith ".msi"
| project TimeGenerated, FileName, PreviousFileName, FolderPath, InitiatingProcessFileName
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceFileEvents
AND ActionType == "FileRenamed"
AND PreviousFileName matches regex ".*\.exe\..*"
AND FileName endswith ".exe"
THEN ALERT — CRITICAL (Double-Extension Rename)
```

**Hunting Tip:**
`DeviceFileEvents` does not have a `LogonId` column — when pivoting into file telemetry use `InitiatingProcessAccountName` as your session anchor instead. Using `endswith` for executable extensions efficiently cuts through browser and application temp file noise.

**MITRE Reference:** [T1036.007](https://attack.mitre.org/techniques/T1036/007)

</details>

---

<details>
<summary>🚩 <strong>Flag: Double-Extension Evasion</strong> — <code>T1036.007</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify the double-extension filename used before the final rename to a clean executable.

### 📌 Finding
`Sarah_Chen_Notes.exe.Txt` — the file arrived as an apparent `.Txt` file with `.exe` embedded earlier in the name, exploiting Windows' default behavior of hiding known file extensions.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Double-Extension Filename** | `Sarah_Chen_Notes.exe.Txt` |

### 💡 Why It Matters
This is a social engineering technique — a user sees what appears to be a text file but the true executable extension is embedded earlier in the name. Strong indicator of deliberate attacker tradecraft rather than accidental activity.

### 🔧 KQL Query Used

Same query as the previous flag — `PreviousFileName` was already projected.

### 🛡️ Detection Recommendation

**Hunting Tip:**
Always project both `FileName` and `PreviousFileName` when investigating `FileRenamed` events — the rename chain tells the full story of how a payload was staged and disguised.

**MITRE Reference:** [T1036.007](https://attack.mitre.org/techniques/T1036/007)

</details>

---

<details>
<summary>🚩 <strong>Flag: File SHA256</strong> — <code>T1105</code> — 🟠 High</summary>

### 🎯 Objective
Retrieve the SHA256 of the payload file at the moment of the first rename to executable form.

### 📌 Finding
SHA256: `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695`

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **FileName** | `Sarah_Chen_Notes.exe` |
| **SHA256** | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |

### 💡 Why It Matters
File hashes are the most reliable artifact in an investigation — unlike filenames, paths, or timestamps, they cannot be trivially changed. This hash becomes the permanent identifier for tracking the payload through every subsequent rename, execution, and detection event.

### 🔧 KQL Query Used

```kql
DeviceFileEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where InitiatingProcessAccountName == "vmadminusername"
| where ActionType == "FileRenamed"
| where FileName == "Sarah_Chen_Notes.exe"
| project TimeGenerated, FileName, PreviousFileName, SHA256, FolderPath
| order by TimeGenerated asc
| take 1
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
Always distinguish between `SHA256` (hash of the file being acted on) and `InitiatingProcessSHA256` (hash of the process performing the action) — they are completely different values. This hash can now be used to search for the same payload across other devices, submitted to threat intelligence platforms, or pivoted into `DeviceProcessEvents` to track every execution.

**MITRE Reference:** [T1105](https://attack.mitre.org/techniques/T1105)

</details>

---

<details>
<summary>🚩 <strong>Flag: Final File Name</strong> — <code>T1036</code> — 🔴 Critical</summary>

### 🎯 Objective
Using the SHA256 as a permanent identifier, track the payload forward through all rename events to find its final name.

### 📌 Finding
`PHTG.exe`, located in `C:\ProgramData\PHTG\HealthCloud\` — masquerading as part of the legitimate PHTG HealthCloud application.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **SHA256** | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| **Final FileName** | `PHTG.exe` |
| **Final Location** | `C:\ProgramData\PHTG\HealthCloud\` |

### 💡 Why It Matters
The payload ending up named `PHTG.exe` in an existing legitimate application directory is a classic masquerading technique — blending the malicious executable into a legitimate-looking application directory to avoid detection.

### 🔗 Attack Chain Position
Completes the staging chain — payload is now disguised and positioned for execution.

### 🔧 KQL Query Used

```kql
DeviceFileEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where InitiatingProcessAccountName == "vmadminusername"
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| project TimeGenerated, FileName, PreviousFileName, SHA256, FolderPath
| order by TimeGenerated desc
| take 1
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
SHA256 is the anchor for tracking a file through rename chains — filter on the hash rather than the filename since the whole point is that the filename keeps changing. Sort descending and take 1 to get the final state.

**MITRE Reference:** [T1036](https://attack.mitre.org/techniques/T1036)

</details>

---

<details>
<summary>🚩 <strong>Flag: File Classification</strong> — <code>T1059</code> — 🔴 Critical</summary>

### 🎯 Objective
Query MDE's antivirus detection telemetry to find how Microsoft Defender classified the payload file.

### 📌 Finding
`Trojan:Win32/Meterpreter.RPZ!MTB` — a Metasploit Meterpreter payload.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **SHA256** | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| **Classification** | `Trojan:Win32/Meterpreter.RPZ!MTB` |
| **Family** | `Meterpreter` |

### 💡 Why It Matters
Meterpreter is a Metasploit payload commonly used for post-exploitation — its presence confirms this is an active hands-on intrusion, not automated malware.

### 🔧 KQL Query Used

```kql
DeviceEvents
| where DeviceName == "azwks-phtg-02"
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| where ActionType == "AntivirusDetectionActionType"
| project TimeGenerated, AdditionalFields
| take 1
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`DeviceEvents` is the table for antivirus and endpoint protection telemetry in MDE. Filter to `AntivirusDetectionActionType` specifically — the SHA256 may appear under multiple ActionTypes (including `OtherAlertRelatedActivity`) which won't contain the classification data. Microsoft's malware naming convention is `Type:Platform/FamilyName.Variant!Suffix`.

**MITRE Reference:** [T1059](https://attack.mitre.org/techniques/T1059)

</details>

---

<details>
<summary>🚩 <strong>Flag: Why Did It Run?</strong> — <code>T1562.001</code> — 🔴 Critical</summary>

### 🎯 Objective
Determine why a payload that Defender quarantined three times was nonetheless able to execute.

### 📌 Finding
Windows Defender had been switched to **passive mode** — `"ReportSource":"Windows Defender Antivirus passive mode"` appeared in the `AdditionalFields` of every detection event. In passive mode Defender detects and logs threats but does not block or quarantine them.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **Quarantine Events** | `3 (between 14:11–14:17 on 12/12/2025)` |
| **ReportSource** | `Windows Defender Antivirus passive mode` |

### 💡 Why It Matters
Passive mode is a legitimate configuration used when a third-party AV is the primary protection, but it is also commonly abused by attackers who switch Defender's state via registry edits or PowerShell. Detections with passive mode in `ReportSource` mean Defender saw the threat but was deliberately neutered — a strong indicator of deliberate attacker defense evasion.

### 🔗 Attack Chain Position
The critical gap that allowed execution despite three prior quarantine events — directly enables the next flag (first execution).

### 🔧 KQL Query Used

No additional query needed — answer derived from the `AdditionalFields` already projected in the previous flag's query.

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceEvents
AND AdditionalFields contains "passive mode"
AND ActionType == "AntivirusDetectionActionType"
THEN ALERT — CRITICAL (Defender Passive Mode During Active Detection)
```

**Hunting Tip:**
Always read the full `AdditionalFields` JSON blob in `DeviceEvents` — it contains metadata beyond just the threat name. `ReportSource` reveals Defender's operating mode at the time of detection.

**MITRE Reference:** [T1562.001](https://attack.mitre.org/techniques/T1562/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: First Execution</strong> — <code>T1204</code> — 🔴 Critical</summary>

### 🎯 Objective
Find every execution of the payload (by SHA256) and identify which filename it ran under first.

### 📌 Finding
`Sarah_Chen_Notes.exe` — executed three times on 12/12 via `explorer.exe` (Phase 1, manual interactive execution).

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **SHA256** | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| **First Execution FileName** | `Sarah_Chen_Notes.exe` |
| **Date** | `2025-12-12` |
| **Initiating Process** | `explorer.exe` |
| **Execution Count (Phase 1)** | `3` |
| **Phase 2 FileName** | `PHTG.exe` (12/13, via cmd.exe) |

### 💡 Why It Matters
SHA256 is the most reliable way to track a file across renames — the hash is derived from the file's contents and stays identical as long as the binary is unchanged. Pivoting on SHA256 surfaces all executions regardless of filename.

### 🔗 Attack Chain Position
The payload runs for the first time — transition from staging to active compromise.

### 🔧 KQL Query Used

```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| project TimeGenerated, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
If an attacker modifies the binary (hash stomping), the hash changes and you'd need to pivot via process lineage, folder path, or timestamps instead. Always use multiple indicators together rather than relying on hash alone.

**MITRE Reference:** [T1204](https://attack.mitre.org/techniques/T1204)

</details>

---

<details>
<summary>🚩 <strong>Flag: Batch File Wrapper</strong> — <code>T1059.003</code> — 🟠 High</summary>

### 🎯 Objective
Identify the batch file that wrapped the Phase 2 execution of the payload.

### 📌 Finding
`C:\ProgramData\PHTG\HealthCloud\Launch.bat` — `cmd.exe` ran this batch file to launch `PHTG.exe` on 12/13.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **SHA256** | `224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695` |
| **Phase 2 FileName** | `PHTG.exe` |
| **Initiating Process** | `cmd.exe` |
| **Batch File** | `C:\ProgramData\PHTG\HealthCloud\Launch.bat` |

### 💡 Why It Matters
A batch file wrapping payload execution is a common persistence and automation technique — it allows the attacker to re-execute the payload consistently without manual interaction, and can be tied to scheduled tasks or other triggers. This batch file path matches `Launch.bat` seen in the rename chain, confirming it was part of the attacker's staged deployment.

### 🔗 Attack Chain Position
Bridges Phase 1 (manual execution) to Phase 2 (scripted, repeatable execution) — directly precedes the C2 connections.

### 🔧 KQL Query Used

```kql
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| project TimeGenerated, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceProcessEvents
AND FolderPath contains "ProgramData"
AND InitiatingProcessFileName == "cmd.exe"
AND InitiatingProcessCommandLine endswith ".bat"
AND FileName == known_payload_filename
THEN ALERT — HIGH (Batch-Wrapped Execution from Non-Standard ProgramData Path)
```

**Hunting Tip:**
Always project `InitiatingProcessCommandLine` alongside `InitiatingProcessFileName` — the filename alone tells you what process launched something, but the command line tells you exactly how it was invoked, including arguments, scripts, and batch file paths.

**MITRE Reference:** [T1059.003](https://attack.mitre.org/techniques/T1059/003)

</details>

---

<details>
<summary>🚩 <strong>Flag: C2 IP</strong> — <code>T1071.001</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify the external IP the compromised device called out to after payload execution.

### 📌 Finding
`173.244.55.130` — three connections from both payload filenames, on port 4444 (default Meterpreter listener port).

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Host** | `azwks-phtg-02` |
| **C2 IP** | `173.244.55.130` |
| **RemotePort** | `4444` |
| **Connection Count** | `3` |

### 💡 Why It Matters
Port 4444 is the default Meterpreter listener port — combined with the Meterpreter classification, this confirms active C2 communication. `173.244.55.130` is in the same `/28` subnet as the attacker's RDP IPs, confirming shared infrastructure across initial access and C2.

### 🔗 Attack Chain Position
The payload connects back to the attacker — confirmed active C2.

### 🔧 KQL Query Used

```kql
// Step 1 - Get payload ProcessIds
DeviceProcessEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where SHA256 == "224462ce5e3304e3fd0875eeabc829810a894911e3d4091d4e60e67a2687e695"
| project TimeGenerated, FileName, ProcessId
| order by TimeGenerated asc

// Step 2 - Pivot into network telemetry
DeviceNetworkEvents
| where TimeGenerated between (datetime(2025-12-12T13:32:05Z) .. datetime(2025-12-24T00:00:00Z))
| where DeviceName == "azwks-phtg-02"
| where InitiatingProcessId in (8836, 7784, 3580, 5416, 8900, 7680)
| where RemoteIPType == "Public"
| project TimeGenerated, RemoteIP, RemotePort, InitiatingProcessFileName
| order by TimeGenerated asc
```

### 🛡️ Detection Recommendation

**Alert Rule:**
```
IF DeviceNetworkEvents
AND RemotePort == 4444
AND RemoteIPType == "Public"
THEN ALERT — CRITICAL (Default Meterpreter Listener Port)
```

**Hunting Tip:**
The pivot from process to network telemetry goes through `ProcessId` — use `InitiatingProcessId` in `DeviceNetworkEvents` to find network connections made by a specific process.

**MITRE Reference:** [T1071.001](https://attack.mitre.org/techniques/T1071/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: C2 Geography</strong> — <code>T1071.001</code> — 🟡 Medium</summary>

### 🎯 Objective
Enrich the C2 IP with geographic data to identify where the attacker's C2 infrastructure is located.

### 📌 Finding
Uruguay, South America — the same country as the RDP access IPs, confirming a single operator with one infrastructure block.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **C2 IP** | `173.244.55.130` |
| **Country** | `Uruguay` |
| **Continent** | `South America` |
| **Subnet** | `173.244.55.128/28` (shared with RDP access IPs) |

### 💡 Why It Matters
Confirms the attacker used a single block of infrastructure for everything — initial RDP access (`.131` and `.128`) and C2 callbacks (`.130`). Three IPs, one subnet, one operator.

### 🔧 KQL Query Used

```kql
let GeoTable =
    externaldata(network:string, geoname_id:long, continent_code:string,
                 continent_name:string, country_iso_code:string, country_name:string)
    [@"https://raw.githubusercontent.com/datasets/geoip2-ipv4/main/data/geoip2-ipv4.csv"]
    with (format="csv");
print ip = "173.244.55.130"
| evaluate ipv4_lookup(GeoTable, ip, network)
| project country_name, continent_name
```

### 🛡️ Detection Recommendation

**Hunting Tip:**
`print` is a quick way to enrich a single known value without needing a full table query — create a one-row dataset inline and pipe it straight into `ipv4_lookup`.

**MITRE Reference:** [T1071.001](https://attack.mitre.org/techniques/T1071/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: C2 Remote Port</strong> — <code>T1071.001</code> — 🔴 Critical</summary>

### 🎯 Objective
Identify the port used by the payload for C2 communication.

### 📌 Finding
Port `4444` — the default Metasploit/Meterpreter listener port, consistent with the Defender classification.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **C2 IP** | `173.244.55.130` |
| **RemotePort** | `4444` |

### 💡 Why It Matters
Port 4444 is a well-known indicator of Meterpreter C2 traffic and should be on every threat hunter's radar. Defenders can use this to create detection rules for outbound connections on non-standard ports like 4444 as a high-fidelity signal for Meterpreter activity.

### 🔧 KQL Query Used

No additional query needed — `RemotePort` was already projected in the C2 IP flag's query.

### 🛡️ Detection Recommendation

**Hunting Tip:**
Always project `RemotePort` alongside `RemoteIP` in network queries — it frequently answers follow-on questions without an additional query.

**MITRE Reference:** [T1071.001](https://attack.mitre.org/techniques/T1071/001)

</details>

---

<details>
<summary>🚩 <strong>Flag: Repurposed Baseline</strong> — <code>T1036.005</code> — 🟠 High</summary>

### 🎯 Objective
Identify the legitimate internal service/application directory the attacker placed the final payload inside.

### 📌 Finding
`HealthCloud` — the attacker dropped their payload into the existing `C:\ProgramData\PHTG\HealthCloud\` directory belonging to the legitimate PHTG HealthCloud application, rather than creating new infrastructure.

### 🔍 Evidence

| Field | Value |
|-------|-------|
| **Final Payload Location** | `C:\ProgramData\PHTG\HealthCloud\PHTG.exe` |
| **Batch File** | `C:\ProgramData\PHTG\HealthCloud\Launch.bat` |
| **PowerShell Scripts** | `C:\ProgramData\PHTG\HealthCloud\Cache\` |
| **Related Legitimate Process** | `PHTGHealthCloudSvc.exe` |

### 💡 Why It Matters
Attackers commonly abuse legitimate application directories for payload staging — it reduces suspicion since the folder already exists and blends with normal software activity ("living off the land staging"). A payload in `C:\Windows\System32\` or a legitimate application directory is harder to spot than one in `C:\Temp\`.

### 🔗 Attack Chain Position
Ties together the staging, execution, and persistence phases — the entire post-exploitation chain operated inside this single directory.

### 🔧 KQL Query Used

No new query needed — answer derived from accumulated evidence across the "First Notable Process," "Final File Name," and "Batch File Wrapper" flags.

### 🛡️ Detection Recommendation

**Hunting Tip:**
When hunting, always note the full folder path of suspicious files. The presence of `PHTGHealthCloudSvc.exe` in earlier process enumeration was a subtle indicator that this was a real internal service being abused.

**MITRE Reference:** [T1036.005](https://attack.mitre.org/techniques/T1036/005)

</details>

---

## 🚨 Detection Gaps & Recommendations

### 🕳️ Observed Gaps

| Gap | Impact | Recommended Fix |
|-----|--------|----------------|
| RDP exposed directly to the internet | Critical — enabled both broad scanning and successful brute force | Place RDP behind a VPN or Azure Bastion; remove direct internet exposure |
| No account lockout / rate limiting on RDP authentication | Critical — 640 failed attempts preceded a successful compromise with no apparent throttling | Implement account lockout policies and/or fail2ban-style IP blocking after repeated failures |
| Administrative account named in a discoverable pattern (`vmadminusername`) | High — admin-named accounts are preferentially targeted by brute force tooling | Rename default/admin accounts; enforce MFA on all administrative accounts |
| No alerting on Defender mode changes (passive mode) | Critical — allowed a detected, quarantined payload to execute without further blocking | Alert on any Defender state change to passive mode, especially outside maintenance windows |
| No alerting on double-extension file renames | Critical — allowed payload disguise to go unnoticed | Alert on `FileRenamed` events where `PreviousFileName` contains an embedded executable extension before the final extension |
| No alerting on payload execution from `C:\ProgramData\` application directories | High — allowed the payload to execute disguised inside a legitimate app folder without scrutiny | Alert on new executable creation/execution inside `C:\ProgramData\<AppName>\` directories outside of known update/install windows |
| No egress filtering on non-standard outbound ports | Critical — allowed C2 traffic on port 4444 to leave the network unimpeded | Implement egress filtering; alert on outbound connections to non-standard high ports |

### ✅ Recommended Detection Rules

```
RULE 1 — RDP Brute Force Detection
IF DeviceLogonEvents
AND LogonType in ("RemoteInteractive", "Network")
AND FailureReason == "InvalidUserNameOrPassword"
AND count() by RemoteIP, AccountName > 20 within 1 hour
THEN ALERT HIGH

RULE 2 — Successful RDP Auth from Unexpected Geography
IF DeviceLogonEvents
AND ActionType == "LogonSuccess"
AND LogonType in ("RemoteInteractive", "Network")
AND RemoteIPType == "Public"
AND country_name (via GeoIP) not in (approved_countries)
THEN ALERT CRITICAL

RULE 3 — Defender Switched to Passive Mode
IF DeviceEvents
AND AdditionalFields contains "passive mode"
THEN ALERT CRITICAL

RULE 4 — Double-Extension Rename to Executable
IF DeviceFileEvents
AND ActionType == "FileRenamed"
AND PreviousFileName matches regex ".*\.(exe|dll|ps1|bat)\..*"
AND FileName endswith (".exe", ".dll", ".ps1", ".bat")
THEN ALERT CRITICAL

RULE 5 — New Executable in ProgramData Application Directory
IF DeviceFileEvents
AND ActionType in ("FileCreated", "FileRenamed")
AND FolderPath startswith "C:\ProgramData\"
AND FileName endswith ".exe"
AND InitiatingProcessAccountName != "SYSTEM"
THEN ALERT HIGH

RULE 6 — Outbound Connection to Known Meterpreter Port
IF DeviceNetworkEvents
AND RemotePort == 4444
AND RemoteIPType == "Public"
THEN ALERT CRITICAL

RULE 7 — Batch-Wrapped Execution of Quarantined File Hash
IF DeviceProcessEvents
AND InitiatingProcessFileName == "cmd.exe"
AND InitiatingProcessCommandLine endswith ".bat"
AND SHA256 in (previously_quarantined_hashes)
THEN ALERT CRITICAL
```

---

## 🛠️ Remediation & Containment Checklist

### 🔴 Immediate Actions (0–4 hours)

- [ ] Isolate `azwks-phtg-02` from the network — active Meterpreter session confirmed
- [ ] Reset `vmadminusername` credentials immediately
- [ ] Disable RDP direct internet exposure on `azwks-phtg-02`
- [ ] Block C2 IP `173.244.55.130` and the `173.244.55.128/28` subnet at firewall
- [ ] Preserve forensic image of `azwks-phtg-02` before any remediation
- [ ] Notify legal and compliance teams given confirmed administrative account compromise

### 🟠 Short Term (4–24 hours)

- [ ] Remove all attacker tools from `azwks-phtg-02`:
  - [ ] `C:\ProgramData\PHTG\HealthCloud\PHTG.exe`
  - [ ] `C:\ProgramData\PHTG\HealthCloud\Launch.bat`
  - [ ] `C:\ProgramData\PHTG\HealthCloud\Cache\_.ps1`
- [ ] Audit `C:\ProgramData\PHTG\HealthCloud\` for any additional dropped files
- [ ] Re-enable Windows Defender to active/normal mode and verify configuration
- [ ] Audit all activity performed under `vmadminusername` for the full investigation window
- [ ] Review `notes_sarah.txt` and assess whether it contained credentials or sensitive information that may now be compromised
- [ ] Review and restore any cleared/altered event logs from SIEM backup

### 🟡 Medium Term (1–7 days)

- [ ] Rebuild `azwks-phtg-02` from clean image given confirmed active C2 and disguised payload execution
- [ ] Audit all administrative accounts across the PHTG environment for similar naming patterns and enforce MFA
- [ ] Implement RDP access via VPN or Azure Bastion for all remaining internet-facing Windows hosts
- [ ] Deploy and tune detection rules identified in this report
- [ ] Review and harden firewall/NSG rules for `azwks-phtg-02` and similar hosts
- [ ] Conduct interview with Sarah Chen (or relevant staff) regarding the contents of `notes_sarah.txt`

### 🔵 Long Term (1–4 weeks)

- [ ] Implement account lockout / adaptive throttling policies for all remote authentication
- [ ] Deploy egress filtering blocking outbound connections to non-standard high ports (e.g. 4444)
- [ ] Conduct a full audit of `C:\ProgramData\` across the fleet for similarly disguised payloads
- [ ] Conduct purple team exercise simulating Meterpreter-based intrusion via RDP brute force
- [ ] Update incident response playbooks to include Defender mode-change detection as a primary indicator
- [ ] Brief CISO and board on findings — confirmed compromise of an administrative account on an internet-exposed asset

---

## 🧾 Final Assessment

### Risk Conclusion

This hunt confirmed an active, hands-on intrusion against an internet-exposed Windows workstation. The attacker compromised an administrative account via sustained RDP brute force, accessed internal documentation, staged a Meterpreter payload using double-extension evasion and directory masquerading, deliberately weakened Windows Defender, and established a confirmed C2 channel that was active at the time of this hunt. The use of a known framework (Meterpreter) on its default port indicates medium sophistication — the operator relied on a well-known toolset rather than custom malware, but demonstrated deliberate, methodical tradecraft at every stage of the intrusion.

The reuse of a single `/28` subnet for both initial access and C2 is a significant finding — it ties the entire intrusion to one identifiable infrastructure block, which should be a permanent blocklist entry and a high-priority watch indicator for any future activity from the same range.

Given the confirmed compromise of an administrative account and an active C2 session at the time of investigation, this represents a CRITICAL finding requiring immediate isolation and full credential rotation. The scope of what the attacker accessed or could have accessed via `vmadminusername` — including any lateral movement potential — requires further investigation beyond this hunt's scope.

### Evidence Quality Rating

| Evidence Type | Quality | Notes |
|--------------|---------|-------|
| Network telemetry | `🟢 High` | `DeviceNetworkEvents — complete scanning, RDP, and C2 connection data` |
| Authentication logs | `🟢 High` | `DeviceLogonEvents — complete logon success/failure data with LogonId pivots` |
| Process execution logs | `🟢 High` | `DeviceProcessEvents — complete execution chain tracked via SHA256` |
| File activity | `🟢 High` | `DeviceFileEvents — complete rename chain documented` |
| Antivirus/EDR detection | `🟢 High` | `DeviceEvents — Defender classification and passive-mode evidence captured` |

### Confidence Assessment

| Finding | Confidence |
|---------|-----------|
| Initial access vector (RDP brute force from Uruguay) | `🟢 High — confirmed by DeviceLogonEvents` |
| Compromised account (vmadminusername) | `🟢 High — confirmed by logon and process telemetry` |
| Payload identity and classification (Meterpreter) | `🟢 High — confirmed by SHA256 and Defender classification` |
| Defense evasion method (Defender passive mode) | `🟢 High — confirmed by AdditionalFields ReportSource` |
| C2 infrastructure (173.244.55.130:4444) | `🟢 High — confirmed by network telemetry and GeoIP` |
| Data accessed beyond observed documents | `🟡 Medium — only notepad.exe-opened files confirmed; full scope of vmadminusername activity not exhaustively reviewed` |
| Attacker identity | `🔴 Low — no handle, email, or persona observed` |

---

## 📎 Analyst Notes

- All evidence reproducible via KQL queries documented in each flag section
- The progressive narrowing technique — 173 IPs → 57 with responses → 11 countries → 17 auth countries → 2 successful countries → 1 unexpected country → 1 account — is the core methodology of this hunt and should be the template for future perimeter-to-intrusion hunts
- SHA256-based pivoting was the single most valuable technique in this hunt — it connected file staging, execution, AV detection, and C2 network activity into one coherent chain despite the file being renamed four times
- The Defender passive-mode finding is a notable detection gap — most playbooks focus on "Defender disabled" alerts and miss the more subtle "Defender passive" state change

### 📝 Lessons Learned

- **What worked well:** Starting at the perimeter (network telemetry) and progressively narrowing through authentication, process, file, AV, and network telemetry again (for C2) gave a complete end-to-end picture without ever needing to guess where to look next — each phase's output was the next phase's input.
- **What to do differently:** The initial delivery mechanism for `Sarah_Chen_Notes.exe.Txt` (how it first arrived on the host — email, download, etc.) was not captured within this investigation window and would be worth a follow-up hunt with an extended lookback period.
- **New detection rules revealed:** Defender passive-mode alerting, double-extension rename alerting, and outbound port 4444 alerting are all high-value additions to the detection rule set that were not previously covered.
- **Log sources that were sufficient:** MDE telemetry across all five tables used (DeviceNetworkEvents, DeviceLogonEvents, DeviceProcessEvents, DeviceFileEvents, DeviceEvents) provided complete coverage for this hunt with no apparent gaps in the data itself — the gap was in alerting/detection logic, not data collection.

---

*Report generated by: Michael Kirby | 2026-05 | PHTG — Threat Hunt (azwks-phtg-02)*
*Classification: `TLP:RED — CONFIDENTIAL` — Do not distribute without authorisation*

---

*A huge thank you to Josh Madakor for building The Cyber Range and to Steven Cruz — the Threat Hunt Engineer behind this challenge.*
