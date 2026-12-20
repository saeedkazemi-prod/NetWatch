# NetWatch — Network Traffic Monitor for Windows

<p align="center">
  <img src="src/NetWatch/Resources/app_preview.png" width="128" alt="NetWatch icon">
</p>

<p align="center">
  <strong>See which applications connect where, how much data they transfer, and whether their destinations are known threats.</strong>
</p>

<p align="center">
  <a href="https://github.com/saeedkazemi-prod/NetWatch/actions/workflows/build.yml"><img src="https://github.com/saeedkazemi-prod/NetWatch/actions/workflows/build.yml/badge.svg" alt="Build status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue.svg" alt="GPL-3.0-only license"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/.NET-10.0-512BD4" alt=".NET 10">
</p>

![NetWatch dashboard showing the traffic overview with sample data](docs/images/dashboard.png)

<p align="center"><em>NetWatch traffic overview — sample data, no user traffic shown.</em></p>

## Screenshots

### By application

![NetWatch By application view with All applications selected and sample aggregate traffic](docs/images/by-application.png)

<p align="center"><em>All applications selected — representative sample data, no user traffic shown.</em></p>

### By destination

![NetWatch By destination view with All destinations selected and sample aggregate traffic](docs/images/by-destination.png)

<p align="center"><em>All destinations selected — representative sample data, no user traffic shown.</em></p>

NetWatch is an open-source, tray-resident Windows network monitor created by
[Saeed Kazemi](https://github.com/saeedkazemi-prod). It captures network activity through
ETW, keeps local history in SQLite, enriches remote destinations, checks reputation with
VirusTotal, and can create Windows Firewall block rules—all without installing a network
driver.

> [!IMPORTANT]
> NetWatch requires Administrator privileges for kernel-level ETW collection. Network
> history and settings stay on the local computer; optional IP enrichment and VirusTotal
> checks send destination indicators to their respective third-party services.

## Status icons

| Normal monitoring | Threat detected |
| --- | --- |
| ![NetWatch normal icon](src/NetWatch/Resources/app_preview.png) | ![NetWatch threat icon](src/NetWatch/Resources/app_alert_preview.png) |

## Developed with support from Zaraban Security

This open-source project is developed with the support of
[Zaraban Security (مهندسی پرداز امن ضربان)](https://zarabansec.com/), a cybersecurity
company focused on security consulting and auditing, SOC and Splunk architecture,
professional web and network penetration testing, secure network architecture, and
locally developed security solutions.

For enterprise security assessments, SOC/Splunk consulting, penetration testing, and
cybersecurity architecture services, visit **[zarabansec.com](https://zarabansec.com/)**.

> Zaraban Security is the project sponsor and security partner. Copyright in NetWatch is
> held by Saeed Kazemi unless otherwise noted.

## Highlights

A Windows tool to see **which application connected where** — domains / IPs / ports — and
**how much data** each transferred.

- Capture via **ETW** (Event Tracing for Windows) — **no driver install**, just needs Administrator.
- A **background collector** (tray-resident) that keeps recording and stores everything in **SQLite** (multi-day history).
- A **dashboard** with two views:
  - **By application**: apps sorted by most data transferred; select an app to see its destinations (domain / IP / port / protocol, with sent & received).
  - **By destination**: destinations sorted by most data; select one to see the apps that connected to it.
- **Date range** selector (Today / 7 days / 30 days / custom) reading from the SQLite history.
- **Traffic-over-time chart** above the detail table in both tabs: sent vs received bytes over time for the selected application (By application) or the selected destination (By destination). Buckets by minute for a single day, by hour for longer ranges.
- **Automatic country + owner**: every destination IP — including the IPs behind **domain** traffic — is resolved to its **country and owner** in the background over HTTPS via [ipwho.is](https://ipwho.is) (free, no key). This fills the Country/Owner columns and the Overview "by owner" / "by country" charts without spending any VirusTotal quota. Toggle it in Settings.
- **Exclusions**: hide internal/private IP ranges (built-in list, toggleable), add your own **CIDR ranges**, and register **domains** to hide.
- **VirusTotal checks** for domains and IPs—run a check manually or enable the rate-limited background checker. A free VirusTotal API key is required and stored only in your local settings.
- **Block with Windows Firewall** — right-click an application (block all its traffic) or an IP (block inbound + outbound) to create a Windows Firewall rule. A **Blocked…** window lists everything you blocked and lets you unblock it.

---

## Quick start

Download a release from the [Releases](https://github.com/saeedkazemi-prod/NetWatch/releases)
page when available, or build the application from source using the instructions below.

## Prerequisites

1. **Windows 10 or 11** (64-bit).
2. **.NET 10 SDK** — <https://dotnet.microsoft.com/download/dotnet/10.0>
   The project targets `net10.0-windows`.
3. **Administrator** rights to run (kernel-level ETW network tracing requires elevation).

> Building does not need admin; only **running** does.

---

## Build

```powershell
cd path\to\NetWatch
dotnet restore
dotnet build -c Release
```

Output:

```
src\NetWatch\bin\Release\net10.0-windows\NetWatch.exe
```

Or open `NetWatch.sln` in Visual Studio 2022 (17.8+ with the .NET 10 SDK) and build.

### Single self-contained exe (optional)

```powershell
dotnet publish src\NetWatch\NetWatch.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

Output in `src\NetWatch\bin\Release\net10.0-windows\win-x64\publish\NetWatch.exe`.

---

## Run

Right-click `NetWatch.exe` → **Run as administrator** (the manifest also raises the UAC prompt automatically).

- A **tray icon** appears near the clock and collection starts immediately.
- Double-click the tray icon to open the dashboard.
- Closing the dashboard window does **not** quit the app — it hides to the tray and keeps collecting.
- To quit completely: right-click the tray icon → **Exit**.

### Start with Windows (auto-start, elevated, no UAC)

Right-click the tray icon → tick **Start with Windows**. This creates a **Task Scheduler** task named `NetWatch` that runs at your logon **with highest privileges**, so NetWatch starts elevated and keeps collecting — without a UAC prompt each time. Unticking it deletes the task. If NetWatch.exe is not in `Program Files`, you get a security warning first: an elevated logon task pointing at a user-writable folder could be abused by malware replacing the EXE, so prefer installing to `C:\Program Files\NetWatch`. (You can see it in Task Scheduler, or manage it with `schtasks /Query /TN NetWatch`.)

> Why a scheduled task and not a Windows Service? A true service runs in Session 0 and cannot show desktop notifications to the logged-in user. Since NetWatch needs to pop the daily green/red toast, it runs as an elevated user-session app that auto-starts at logon — which gives the same "always on after you sign in" behavior while keeping notifications working.

## Continuous VirusTotal scanning + notifications

NetWatch checks your destinations against VirusTotal automatically, throughout the day, within the free-tier limits (4/min, 500/day):

- It runs **about one check every 3 minutes** (capped at 480/day), always taking the **busiest un-checked destination of the last 24 hours** first — each is a **domain** (when known) or an **IP**. Over the day it works through the whole set. Enable/disable it in **Settings** ("Automatically check destinations with VirusTotal").
- A destination that comes back clean is added to the **whitelist** and skipped afterwards, so the scanner keeps moving to the next un-checked one. A destination it already checked is not re-checked for 24h.
- **Persistent threat marker:** if any destination is flagged malicious/suspicious, the **tray icon turns red** and a **red banner** appears at the top of the dashboard, and both **stay until you dismiss them** (Dismiss on the banner, or "Clear threat alert" in the tray menu). The marker survives restarts. Clean results are silent.
- **Identify which app + jump to the report:** the banner names the flagged destination and the **application(s)** that connected to it, and offers two links — **Show in Destinations** (opens the *By destination* tab filtered to that IP/domain) and **Open in VirusTotal** (opens that destination's report page in your browser). Clicking the threat toast opens the dashboard. This applies to both the automatic scanner and a **manual** check (below).
- The **whitelist** stores, per destination, its **country, owner (for IPs), sent & received volume at the time it was checked, and how many apps used it** — view/remove from **Whitelist…** (removing one has it re-checked). Domain "owner" is left blank on purpose (a registrar name is misleading).
- Use **Run VirusTotal check now** in the tray menu to check the next destination immediately. Requires a VirusTotal API key in Settings and "Allow online lookups" enabled.

## Malicious list (history + verdicts)

Open **Malicious list…** from the toolbar or the tray menu (or the link in the threat banner) to see the **history of every destination VirusTotal flagged** — with the date, type (IP/domain), the **application(s)** that connected, the detection count, and your verdict. For a selected row you can:

- **Open in VirusTotal** — its report page in your browser (double-clicking a row does the same).
- **Show in Destinations** — jump to the *By destination* tab filtered to that destination.
- **Mark not malicious** — records it as a false positive; **it won't raise the alarm again** (and if it's the destination currently alarming, the red marker clears). It's still shown here.
- **Mark malicious** — restores the "malicious" verdict so it can alarm again.
- **Remove** — delete the entry from the history.

The same list captures items whether they were found by the automatic scanner or by a manual check.

## Overview tab (pie charts)

The **Overview** tab shows four pie charts for the selected time window: traffic **by destination**, **by application**, **by owner** (IP org), and **by country**. They update with the range you pick.

## Time range + search

- The From/To selectors include a **time** (HH:mm) as well as a date. By default the window **end follows the live clock** (updates to "now" on every refresh); it stops following as soon as you edit a From/To field. Changing the **From date** sets the times to a full day (00:00 → 23:59). Quick ranges: **Today / 7 days / 30 days**, or type a number in **Last [N] days ▸** to see the last N days up to now.
- Each list tab has a search box above its left list: **By application** filters by name/path; **By destination** filters by domain/IP. Clearing it restores the full list (with the "All" row).

---

## Settings (exclusions & lookups)

Open **Settings…** from the toolbar or the tray menu:

- **Exclude private / internal IP ranges** — hides RFC1918 (`10/8`, `172.16/12`, `192.168/16`), loopback, link-local (`169.254/16`), and CGNAT (`100.64/10`). On by default.
- **Excluded IP ranges (CIDR)** — add your own, e.g. `203.0.113.0/24` or `2001:db8::/32`.
- **Excluded domains** — suffix match: `example.com` also hides `cdn.example.com`.
- **Allow online lookups** — master switch for the on-demand VirusTotal checks.
- **VirusTotal API key** — paste your free key here (virustotal.com → sign in → your profile → **API key**). Without it, checks are disabled.
- **Automatically look up country + owner for destination IPs** — background enrichment over HTTPS via ipwho.is (free, no key). On by default. When on, the Country/Owner columns and the owner/country pie charts fill in for all destinations (IPs *and* domains). Lookups are one IP at a time and deliberately paced, so it's independent of your VirusTotal quota.

How exclusions apply:

- **IP ranges** are applied at **collection time** — excluded addresses are never written to the database. Changing ranges affects **new** data (existing rows stay until the history rolls off / you clear the DB).
- **Domain exclusions** are applied at **display time** across every view, so they take effect immediately and retroactively.

### Add a VirusTotal API key

1. Sign in to [VirusTotal](https://www.virustotal.com/) or create an account.
2. Open your VirusTotal profile menu, choose **API key**, and copy your personal API key.
3. In NetWatch, open **Settings…** from the toolbar or tray menu.
4. Enable **Allow online lookups**, paste the key into **VirusTotal API key**, and save the settings.
5. To verify the setup, open **By destination**, select a destination from the list, and click **Check with VirusTotal**. You can also choose **Run VirusTotal check now** from the tray menu.

> [!CAUTION]
> Treat the API key like a password: never publish it, include it in screenshots, commit it to Git, or share it in an issue. NetWatch stores the key only in your local `%LOCALAPPDATA%\NetWatch\settings.json`, encrypted with Windows DPAPI (bound to your Windows user); keys saved by older versions are migrated automatically. VirusTotal free-tier quotas and usage terms apply; automatic checking is deliberately rate-limited to stay within the documented public API limits.

## VirusTotal check (malicious? owner? details)

First set your **VirusTotal API key** in Settings. Then, in **By application** (right pane) or **By destination** (left pane), select a row and click **Check with VirusTotal** — or right-click a row for **Check domain with VirusTotal** / **Check IP with VirusTotal**.

The popup shows:

- **Verdict** — Malicious / Suspicious / Clean (red / orange / green).
- **Detections** — how many engines flagged it, e.g. `3 malicious, 1 suspicious (of 90 engines)`.
- **Owner** — AS owner (for IPs) or registrar (for domains).
- **Country** (for IPs) and the community **reputation** score.
- A clickable **link to the full VirusTotal report**.

Results are cached (and for IPs the owner/country fill into the grid columns). The background checker is paced to stay within the documented free-tier limits; actual VirusTotal quotas may vary by account and can change over time.

If a manual check comes back **malicious/suspicious**, it also raises the same persistent alarm and adds the destination to the **Malicious list** (unless you've already marked that destination as not malicious).

---

## Blocking (Windows Firewall)

Right-click a row and choose a block action — NetWatch creates a Windows Firewall rule (inbound + outbound):

- **Block this application** (on the apps list, or the apps-per-destination list) blocks that executable's traffic entirely, by its `.exe` path.
- **Block this IP** (on any destinations list) blocks all traffic to/from that IP address.

Open **Blocked…** in the toolbar to see every rule NetWatch created and **Unblock** any of them. Rules are named `NetWatch_app_…` / `NetWatch_ip_…`, so you can also see them in `wf.msc`. Blocking requires the app to run as Administrator (it already does). Note: Windows Firewall can't block by domain name — to block a domain, look up its IPs (VirusTotal/other) and block those, or add the exclusion in Settings to hide it from the views.

## Where data is stored

```
%LOCALAPPDATA%\NetWatch\netwatch.db        (SQLite: connections + ip_info)
%LOCALAPPDATA%\NetWatch\settings.json      (your settings)
```

The `connections` table holds: day, process name & path, protocol, remote IP & port, domain, bytes sent/received, first/last seen. The `ip_info` table caches geo + WHOIS per IP.

---

## How it works (technical)

- **Byte counts**: from the kernel `NetworkTCPIP` ETW provider (TCP/UDP send & receive events with process id, remote IP/port, and transfer size), aggregated and flushed to SQLite every 5 seconds.
- **IP → domain**: from the `Microsoft-Windows-DNS-Client` provider (DNS queries). For IPs never seen in a DNS query, a best-effort reverse-DNS (PTR) lookup fills in a name.
- **Process mapping**: process id → image path via `QueryFullProcessImageName` (cached).
- **Threat checks**: manual and optional rate-limited background checks use the VirusTotal v3 API.
- Loopback (`127.0.0.1`, `::1`) is ignored by default; enable **Include loopback / local-machine traffic** in Settings to record it. Loopback is never sent to geo or VirusTotal lookups.

---

## Troubleshooting

- **"Failed to start traffic collection"** — run as Administrator.
- **"session already exists" / no data** — a leftover ETW session from a previous crash. In an elevated PowerShell:
  ```powershell
  logman stop NetWatch-Session -ets
  ```
  then start the app again.
- **Process column shows "System" or "PID …"** — some protected Windows processes don't expose their image path; this is expected.
- **Domains empty** — give it a moment; the DNS mapping and reverse-DNS fill in over time. Some destinations have no PTR record and stay as bare IPs (use the WHOIS lookup for those).
- **Country/Owner empty** — they fill in automatically in the background (ipwho.is over HTTPS), one IP every few seconds; give it a moment after new traffic appears. Make sure "Automatically look up country + owner…" is enabled in Settings. A running VirusTotal check on an IP also fills them. Note: the free geo service has usage limits — if your network blocks outbound HTTPS to `ipwho.is`, these stay empty (an offline MaxMind GeoLite2 database is an alternative if you need unlimited/commercial use).

---

## Project structure

```
NetWatch.sln
src/NetWatch/
  NetWatch.csproj
  app.manifest                     admin elevation + Win10/11 compatibility
  App.xaml(.cs)                    startup, tray icon, window management
  MainWindow.xaml(.cs)             dashboard (By application / By destination)
  SettingsWindow.xaml(.cs)         exclusions & lookup settings
  LookupResultWindow.cs            VirusTotal result popup (code-only)
  MaliciousWindow.cs               malicious-destination history + verdicts (code-only)
  WhitelistWindow.cs               VirusTotal whitelist (code-only)
  Settings.cs                      settings model + JSON store
  Autostart.cs                     Task Scheduler auto-start (elevated, at logon)
  Converters/BytesToHumanConverter.cs
  Collector/
    EtwCollector.cs                ETW session, aggregation, flush, IP exclusion
    ExclusionFilter.cs             private-range toggle + CIDR matching + domain match
    ProcessResolver.cs             PID → image path
    DnsCache.cs                    IP → domain
    NetUtil.cs                     address classification
  Enrich/
    VirusTotalService.cs           on-demand VirusTotal (v3) check for a domain or IP
    GeoEnricher.cs                 background country+owner lookup for all IPs (ipwho.is, HTTPS)
  Data/Database.cs                 SQLite schema, upserts, dashboard queries
  Models/                          data models
```

---

## Limitations / ideas

- ETW gives accurate byte counts but not decrypted TLS content (as expected); domains come from DNS/PTR and the on-demand WHOIS.
- The collector core (`EtwCollector` + `Database`) is kept separate so it can later be hosted in a real **Windows Service** to run independent of login.
- Nice future additions: live usage graph over time, alerts for new/unknown destinations, and CSV export.

---

## Privacy and third-party services

- Captured connection history is stored locally in `%LOCALAPPDATA%\NetWatch`.
- VirusTotal requests occur only when online lookups are enabled and an API key is configured.
- Automatic country/owner enrichment uses `ipwho.is` over HTTPS when enabled.
- Review the applicable third-party terms before using those services, especially in a commercial environment.

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull
request. Please do not disclose security vulnerabilities in public issues; follow the
private reporting instructions in [SECURITY.md](SECURITY.md).

## Author

Created and maintained by **[Saeed Kazemi](https://github.com/saeedkazemi-prod)**.

## License

Copyright © 2026 Saeed Kazemi.

NetWatch is free software licensed under the **GNU General Public License v3.0 only**
(`GPL-3.0-only`). You may use, study, modify, and redistribute it under the conditions of
that license. Distributed versions and derivative works must provide corresponding source
code under GPL v3. See [LICENSE](LICENSE) for the full license notice.
