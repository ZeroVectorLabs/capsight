# Changelog

Notable changes to Capsight, newest first.

## 5.0.0 (2026-12-03)

**Statistics**
- A new **Statistics** tab: encrypted and internet share, packet sizes, DNS failures, TLS handshakes and unanswered connections, plus where the bytes went, IP versions and transports, a host-by-time heatmap, connection length and size, DNS record types and answers, TLS versions and ALPN, HTTP methods, responses and User-Agents.
- Two **spider (radar) charts**: detections per ATT&CK tactic (coloured by worst severity) and a traffic profile of seven percentages.
- **What the tactics mean here**: every tactic seen, explained in plain words with the techniques behind it.

**Info-stealers**
- Detects stealer check-ins (Lumma, Raccoon, Vidar, StealC, Amadey, TrickBot, AMOS-style), the DLLs Vidar and StealC download to decrypt browsers, uploads of stolen passwords, cookies and wallets (with the stolen file list), Agent Tesla and Snake Keylogger reports sent by email or FTP, RedLine's WCF channel, and drops to Telegram bots, Discord webhooks and file-sharing sites.
- One **Info-stealer infection** verdict per host, told tactic by tactic, with what to do; EtherHiding plus its C2 is now raised as a *likely* infection. The findings report adds the response steps.
- New samples in `samples/stealers/` (`npm run sample:stealers`).

**Live capture**
- **Live detections while recording**: the page pulls the growing capture from the helper (`/api/live`) and analyses it as it records; tactics light up as they are reached.
- **Demo stream**: replay the sample attack at 6× speed with live detections, no helper needed.
- Capsight Capture 2.1.0 can run **in the background** (`--daemon`, `--stop`) or **start with the computer** (`--install-service`, `--uninstall-service`, `--service-status`; systemd, launchd or Task Scheduler), and stops cleanly when the service manager ends it.
- **Offline install**: the helper download includes scapy and psutil wheels; the helper unpacks scapy next to itself if it is missing, or run `--install-deps`. No internet needed.

## 4.3.0 (2026-12-01)

- **Upload to VirusTotal** in Artifacts. Select a file and press the button: the dialog offers a hash lookup first (no upload needed if VirusTotal already knows the file), warns that uploads are public and permanent (more strongly for documents, data and images), then saves the file and opens VirusTotal's upload page in a new tab so you can drop it there. Executables and scripts are saved inside a .zip, which VirusTotal unpacks and scans. Capsight still sends nothing itself: VirusTotal's API needs a private key and does not accept requests from web pages.

## 4.2.0 (2026-12-01)

Three captures that came back with no detections at all now do:

- **HTTP floods**, such as HULK: a burst of GETs that each ask for a fresh random URL (`/?ABCD=EFG`) so no cache can absorb them, with rotating User-Agents and search-engine Referers from the tool's lists. Raised as **HULK HTTP flood** or **HTTP flood** (Impact, T1499.002), with the flooding host as the attacker.
- **XWorm RAT command channels:** messages framed as the length in ASCII digits, a zero byte, then that much AES data, on one long-lived connection. Raised as critical with the C2 by name and port; the infected host is marked compromised and the server as C2.
- **RAT heartbeats in general:** one connection held open to an outside host on an unusual port, with small client messages at a steady rhythm (AsyncRAT, njRAT, Remcos, Quasar and others).
- **Stealer tradecraft:**
  - **EtherHiding**: a call to a public blockchain RPC (drpc, Polygon, BNB Chain, Infura, Alchemy, TronGrid and others) followed by a new server. The server is raised as **Likely C2**.
  - **Public-IP lookups** (ipify, ipinfo, ip-api and others), rated higher when made by curl, wget, Python or PowerShell.
- A host that only fires off exploits (and is not shown spreading) is now labelled **Attacker** rather than worm-infected.
- New samples in `samples/malware/` from `tools/gen_malware_pcaps.py` (`npm run sample:malware`).

## 4.1.1 (2026-12-01)

- **Worms with no exploit in the capture.** A WannaCry-infected host that finds no vulnerable neighbour never sends the exploit, so 4.1.0 only reported a horizontal scan. Capsight now flags:
  - the **WannaCry kill-switch lookup** (critical), which WannaCry makes as soon as it starts;
  - **worm-like scanning of the internet**: a local host trying a worm port (SMB, RPC, MSSQL, Telnet, ADB or router-exploit ports) on dozens of random internet addresses across many unrelated networks;
  - and from those, **Worm spreading** for the host, critical when the kill switch or the Mirai fingerprint confirms it.
- New sample `samples/worms/wannacry_killswitch_scan.pcap`.

## 4.1.0 (2026-12-01)

- **Worm detection.** A capture of WannaCry spreading used to show no detections at all. Capsight now recognises the classic worm exploits on the wire and the spreading itself:
  - **EternalBlue and EternalRomance (MS17-010)**, as used by WannaCry and NotPetya: the SMBv1 exploit pattern, then the **DoublePulsar** backdoor, telling apart a backdoor that is present (reply Multiplex ID 81), one that loaded a payload (ID 82) and a target that refused it (probably patched).
  - **MS08-067** (Conficker), **MS03-026 DCOM RPC** (Blaster, Welchia) with the worm copy pulled over **TFTP**, **SQL Slammer** on UDP 1434, **Code Red** and **Nimda** requests to IIS, and **Mirai-style** Telnet infections and scanning (SYN sequence number equal to the target's address).
  - **Worm spreading:** a host that was exploited and then exploits or sweeps other hosts with the same weapon, or one host exploiting several, is reported as critical with who infected it, whom it attacked and the worm family. It is labelled **Worm-infected host** across the app and the report, the hosts it broke into **Compromised host**, and the Threats story traces the chain.
  - The findings report adds a containment step with the patch for each family.
  - EternalBlue sessions are no longer misreported as an SMB brute force.
- **New samples:** six synthetic worm captures in `samples/worms/`, from `tools/gen_worm_pcaps.py` (`npm run sample:worms`).

## 4.0.0 (2026-11-25)

- **AI involved? Malicious?** The AI notice and detections now answer these separately, with a confidence of Confirmed, Likely or Possible. Calling an AI service on its own is no longer an alarm: it is a low-severity "AI service used" note unless the same host is part of the attack, and regular model calls are rated by whether the host is attacking.

- **AI attack framework fingerprints:** traffic that names an AI attack framework (ARTEX and its forks, CyberStrikeAI, HexStrike-AI, LuaN1aoAgent, PentAGI, Agent Zero, RedAmon, Xalgorix, Pentest Swarm AI, PentestGPT) is raised as **AI attack framework**, and its sender is labelled **AI-driven attacker**. AI coding agents (Claude Code, Qwen Code, Codex CLI, Gemini CLI, Aider) count as a sign on hosts that are part of an attack, and out-of-band callback services (dnslog, oast, interact.sh, webhook.site) get their own detection. Checked against the 8 sample captures published with the ARTEX detection packs.

- **Wireshark display filters:** the filter bar now reads Wireshark's syntax: field names like `ip.addr`, `tcp.port`, `tcp.flags.syn`, `http.request.method`, `dns.qry.name` and `tls.handshake.extensions_server_name`; `== != > < >= <=` and `eq ne gt lt ge le`; `contains` and `matches`; byte slices like `tcp[13:1] == 02`; and `&& || !`, `and or not` with brackets. The bar turns green or red as you type, and Enter applies the filter. Capsight's short forms still work.
- **Right-click a packet** (long-press on a phone) for Wireshark's packet menu: Apply as filter and Prepare as filter in all six forms, conversation filters, colourise conversation, follow TCP/UDP/TLS/HTTP stream, mark, ignore, time reference, packet comment, copy (summary, CSV, value, filter, hex dump, hex stream, text, escaped) and export the packet's bytes or the packet as .pcapng.
- **Right-click a field** in the packet details to filter on it, copy it or export its bytes; double-click applies it as a filter. Fields without a named filter use a byte slice counted from their protocol's start.
- **Packet list:** new **Src port** and **Dst port** columns (filter on them with a right-click; on phones they sit beside each address), sortable columns, Wireshark's default colouring rules, time formats (since start, since previous, time of day, UTC, epoch) with time references, go to packet, find by text, hex or filter, next and previous marked packet or packet in the same conversation, and a status bar with displayed, marked and ignored counts.
- **Export** shown or marked packets as .pcapng with your comments, or the packet list as CSV or text.
- **Follow stream** shows one direction or both, as ASCII, a hex dump or raw hex, and can show, filter out or save the stream.
- **Buttons:** monochrome, solid main buttons and underlined secondary ones, replacing the cyan gradient pills.
- **Phones:** every screen reworked: a one-row header with icons, two-line packet rows with a long-press menu, the attack flow as a step list, a network map you can pan and pinch, and nothing pushing the page sideways.
- Filter help lists clickable examples and every packet-list shortcut.
- **AI-driven attack detection:** each attacker is scored on the signs AI agent frameworks such as ARTEX leave in traffic: reading the target's API map and then using it, replaying the same attack run, fixed-interval recheck loops, calls to AI model APIs, machine-speed even timing, agent HTTP clients and a machine-paced kill chain. The **AI-driven attack** detection lists every sign with its own "Show packets" button as evidence, and the attacker is labelled **AI-driven attacker** across the app and the report. Hosts that call model APIs during an attack get **AI agent at work on compromised host**.
- **AI notice:** an AI-driven attack is announced when the capture opens, with a notice at the top of Overview and Threats (attacker, signs, **See the evidence**), an **AI** marker on the Threats tab and an **AI** tag on every evidence packet.
- **Tool written with AI:** downloaded scripts and uploaded files are checked for the marks AI assistants leave (chat preambles, AI credits, code fences, emoji status lines, numbered steps, placeholders), and the matching lines are quoted as evidence.
- **New detections:** web shells (upload and commands), cloud credentials taken from the instance metadata service, Active Directory reconnaissance over LDAP, cleartext LDAP binds, and kerberoasting.
- The kill chain now includes Resource Development (TA0042), where ATT&CK places AI capabilities (T1588.007).
- **New sample:** `samples/artex_ai_attack.pcap`, a synthetic ARTEX-style AI-driven intrusion built from public reporting (API-map recon, web shell, replayed runs, a 48-second recheck loop, metadata-service credential theft, AD recon, kerberoasting, lateral movement, exfiltration), with its generator `tools/gen_artex_pcap.py`.

## 3.1.1 (2026-11-25)

- **Capture live traffic:** record from a network port on your computer and analyse it straight away. The **Capture live traffic** button on the start page, or **Capture** in the top bar, opens the Capture page inside Capsight. It connects to **Capsight Capture** (`capture/`), a small open-source helper for Mac, Windows and Linux that runs in the background, because browsers can't read network ports. The page shows what your computer can capture with a fix for anything missing, a drop-down list of network ports, an optional filter and stop condition, and live counters with a traffic graph, top protocols and busiest addresses. It follows the light and dark theme.
- **Saved captures:** every finished capture is kept in your browser (IndexedDB) on this computer, never uploaded, with open, download and delete, and **Delete all**. Captures are removed after 1, 7 or 30 days, or kept until you delete them. Turn on **Keep a copy on disk** to also keep `.pcap` files in `~/Captures`.
- The helper's API only answers Capsight's own site, on loopback, and the page explains how to update when an older helper is running. On a Mac it starts with `bash "Capsight Capture.command"` in Terminal, which avoids macOS's "could not verify" warning.
- **Shorter, clearer findings report:** it opens with the verdict, an "At a glance" list (attacker, compromised hosts, C2, malware hosts) and "What to do now" steps built from the capture, then the **attack flow diagram** and the **network map**, a single timeline of every detection, and only the indicators, passwords and files that need action. Benign IP and domain lists, the separate tactics table and the host inventory are gone. Both diagrams are drawn as vector graphics in the web page and PDF, and as images in Word and Markdown.

## 3.0.0 (2026-11-24)

- **New demo video:** a 65-second tour of Capsight 3.0.0 (`docs/media/capsight_demo.mp4`).
- The file name in the top bar no longer runs under the tabs on narrower windows.
- **Clear filter:** one button in the filter bar removes the filter text, every chip and the selected time window.
- **Findings report:** a Report button downloads a write-up of the capture as PDF, web page, Word (.docx) or Markdown, with the summary, every detection in ATT&CK order, hosts, indicators, recovered files and credentials. Passwords are masked unless you choose to include them.
- **Smoother tabs:** the active-tab highlight slides between tabs, and each view eases in when it opens.
- **Headline:** "Open a capture. See what really happened." replaces a line that promised an attack in every capture.
- **New name:** Deepacket is now Capsight, with a new logo. The site moved to https://zerovectorlabs.github.io/capsight/ and the offline file is now `dist/capsight.html`.
- **New look:** one theme on every page, black in dark mode and soft blue in light mode, with buttons in the logo's cyan-to-blue, blue-family charts and the DM Sans typeface.
- **New start page:** a clean page that opens with the logo, the app shown on a laptop and feature tiles with real screenshots. Click the laptop to open the sample attack.
- Exported files are now named `capsight_*` instead of `deepacket_*`.
- `tools/screenshots.py` retakes the README screenshots and the start-page images.

## 1.0.1

- Back button: returns from an open capture to the start page to open another one. The browser's Back and Forward buttons do the same.
- Security policy and private vulnerability reporting.
- Issue templates for bug reports, feature requests and detection requests, plus links to Discussions and security reporting on the New issue page.
- Contributing guide and pull request template.
- Dependabot updates for GitHub Actions.

## 1.0.0

First public release.

- Reads pcap, pcapng and gzip-wrapped captures in the browser, with no server and no network requests.
- Overview, capture strip, network map, packet list with filters, protocol tree, hex view and TCP stream reassembly.
- Threat detection mapped to MITRE ATT&CK, with a kill chain, an attack-flow diagram and a plain-language summary.
- Artifacts: carved files with hashes, cleartext credentials, indicators and a host inventory, exportable as one .zip.
- Built-in sample attack capture.
