# FortiTatake v0.19 — Builder spec: DEM troubleshooting walkthrough, stage-by-stage PS projects, two SecOps engagements

> For: the builder agent working in `jose00735/Fortitatake` (main at `68edf76`, v0.18.0).
> Written: 16 Dec 2026. Owner: José Acosta Hernández.
> Read first: `docs/STATUS.md`, `docs/CONTENT-SPEC.md`, `content/labs/_templates.yaml`, `web/js/labs/view.js`, `web/js/labs/siemgui.js`, `web/js/labs/edrgui.js`.
>
> Markers used in this file:
> - **[GUESS]** the repo or the request is unclear and this spec picked the most likely reading. Confirm with José if it matters.
> - **[VERIFY]** a vendor UI label or behaviour that comes from public docs and must be checked against the current product before shipping.

---

## 0. What José asked, and how this spec reads it

José's words: *"create a step by step DEM tshoot at each level ISP and pop, just a guide through, recreated in HTML/CSS for each step, from the FortiClient window open in a desktop env to the very rule verification, to make it more graphical. Let's make the design of PS projects more hands-on, like if I were writing each stage of the project. Create two SecOps scenarios for that."*

| Workstream | Reading |
|---|---|
| **A. DEM walkthrough** | A new, mostly visual **guide** (not a graded CLI lab): a sequence of HTML/CSS screens that recreate what the engineer sees, from a Windows desktop with FortiClient open, through the FortiSASE portal and Digital Experience Monitoring (DEM), down to verifying the exact firewall rule that matched. It branches at the trace result into an **ISP-level** path and a **PoP-level** path, and both end at **rule verification**. Light interaction (click the right control, answer a multiple-choice "what do you conclude"), no free CLI except a small, scripted Windows terminal and FortiGate CLI. |
| **B. Hands-on PS projects** | Today a `kind: project` lab is a SOW brief plus CLI parts. Change the design so the learner **writes every stage of the engagement** (handoff notes, kickoff, discovery, HLD, LLD, MOP, ATP, as-built, handover), and the existing CLI parts become the *Build* stage inside it. Each stage has a template, structural checks, cross-checks against the lab's real config, a self-score rubric and a model deliverable. |
| **C. Two SecOps scenarios** | Two new SecOps **engagements** built on the new stage model from B, so the learner runs a security project end to end and writes each stage. **[GUESS]** "for that" means "two SecOps scenarios that use the new stage-by-stage PS design", not two more standalone attack sequences. |

Out of scope: reworking existing labs other than the one retrofit named in §B.7, new Fortinet products beyond FortiSASE screens, Android-specific layouts beyond the phone-width rules in §4.

---

## 1. What the repo already gives you (so you reuse, not rebuild)

| Need | Already in the repo | Path |
|---|---|---|
| Lab packs, parts, hints, reveal, exam mode, XP | Lab YAML → `labs.json` | `content/labs/*.yaml`, `tools/build_labs.py`, `tools/test_labs.mjs` |
| Graders, incl. text/multiple-choice `answer:` checks | `runChecks`, `answerCheck` | `web/js/labs/grader.js` |
| Windows lab PC shell: `ipconfig`, `ping`, `tracert`, `pathping`, `nslookup`, `tnc`, `forticlient connect/status` | Emulated Windows CLI | `web/js/labs/diag.js`, `web/js/labs/vpn.js` (`Lab.prototype.forticlient`) |
| FortiOS CLI: `diagnose debug flow`, `diagnose sys session list`, `get router info routing-table`, `diagnose firewall proute list`, `diagnose firewall iprope lookup` (in `diag.js`) | Emulated FortiOS 8.0.2 | `web/js/labs/fgt.js`, `sim.js`, `routediag.js` |
| ISP link quality (latency, jitter, loss) on lab routers | `quality:` on devices | `content/labs/_templates.yaml` (sdwan templates) |
| Remote worker at home behind a home ISP | `andes-vpn` template: `ISP-HOME`, `LAPTOP` (LAPTOP-JGOMEZ) | `content/labs/_templates.yaml` |
| Web-console pattern docked in the lab pane (tabs, Maximize, Terminal toggle, actions mapped to CLI commands so they're recorded and graded) | FortiSIEM and FortiEDR consoles | `web/js/labs/siemgui.js`, `edrgui.js`, `view.js` (`showGui`, `guiDev`) |
| Container-query layout for narrow panes | `.edr-gui` rules | `web/app.css` (~line 581+) |
| Skins as design tokens | `[data-skin="fabric"]`, `[data-skin="hellforge"]` | `web/app.css` lines 9–60 |
| DEM content (reading, cards, one quiz with a hop table) | M14.03 unit u2 | `content/17-M14.03-fortisase-operations.yaml` |
| PS lifecycle and documents (HLD, LLD, MOP, ATP, as-built) | M11.01 units | `content/50-M11.01-ps-delivery.yaml` |
| SecOps engines: SIEM rules/incidents, EDR telemetry, FAZ, threat packs (incl. TP-2025-53770 ToolShell, TP-2025-64446 FortiWeb), attack sequences | v0.9–v0.17 | `web/js/labs/soc.js`, `siemgui.js`, `edrlive.js`, `ips.js`, `seq.js`, `content/sequences/` |

Existing SecOps labs to **not** duplicate: S5.01–S5.05, A2.02, K6.01 (spray → Kerberoast → DCSync + CFO phishing), K6.02 (detection sprint), K6.03 (red-team week: S2 Log4Shell, S3 VPN ransomware, S4 SSH miner), R.01 Range.

Standing conventions to keep:
- Public repo: **no Fortinet logos, screenshots, icons or copied doc text.** Menu labels and field names are facts and may be reproduced; the visual design is FortiTatake's own (same rule as the SIEM/EDR consoles: "follows the product's screens and workflow in FortiTatake's own style").
- Release: Windows as `fortitatake-vX.Y.Z-windows-setup.zip` via `tools/build_windows.sh`; Android APK via `tools/build_android.sh`; update `docs/STATUS.md` with a "What v0.19.0 adds" section; `tools/build_content.py`, `tools/build_labs.py` and `tools/test_labs.mjs` must pass.
- Vanilla JS, ES modules, no build step, no new dependencies.

---

## 2. Delivery plan (order of work)

| # | Deliverable | Depends on | Done when |
|---|---|---|---|
| 1 | Guide engine: `kind: guide` packs, step runner, screen components, hotspot + choice grading, progress save | — | A two-step dummy guide runs in Labs, both skins, 1300 px and 390 px |
| 2 | Screen kit: Windows desktop, FortiClient window, Windows terminal, FortiSASE portal frame, DEM views, log viewer, policy views, FortiGate CLI pane | 1 | Each component renders from YAML state alone (no hard-coded scenario data) |
| 3 | Guide **DEM-01** (shared trunk + ISP path + PoP path + rule verification) | 1, 2 | Every step reachable; both branches end in §A.6; `test_labs.mjs` walks both paths |
| 4 | Stage engine for PS projects: `stages:` schema, document editor with templates, `doc:` check type, rubric + model reveal, project binder export | — | F1.01 retrofit (§B.7) playable end to end |
| 5 | SecOps engagement **SX.01** (remote-workforce SOC onboarding + AiTM incident) | 3 (reuses DEM screens), 4 | Plays end to end, all checks pass with reference solution and fail at start |
| 6 | SecOps engagement **SX.02** (edge KEV compromise response) | 4 | Same |
| 7 | Content cross-links, STATUS.md, release | all | Release scripts green; STATUS updated |

Version: **v0.19.0**. If it's too big for one release, ship 1–3 as v0.19.0 and 4–6 as v0.20.0.

---

## A. DEM troubleshooting walkthrough (guide DEM-01)

### A.1 Story

**Andes Logistics** (existing customer in the labs) moved its remote users from SSL VPN to **FortiSASE** (agent-based, IPsec tunnel). Ticket **#5120**: *"Teams calls and SAP Fiori are choppy and slow since Monday."* Reported by **Juliana Gómez** (reuse `LAPTOP-JGOMEZ`), working from home in Medellín on **Movistar Hogar** (`ISP-HOME`). FortiSASE PoP: **Bogotá** (primary) **[GUESS: PoP names are invented for the lab; FortiSASE PoP locations are real places but this list must not claim to be Fortinet's]**. Private app SAP Fiori is reached through an **SPA hub** (the existing `FGT-BOG`).

The guide has one trunk and two branches, chosen at random per run (or picked by the learner from the guide's start screen: "Case A / Case B"):

- **Case A — ISP level:** loss starts at the home ISP's hop, before the PoP. Fix lies with the ISP; mitigation is an application-based split tunnel for Teams media. Then rule verification proves the SAP complaint is a *separate* policy issue (see A.6).
- **Case B — PoP level:** first mile is clean; latency/loss appears at the PoP-to-SaaS leg and on the SaaS-monitoring view for Bogotá only. Mitigation: move the endpoint profile to the secondary PoP and open a support case with evidence. Then rule verification.

Both cases end in **rule verification**: the SAP Fiori slowness turns out to be traffic matching the wrong policy on the SPA hub (a broad policy above the intended one, with an SSL deep-inspection profile and an IPS sensor that the intended policy doesn't have). This links DEM to the FortiOS skills the app already teaches.

### A.2 Flow

```
D0 Desktop ─ D1 FortiClient ─ D2 Endpoint first checks ─ D3 Portal: Endpoints ─ D4 Endpoint details
   ─ D5 DEM tab: start trace ─ D6 Trace results ──┬─ Case A: I1 ISP evidence ─ I2 Compare users on same ISP ─ I3 Mitigate (split tunnel) ─┐
                                                   └─ Case B: P1 SaaS monitoring ─ P2 PoP comparison ─ P3 PoP capture ─ P4 Mitigate (PoP) ─┤
   ┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
   └─ R1 Logs: which policy matched ─ R2 SASE policy + profiles ─ R3 SPA hub: policy lookup ─ R4 FortiGate CLI: debug flow ─ R5 Fix & re-verify ─ R6 Close the ticket
```

### A.3 Step catalogue

Each step = one screen. For every step the YAML gives: the screen component and its state, the **task** shown in the side panel ("Do"), one **hotspot** (the control the learner must click) or a **choice** question, the **reveal** text ("What you just learned / why"), and an optional **pitfall**. Labels in quotes are product UI labels **[VERIFY]** against the current FortiClient and FortiSASE builds.

| Step | Screen (component) | What's on screen | Learner does | Reveal (why) |
|---|---|---|---|---|
| **D0** | `win-desktop` | Windows 11-style desktop, taskbar, system tray with a FortiClient-style shield icon (original glyph), a Teams-like call toast showing "Poor network quality", Ticket #5120 sticky note | Click the tray shield | Start where the user is: is the agent even running and connected? Most remote-user tickets are client state. |
| **D1** | `fct-window` | FortiClient main window: left nav ("Zero Trust Telemetry", "Remote Access", "Vulnerability Scan", "About" **[VERIFY]**), SASE status card: Connected, "Secure Internet Access", tunnel type IPsec, PoP Bogotá, uptime, user `jgomez@andes.co`, EMS/FortiSASE serial; **DEM agent: Online** | Choice: "Is the agent the problem?" (A: No, connected and DEM online ✔; B: Reconnect first; C: Reinstall; D: Switch to SSL) | Connected + right profile + right PoP + DEM online means move on. Reconnecting destroys evidence. |
| **D2** | `win-terminal` (scripted) | PowerShell window. Allowed commands: `ipconfig /all`, `ping 192.168.1.1 -n 20`, `netsh wlan show interfaces`, `Get-NetAdapterStatistics` **[GUESS: add `netsh wlan show interfaces` to diag.js as a scripted output]** | Run any two; choice: "First mile at home is…" (Wi-Fi signal 92 %, gateway 2 ms, 0 % loss → clean) | Rule out the endpoint and Wi-Fi before blaming anyone. Keep the outputs: they go in the ISP evidence pack. |
| **D3** | `sase-portal` → `endpoints` | Portal frame (top bar, left nav). Path: "Operations > Connectivity > Endpoints". Table: hostname, user, OS, FortiClient version, connection, PoP, public IP, "DEM agent" column | Search `jgomez`, click the row, click "View Endpoint Details" | The endpoint list is the inventory you'll filter later (by public IP / ISP / PoP) to see if it's one user or many. |
| **D4** | `sase-endpoint-drawer` tab **Details** + **Hardware** | Slide-in with tabs "Details", "FortiClient", "Installed Applications", "FortiGuard Forensics Analysis", "Hardware", "Digital Experience", "Packet Capture". Details: tunnel up, interfaces, real-time bandwidth sparkline; Hardware: CPU 14 %, memory 61 % | Open Hardware, then choice: "Is the laptop saturated?" | Same check the user can't do: CPU/mem/bandwidth on the endpoint, live. |
| **D5** | `sase-endpoint-drawer` tab **Digital Experience** | DEM status "Online", button "Generate traceroute"; form: "SaaS application" (dropdown: Microsoft Teams, Microsoft 365, Salesforce, Zoom…), "Monitor for" (15 min / 30 min / 1 h), "Start" | Pick Microsoft Teams, 30 min, Start | Prereqs: DEM needs an Advanced/Comprehensive remote-user licence, the agent online, and **ICMP not blocked** by the internet access policy or application control. First output in ≤ 5 min, then every ~3 min. Stopping a job deletes its history. |
| **D6** | `dem-trace` with tabs "Tabular results" / "Path diagram" | Hop table (hop, address/name, avg RTT, loss %) and a path diagram: Laptop → Home router → ISP → PoP (entry, exit) → SaaS edge. Hops that time out show `***`. Loss cells coloured by threshold (plus a text badge, never colour alone) | Choice: "Where does the problem start?" → branches | **Case A data:** hop 1 192.168.1.1 2 ms 0 %; hop 2 ISP edge 38 ms **14 %**; hop 3 PoP Bogotá entry 41 ms 13 %; hop 4 PoP exit 42 ms 13 %; hop 5 SaaS edge 46 ms 13 %. → loss starts at hop 2. **Case B data:** hops 1–4 ≤ 22 ms 0 %; hop 5 SaaS edge **180 ms 6 %**; hop 6 `***`. → first mile clean, problem after the PoP. Reading rule: *loss that starts at hop N and persists to the end is real at hop N; loss on one middle hop only is usually ICMP rate-limiting.* |

**Case A — ISP level**

| Step | Screen | On screen | Learner does | Reveal |
|---|---|---|---|---|
| **I1** | `win-terminal` | `tracert -d teams.microsoft.com` and `pathping -n` (exists in `diag.js` but prints only the route; add per-hop loss statistics fed by the case data, so pathping shows loss attributed to the ISP's first hop over 100 s) | Run `pathping`; choice: which hop to give the ISP | The endpoint's own pathping is evidence the ISP accepts; DEM is evidence for *you*. Same answer from two tools. |
| **I2** | `endpoints` filtered | Filter by public IP prefix / ISP column: 37 endpoints on Movistar Hogar in Medellín, all with "Poor" Teams experience; 12 users on Claro Medellín are fine | Apply filter "Public IP: 181.60.0.0/16" **[GUESS: the filter UI is FortiTatake's; FortiSASE's real filter options must be checked]**; choice: "Scope?" | One ISP in one city → ISP problem, not a PoP or tenant problem. This is the sentence that stops a P1 escalation to Fortinet. |
| **I3** | `sase-portal` → endpoint profile | "Configuration > Endpoint profiles" (or "Endpoint management > Configuration" **[VERIFY]**) → profile → split tunnelling: add application-based exclusion for Teams media (Teams.exe UDP 3478–3481 / Microsoft's published ranges); a note box "Security trade-off" | Toggle the exclusion, Save; write a 3-line ISP ticket in a text box (graded by keywords: hop address, loss %, time window, pathping attached) | Mitigation, not fix: real-time media off the tunnel reduces exposure to the lossy path's extra hops; the fix is the ISP. Write down the trade-off (no inspection of Teams media). |

**Case B — PoP level**

| Step | Screen | On screen | Learner does | Reveal |
|---|---|---|---|---|
| **P1** | `dem-saas` | "Digital Experience Monitoring > SaaS monitoring": grid of SaaS apps × provisioned PoPs with health (latency, loss, HTTP response time) for the first mile from each PoP to each SaaS app | Click Teams row; choice | Bogotá → Teams degraded; Lima and Santiago → Teams healthy. Same SaaS, different PoP → the PoP-to-SaaS path. |
| **P2** | `endpoints` filtered by PoP | All Bogotá-PoP users show poor Teams; users on other PoPs fine regardless of ISP | Filter by PoP | Scope changes the owner: this is a Fortinet (provider) issue, not the customer's ISP. |
| **P3** | `sase-endpoint-drawer` tab **Packet Capture** | Start capture on the PoP for this endpoint, filter `udp portrange 3478-3481`, duration 60 s; result list (packets, retransmissions); download `.pcap` | Start, stop, open summary | Capture on the PoP is the evidence a support case needs: timestamps, PoP, flow. |
| **P4** | `sase-portal` → endpoint profile / PoP settings | Change preferred/secondary PoP for the profile (or user group) to a healthy PoP **[VERIFY: how FortiSASE lets admins steer PoP selection in the current release]**; plus a "Open support case" form: what to include | Choose PoP, fill the case form (graded by keywords: tenant, PoP, SaaS, time window, trace job ID, pcap) | Mitigate for users now, escalate with evidence. Don't move everyone without checking the other PoP's SaaS health first. |

**Rule verification (both cases)**

Hook: *"Teams is explained. But Juliana also said SAP Fiori is slow, and SAP isn't a SaaS app."*

| Step | Screen | On screen | Learner does | Reveal |
|---|---|---|---|---|
| **R1** | `sase-logs` | "Analytics/Logs > Traffic" **[VERIFY]**: filter user = jgomez, destination = 10.20.30.15 (SAP-FIORI, behind the SPA hub). Columns: time, src, dst, service, **policy ID/name**, action, bytes, duration. Then the same on the hub's FortiAnalyzer-style log view | Filter; click a row → details drawer; read the **policy ID** on the hub: `policyid 3 "LAN-to-Servers-Any"` instead of the intended `policyid 9 "SASE-to-SAP"` | Every troubleshoot ends at "which rule matched, and is it the one we designed?" |
| **R2** | `sase-policy` | SASE "Private Access" policy (SPA) to SAP-FIORI: allowed, profile group "SPA-default". Fine on the SASE side | Choice: is the SASE policy the cause? (No) | The SASE side forwards to the hub correctly; the problem is on-prem. |
| **R3** | `fgt-gui-lookup` | FortiGate-style GUI: "Policy & Objects > Firewall Policy" sorted by sequence, with **Policy Lookup** dialog (incoming interface = the SPA tunnel, protocol TCP, source 10.212.x.x, destination 10.20.30.15, port 443). Result highlights policy **3** above policy **9** | Fill the lookup form, Lookup | Policy order: first match wins. Policy 3 (broad `all → SERVERS`, deep inspection + IPS "high security") sits above 9 (SAP-specific, certificate inspection, no IPS). |
| **R4** | `fgt-cli` (real emulated CLI from `fgt.js`, read-only + the commands below) | Prompt `FGT-BOG #`. Expected commands: `diagnose debug flow filter addr 10.20.30.15`, `diagnose debug flow trace start 5`, `diagnose debug enable`, `diagnose sys session filter dst 10.20.30.15`, `diagnose sys session list`, optionally `diagnose firewall iprope lookup <src> <sport> <dst> 443 6 <intf>` | Run, then answer: "Matched policy ID?" (text, accept `3`) | Debug flow line "Allowed by Policy-3" is the ground truth; session list shows `policy_id=3` and the profile flags. |
| **R5** | `fgt-cli` (writeable) | Same CLI | `config firewall policy` / `move 9 before 3` / `end`; re-run lookup and debug flow | Checks: `config: {dev: FGT-BOG, path: firewall policy, …}` order check + probe from the SPA side returns policy 9. Pitfall: deleting policy 3 would break other traffic. |
| **R6** | `ticket` | A ticket form: root cause, evidence (auto-attached screenshots list of steps visited), actions, follow-ups; Case A: ISP ticket ref; Case B: Fortinet case ref | Write the summary (graded by keyword groups + self-score rubric) | Closing like a consultant: two causes, two owners, one ticket. |

### A.4 Guide YAML schema (new)

New pack kind under the existing labs pipeline so XP, progress, hints and Library listing come for free.

```yaml
# content/labs/DEM-01-remote-user-teams-sap.yaml
id: DEM.01
track: sase
modules: [M14.03, M14.01, M4.03, M4.12]
tier: 4
order: 1
kind: guide                     # NEW kind: screens instead of a topology-first CLI lab
title: "DEM troubleshooting: 'Teams and SAP are slow from home'"
customer: Andes Logistics (remote users on FortiSASE)
par: 40
skills: [FortiClient, DEM trace jobs, ISP vs PoP isolation, policy lookup, debug flow]
topology: {use: andes-sase}     # NEW template, §A.5 (still needed for R4–R5 CLI and probes)
cases:                          # NEW: branches; picked at random unless `?case=` or the start screen chooses
  A: {title: "Case A · ISP", data: {trace: trace_isp}}
  B: {title: "Case B · PoP", data: {trace: trace_pop}}
data:                           # NEW: named datasets referenced by screens (keeps screens data-driven)
  trace_isp:
    - {hop: 1, addr: 192.168.1.1, name: home router, rtt: 2, loss: 0}
    - {hop: 2, addr: 181.60.0.1, name: Movistar edge MED, rtt: 38, loss: 14}
    - {hop: 3, addr: 100.64.10.1, name: PoP Bogotá (entry), rtt: 41, loss: 13}
    - {hop: 4, addr: 100.64.10.2, name: PoP Bogotá (exit), rtt: 42, loss: 13}
    - {hop: 5, addr: 52.112.0.1, name: Teams edge, rtt: 46, loss: 13}
  trace_pop: [...]
steps:
  - id: D0
    screen: win-desktop
    state: {tray: [fct], toast: {app: Teams, text: "Your network quality is poor"}, note: "Ticket #5120"}
    task: "Juliana's laptop. Open FortiClient from the tray."
    hotspot: {target: "tray.fct"}            # a data-hs id in the component's markup
    reveal: "Start where the user is..."
  - id: D6
    screen: dem-trace
    state: {trace: "@case.trace", tab: table}
    task: "Read the trace. Where does the problem start?"
    choice:
      stem: "Where does loss begin?"
      options:
        - {text: "Hop 2, the home ISP", next: I1, when: A}
        - {text: "After the PoP, toward the SaaS edge", next: P1, when: B}
        - {text: "Hop 1, the home Wi-Fi", wrong: "Hop 1 shows 0 % loss and 2 ms."}
        - {text: "Every hop: it's the laptop", wrong: "The laptop's own gateway answers cleanly."}
    reveal: "Loss that starts at a hop and persists to the end is real at that hop..."
  - id: R4
    screen: fgt-cli
    state: {dev: FGT-BOG, writable: false}
    task: "Confirm which policy SAP traffic hits."
    checks:
      - text: "Matched policy ID"
        answer: {accept: ["3"], sample: "3", hint: "Look for 'Allowed by Policy-' in the debug flow."}
      - text: "You ran debug flow on FGT-BOG"
        ran: {dev: FGT-BOG, cmd: "diagnose debug flow trace start"}
```

Grading rules for `kind: guide`:
- A **hotspot** step passes on the first correct click; wrong clicks show a nudge ("Not there: look for …") and cost 1 point of the step's score (min 0).
- A **choice** step: first answer counts for score; `when:` makes an option correct only in that case; `next:` routes the flow.
- Steps may carry ordinary `checks:` (all existing check types, incl. `answer`, `ran`, `config`, `probe`) — the step completes when they pass.
- Score = sum of step scores / max → XP like labs (`par` = target minutes). Exam mode hides reveals until the end.
- Progress: save `{case, stepIndex, answers, cmdLog}` in localStorage under the existing `key(id)` pattern; replay on resume like labs.

### A.5 Topology template `andes-sase` (new)

Extend `andes-vpn`:
- Keep `ISP-HOME` (Movistar Hogar) and `LAPTOP` (LAPTOP-JGOMEZ). Add `quality: {latency: 38, jitter: 9, loss: 14}` in Case A only (case overrides like part events).
- Add a cloud device `SASE-POP-BOG` (kind: `router`, label "FortiSASE PoP Bogotá") and `SASE-POP-LIM` **[GUESS: modelled as plain routers; no new engine]**. LAPTOP's default path to the Internet goes through `SASE-POP-BOG` when FortiClient is connected.
- Add `SAP-FIORI` host 10.20.30.15 in the Bogotá server segment.
- `FGT-BOG` gets: an IPsec phase1 `SASE-SPA` (the SPA hub tunnel; simulated), policy 3 `LAN-to-Servers-Any` (srcaddr all, dst SERVERS, deep-inspection, IPS) **above** policy 9 `SASE-to-SAP` (srcintf SASE-SPA, dst SAP-FIORI, HTTPS, certificate-inspection).

The SASE portal screens are **not** an engine: they render the guide's `data:` and the case. Only R4–R5 hit the FortiOS emulator.

### A.6 Screen kit: components and HTML/CSS

New files:
- `web/js/labs/guide.js` — the step runner (mount, side panel with task/reveal/progress, routing by `next`, grading, save/restore).
- `web/js/labs/screens/` — one module per component, each `export function render(state, data, ctx) → HTMLElement` and declares its hotspot ids with `data-hs="…"`:
  `win-desktop.js`, `fct-window.js`, `win-terminal.js`, `sase-portal.js` (frame + nav + sub-views `endpoints`, `endpoint-drawer`, `dem-saas`, `sase-logs`, `sase-policy`), `dem-trace.js`, `fgt-gui.js` (policy list + Policy Lookup dialog), `fgt-cli.js` (wraps the existing lab terminal), `ticket.js`.
- `web/css/screens.css` (or a new section at the end of `web/app.css` — follow whatever the builder finds cleaner; `index.html` must link it).

Visual rules:
- **Each mock screen sits inside a "device frame"** (`.scr-frame`) so it never inherits the app skin by accident. Inside the frame, use a scoped token set `--scr-*` that imitates the *category* of UI (Windows light theme, a neutral enterprise portal), not Fortinet's brand. Outside the frame (side panel, buttons), use the app's skin tokens.
- No Fortinet logos or product icons: the FortiClient tray glyph is an original shield (reuse `web/icon.svg` geometry, monochrome).
- Status is never colour-only: every Good/Fair/Poor cell has a text badge.
- Hotspot affordance: on hover a 2 px focus ring in `var(--focus)`; keyboard: Tab moves between `[data-hs]` elements, Enter clicks. "Show me" (hint 3) pulses the right hotspot.
- Container queries (like `.edr-gui`): below 700 px the portal nav collapses to a top bar, the drawer becomes full-width, the hop table drops the address column into a second line.
- `prefers-reduced-motion` and the app's reduced-motion setting disable the drawer slide and pulse.

Starter markup and CSS (the builder may refine; keep class names stable for tests):

```html
<!-- win-desktop -->
<div class="scr-frame scr-win" data-screen="win-desktop">
  <div class="win-wall">
    <aside class="win-note">Ticket #5120 · Teams + SAP slow</aside>
    <div class="win-toast" role="status"><b>Teams</b><span>Your network quality is poor</span></div>
  </div>
  <footer class="win-taskbar">
    <div class="win-start" aria-hidden="true"></div>
    <div class="win-apps"><span class="win-app">Teams</span><span class="win-app">Edge</span></div>
    <div class="win-tray">
      <button class="win-tray-ico" data-hs="tray.fct" aria-label="FortiClient"><svg viewBox="0 0 24 24"><path d="M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5z"/></svg></button>
      <span class="win-clock">09:41<br>16/12/2026</span>
    </div>
  </footer>
</div>

<!-- fct-window -->
<div class="scr-frame scr-app" data-screen="fct-window">
  <header class="app-titlebar"><span>FortiClient</span><span class="app-win-btns">– ☐ ✕</span></header>
  <div class="fct-body">
    <nav class="fct-nav">
      <a>Zero Trust Telemetry</a><a class="on">Remote Access</a><a>Vulnerability Scan</a><a>About</a>
    </nav>
    <section class="fct-main">
      <div class="fct-card">
        <div class="fct-state ok"><span class="dot"></span>Connected <em>· Secure Internet Access</em></div>
        <dl class="kv">
          <dt>User</dt><dd>jgomez@andes.co</dd><dt>Tunnel</dt><dd>IPsec</dd>
          <dt>PoP</dt><dd>Bogotá</dd><dt>Duration</dt><dd>02:13:51</dd>
          <dt>DEM agent</dt><dd><span class="badge ok">Online</span></dd>
        </dl>
        <button class="fct-btn" data-hs="fct.disconnect">Disconnect</button>
      </div>
    </section>
  </div>
</div>

<!-- dem-trace (table tab) -->
<div class="scr-frame scr-portal" data-screen="dem-trace">
  <div class="tabs"><button class="on">Tabular results</button><button data-hs="dem.diagram">Path diagram</button></div>
  <table class="hops">
    <thead><tr><th>Hop</th><th>Address</th><th>Avg RTT</th><th>Loss</th></tr></thead>
    <tbody><!-- rows from data; class q-good|q-fair|q-poor plus a text badge --></tbody>
  </table>
  <ol class="path"><!-- Laptop → Home router → ISP → PoP in → PoP out → SaaS, each node with loss/RTT --></ol>
</div>
```

```css
.scr-frame { --scr-bg:#f5f6f8; --scr-surface:#fff; --scr-ink:#1b1f24; --scr-muted:#5b6470; --scr-line:#dfe3e8;
  --scr-good:#1d7a46; --scr-fair:#9a6400; --scr-poor:#b42318; --scr-brand:#2b3a4a;
  position:relative; background:var(--scr-bg); color:var(--scr-ink); border:1px solid var(--line);
  border-radius:var(--radius-lg); overflow:hidden; font:14px/1.4 "Segoe UI", system-ui, sans-serif;
  container-type:inline-size; min-height:420px; }
.scr-win .win-wall { height:calc(100% - 44px); min-height:376px; background:linear-gradient(135deg,#1e3c72,#2a5298 60%,#6a8fd0); position:relative; }
.win-taskbar { height:44px; display:flex; align-items:center; gap:12px; padding:0 10px; background:rgba(243,243,243,.92); backdrop-filter:blur(8px); }
.win-tray { margin-left:auto; display:flex; align-items:center; gap:10px; font-size:12px; text-align:right; }
.win-tray-ico svg { width:18px; height:18px; fill:#c8281c; }
.win-toast { position:absolute; right:16px; bottom:16px; width:280px; padding:12px 14px; background:#fff; border-radius:8px; box-shadow:0 8px 24px rgba(0,0,0,.25); display:grid; gap:2px; }
.win-note { position:absolute; left:20px; top:20px; padding:10px 12px; background:#fff7b0; transform:rotate(-2deg); box-shadow:0 2px 6px rgba(0,0,0,.2); }
.scr-app { max-width:760px; margin:24px auto; box-shadow:0 12px 32px rgba(0,0,0,.18); }
.app-titlebar { display:flex; justify-content:space-between; padding:8px 12px; background:var(--scr-brand); color:#fff; font-size:13px; }
.fct-body { display:grid; grid-template-columns:180px 1fr; min-height:360px; }
.fct-nav { background:#eef1f4; display:grid; align-content:start; }
.fct-nav a { padding:10px 14px; color:var(--scr-ink); border-left:3px solid transparent; }
.fct-nav a.on { background:#fff; border-left-color:var(--scr-brand); font-weight:600; }
.fct-card { margin:20px; padding:18px; background:var(--scr-surface); border:1px solid var(--scr-line); border-radius:8px; }
.kv { display:grid; grid-template-columns:max-content 1fr; gap:6px 16px; }
.badge { padding:1px 8px; border-radius:999px; font-size:12px; font-weight:600; }
.badge.ok, .q-good .badge { background:#e3f3ea; color:var(--scr-good); }
.q-fair .badge { background:#fdf1dc; color:var(--scr-fair); }
.q-poor .badge { background:#fbe7e5; color:var(--scr-poor); }
.hops { width:100%; border-collapse:collapse; font-variant-numeric:tabular-nums; }
.hops th, .hops td { padding:8px 10px; border-bottom:1px solid var(--scr-line); text-align:left; }
[data-hs] { cursor:pointer; }
[data-hs]:focus-visible, [data-hs]:hover { outline:2px solid var(--focus); outline-offset:2px; }
[data-hs].pulse { animation:hs-pulse 1.2s ease-in-out 3; }
@keyframes hs-pulse { 50% { box-shadow:0 0 0 6px color-mix(in srgb, var(--focus) 35%, transparent); } }
@media (prefers-reduced-motion: reduce) { [data-hs].pulse { animation:none; } }
@container (max-width: 700px) {
  .fct-body { grid-template-columns:1fr; } .fct-nav { grid-auto-flow:column; overflow-x:auto; }
  .hops td:nth-child(2) { display:none; }
}
```

Layout of the guide view (desktop): left 68 % the screen frame, right 32 % a side panel with **step N of M**, case badge, task, the choice or hotspot hint buttons (3 steps like labs), the reveal after success, and a mini-map of the flow (§A.2) with the current node highlighted. Phone: screen on top, panel below, mini-map collapsed.

### A.7 Supporting content

- Add 8 flashcards and 6 quiz items to M14.03 (or a new `M14.04 DEM troubleshooting` module **[GUESS: prefer extending M14.03 to keep the curriculum count]**): reading a trace, ICMP rate-limit vs real loss, DEM prerequisites, scope by ISP vs PoP, what goes into an ISP ticket vs a Fortinet case, policy lookup vs debug flow.
- Library: M14.03 unit u2 gets a "Walk it through →" link to DEM.01.

### A.8 Acceptance for workstream A

- `tools/test_labs.mjs` walks DEM.01 for case A and case B with the reference answers: every step reachable, both end at R6, R5's config check fails at start and passes after `move 9 before 3`.
- Headless Chromium (same bot as earlier releases): every screen in both skins at 1300 px and 390 px, no console errors, no overlap (reuse the v0.17.3 overlap check).
- Every `[data-hs]` reachable by keyboard.
- No asset in the repo is a Fortinet image; `git grep -i "fortinet.*\.png\|logo"` shows nothing new.

---

## B. Hands-on PS projects: write every stage

### B.1 Goal

Make a project feel like José is the consultant on it: he receives the handoff, runs the kickoff, writes the discovery notes, the HLD and LLD, builds it (the existing CLI parts), writes and runs the MOP in a change window, proves it with an ATP, and hands over an as-built. Each stage produces a **document he writes**, and the app checks it in three ways:

1. **Structure** — required sections present and not empty (template headings).
2. **Consistency** — facts in the document match the lab (LLD IPs/policies vs the config he builds; ATP tests vs the checks; MOP rollback references a backup he actually took).
3. **Judgement** — self-score against a rubric, then the model deliverable is revealed side by side (same pattern as PS situations today).

### B.2 Stage model

| # | Stage (`kind`) | What he writes / does | Template sections | Auto-checks | Curveball (optional per project) |
|---|---|---|---|---|---|
| 1 | `handoff` | Reads SOW, BoM, pre-sales notes; writes **handoff notes** | Customer goals · In scope · Out of scope · Assumptions · Open questions for kickoff · Risks | ≥ 3 open questions; every out-of-scope item from the SOW listed | Pre-sales note promises something not in the SOW → must appear under Open questions |
| 2 | `kickoff` | **Kickoff agenda + RACI**; answers 3 customer questions in a chat-style panel | Objectives · Agenda · RACI table (rows given: design, build, change approval, testing, sign-off) · Comms plan · Milestones | RACI: exactly one A per row; customer owns change approval & sign-off | Customer asks "can you also do Wi-Fi?" → expected answer pattern: change request |
| 3 | `discovery` | Runs read-only commands on the current gear (existing CLI: `show`, `get`, `diagnose`) and fills a **discovery sheet** | Current topology · Interfaces/IPs · Routing · Policies summary · Gaps/risks found | Values typed must match what the devices show (`doc` check: field ↔ `config`/`route` lookup) | A finding the customer didn't mention (e.g. HTTPS admin on WAN) must be in Gaps |
| 4 | `hld` | **HLD**: architecture and why; picks options from design decision cards | Requirements trace · Architecture diagram (pick/arrange nodes on the topology canvas) · Design decisions (each: options, choice, why) · Security posture · Out of scope | Each requirement ID from the SOW appears in the trace; ≥ 1 decision with rejected alternatives | — |
| 5 | `lld` | **LLD tables** (interfaces, addressing, objects, policies in order, routes, NAT, admin access) in an editable grid | Tables with typed columns | Later, the Build must match the LLD (cross-check at stage 6); duplicate/overlapping policies flagged | — |
| 6 | `build` | Existing lab **parts** (CLI), unchanged | — | Existing checks **plus** `lld_match`: running config equals the LLD rows he wrote (warn on mismatch; he must fix either the doc or the config) | — |
| 7 | `mop` | **MOP** for the production window | Header (change ID, window, go/no-go time, contacts) · Pre-checks · Steps (numbered, commands) · Validation · Rollback (trigger + steps) · Comms | Pre-checks include a backup **and** the run log shows `execute backup` (existing `backup` check); go/no-go time inside the window; rollback references the backup | — |
| 8 | `window` | **Change window simulation**: a timed run (in-app clock, e.g. 20:00–23:00 compressed to 15 min). Executes the MOP on the live lab; an event fires mid-window | Live: checklist from his own MOP steps, ticking as he goes | Every MOP step ticked; validation run; decision logged at go/no-go | Part event (existing mechanism): ISP link flaps / a validation fails → he must choose **fix within window** or **roll back**, and the decision is graded against the MOP's own trigger |
| 9 | `atp` | **ATP**: test cases, expected, actual, pass/fail, customer signature | Table | Each SOW acceptance criterion has ≥ 1 test; "actual" filled from his own probe runs (button "run test" executes the probe and pastes the result) | — |
| 10 | `handover` | **As-built + knowledge transfer + support handoff** | As-built (generated skeleton from final config, he annotates) · KT agenda · Known issues · Support contacts · Lessons learned | As-built config matches final config hash; ≥ 1 lesson learned | — |

Not every project uses all ten. Small projects (F1.x tickets) keep today's format. `kind: project` labs may opt in with `stages:`; `kind: engagement` (new) requires them.

### B.3 Schema additions (lab YAML)

```yaml
kind: engagement            # NEW (or `project` + stages)
stages:
  - id: s1
    kind: handoff
    title: "Handoff from pre-sales"
    inputs:                 # what he reads: rendered as tabs in a "Project binder"
      - {doc: sow, title: "SOW 2026-131", body: |  ... }
      - {doc: presales_notes, title: "Pre-sales notes", body: | ... }
    template: handoff       # one of content/templates/*.md (NEW folder)
    checks:
      - text: "Lists the Wi-Fi promise from the pre-sales notes as an open question"
        doc: {section: "Open questions", contains_any: ["wi-fi", "wifi", "wireless"]}
      - text: "Every out-of-scope item from the SOW"
        doc: {section: "Out of scope", contains_all: ["VPN", "security profiles"]}
    rubric:                 # self-score 0–2 each, like PS situations
      - "Goals in the customer's words, not product features"
      - "Risks have an owner and a mitigation"
    model: |                # revealed after self-score
      ## Customer goals ...
  - id: s6
    kind: build
    parts: [a, b, c, d, e]  # existing parts of this lab, run in order
    checks:
      - text: "Your build matches your LLD"
        lld_match: {stage: s5, tables: [interfaces, policies, routes]}
  - id: s8
    kind: window
    window: {start: "20:00", end: "23:00", speed: 12}   # 3 h in 15 min
    events: [{at: "21:10", fail_link: "FGT-SR:wan1", for: "10m"}]
    checks:
      - text: "Rolled back or fixed per your own MOP trigger"
        decision: {stage: s7, field: rollback_trigger}
```

New check types to add to `CHECK_TYPES` in `tools/build_labs.py` and `grader.js`:
- `doc: {section, contains_any|contains_all|regex|min_items|table_unique_A|matches: {config|route|probe …}}` — evaluates the learner's document for that stage.
- `lld_match: {stage, tables}` — compares LLD grid rows to the running config via the existing config reader.
- `decision: {stage, field}` — compares the choice made in the window with the trigger he wrote.

Templates live in `content/templates/<kind>.md` with headings as the required sections; the editor shows them as collapsible sections with placeholder hints. Tables (RACI, LLD, ATP) are a simple grid widget (add/remove rows, typed columns, paste from clipboard).

### B.4 UI

- **Project binder** view replaces the lab's left brief for engagements: tabs for *Inputs* (SOW, notes, emails), *My documents* (one per stage), *Lab* (the existing topology + terminal), *Timeline* (stages with state: locked / current / done / scored).
- Document editor: Markdown text area with live preview (reuse the reading renderer), section outline on the left, "Check my document" runs `doc` checks and lists pass/fail per check, "Submit stage" → self-score rubric → model answer side by side → next stage unlocks.
- **Export binder**: one Markdown file (and the existing TeleCyborg-style export is not needed here) with all his documents, his scores and the model answers, saved like backups. **[GUESS: Markdown is enough; a PDF export can come later.]**
- Storage: documents are events (`ps.doc.saved` with stage id, version, text hash; text in the event) so they sync to the phone like everything else. Do not keep them only in localStorage.

### B.5 Scoring and XP

Per stage: checks (60 %) + rubric self-score (40 %). Engagement XP = 200–400 by stage count (blueprint already gives raids up to 120, mock interview 200). New medals: **"Paper Trail"** (an engagement with every document passing structure and consistency first time), **"Clean Window"** (a change window finished with no unplanned step), **"Called It"** (correct rollback decision under the MOP trigger).

### B.6 Interview tie-in

At the end of an engagement, generate two STAR drafts into Interview Studio from his own documents (context from the SOW, actions from his MOP and decisions, result from ATP). Tag them `source: engagement:<id>` so they never mix with evidenced super-cv stories until José promotes them. **[GUESS]**

### B.7 Retrofit one existing project as the reference

Convert **F1.01 "Clínica San Rafael: day-one deployment"** to stages: handoff (SOW 2026-118 + pre-sales note promising Wi-Fi), kickoff (RACI), discovery (the consumer router: a read-only device with its current settings **[GUESS: add a simple `kind: router` "CONSUMER-RTR" device to the `clinic` template]**), HLD, LLD, build (existing parts a–e), MOP, window (20:00–23:00, ISP flap at 21:10), ATP, handover. Keep the old F1.01 playable as "Quick mode" (parts only) so existing progress isn't lost.

---

## C. Two SecOps engagements (built on §B)

Both reuse the **Andes Logistics** world so the topology, SIEM, EDR and FAZ engines exist. Both are `kind: engagement`, `track: secops`, ids **SX.01** and **SX.02** **[GUESS: new id prefix "SX" so they don't collide with S5/K6]**.

### C.1 SX.01 — "Andes remote workforce: SOC onboarding, then an AiTM night"

**Engagement type:** fixed-scope PS: onboard FortiSASE and FortiClient/EMS telemetry into the customer's FortiAnalyzer and FortiSIEM, build three detection use cases, hand over runbooks. During acceptance week a real incident lands.

**Why this one:** it connects workstream A (same remote users, same FortiSASE) with SOC delivery, and covers what K6.x don't: identity-based attack on remote users and SaaS (AiTM phishing and session-token replay), log onboarding and EPS sizing (M13.06), and a use-case design document.

| Stage | He writes / does | Lab work (existing engines) | Checks |
|---|---|---|---|
| s1 handoff | Handoff notes from SOW 2026-207 ("SASE logs to FAZ + FSIEM, 3 use cases, 2 runbooks, 300 users") and a pre-sales note promising "24×7 monitoring" (not in scope: Andes has no 24×7 SOC) | — | 24×7 promise flagged as open question / risk |
| s2 kickoff | RACI including the customer's IT security lead, Microsoft 365 admin (outside party), FortiSASE admin | — | M365 admin is R for conditional access changes, not us |
| s3 discovery | **Log source inventory**: sources, transport, format, est. EPS; current FAZ ADOMs; current SIEM collectors | Read-only commands on FAZ (`get`/views) and FSIEM-01 CMDB | EPS estimate within ±30 % of the lab's generated rate (the SOC engine knows it) |
| s4 hld | Log flow design: FortiSASE → FAZ (and/or syslog/CEF to FSIEM), reliable transport, TLS; retention; who sees what | Diagram on the topology canvas | Requirement trace covers retention and TLS |
| s5 lld + use-case doc | Forwarding settings table; **3 use cases**, each: name, ATT&CK ID, data source, logic, threshold, false-positive sources, response | — | Each use case has ATT&CK + FP section; UC-3 must be "impossible travel / new-country login followed by a sensitive download" (given in SOW) |
| s6 build | Configure log forwarding (FAZ checks), write the three FSIEM rules (siem checks with `test_rule` replays: attack vs baseline streams) | `siem:`, `faz:` checks; rule replays like K6.02 | Each rule fires on the attack replay and stays quiet on the baseline |
| s7 mop | MOP for enabling forwarding in production (rate impact, rollback = disable forwarding profile) | — | Pre-check includes FAZ disk/quota and license EPS |
| s8 **incident window** | Acceptance week, 02:14: UC-3 fires for user **jgomez** — login from a Netherlands VPS 6 minutes after a login from Medellín; FortiSASE web filter log shows jgomez visited `m1crosoft-login[.]help` (feed phishing domain) 20 min earlier; SharePoint mass download from the VPS IP. He triages in the SIEM console, pulls evidence from FAZ and the FortiSASE log screens (reusing `sase-logs` from §A.6), and decides containment | New SOC events stream for the scenario (extend `soc.js`); SASE log screen reused; FortiGate/FortiSASE block of the phishing domain via external threat feed (existing) | Answers: patient zero, initial access (AiTM phishing → session cookie replay, **MFA did not stop it**), first containment (revoke sessions + reset credentials via the M365 admin per RACI, block domain, conditional access by location) as multiple-choice with realistic wrong answers (e.g. "reset password only" — sessions stay valid) |
| s9 atp | Use-case acceptance tests: each UC with a replay, expected incident, actual | "Run test" executes the replay | All three UCs pass; UC-3 re-run after tuning has no FP on the baseline (travelling exec allow-list) |
| s10 handover | **Incident report** (timeline, scope, root cause, actions, lessons) + 2 runbooks (UC-3 response, phishing domain block) + KT agenda | — | Timeline has ≥ 6 timestamped entries matching the events; root cause names AiTM / token replay |

Data to generate: a `content/sequences/S5-aitm-session-replay.yaml` (sequence ids S5/S6 are separate from lab ids S5.0x; rename if that confuses) **[GUESS: reuse the sequence format; steps are SaaS/log events rather than network actions, so add a `log:` step kind that only emits telemetry into the SOC engine]** with: phishing link click (SASE web log), credential post to the phishing host, token replay login from 45.x.x.x (NL), inbox rule creation, SharePoint mass download. Controls that stop steps: threat-feed block on the phishing domain (step 1), conditional access by country (step 3, emulated as a FortiSASE/IdP policy toggle), session revoke (step 4+).

### C.2 SX.02 — "Edge under fire: a KEV on the internet-facing SharePoint"

**Engagement type:** incident response retainer call-out turning into a hardening project. Andes's on-prem SharePoint (new host `SP-01` in the DMZ, published by a VIP on FGT-BOG) was exploited with **ToolShell (CVE-2025-53770/53771)** before the patch window. The threat pack `TP-2025-53770` already exists.

**Why this one:** it covers what the app's current scenarios don't in PS form: rules of engagement, evidence preservation, virtual patching with IPS as a time-buying control (DBIR 2026 KEV stats in the blueprint), and a compromise assessment report for executives.

| Stage | He writes / does | Lab work | Checks |
|---|---|---|---|
| s1 intake | **Engagement intake**: rules of engagement, authority to act (who can approve isolation), evidence handling, comms channel out-of-band | — | Names the approver for containment; out-of-band comms |
| s2 kickoff (war room) | First-hour plan: objectives (contain, scope, eradicate, recover), roles, 4-hour update cadence | — | Update cadence and an executive owner present |
| s3 triage | Reads FAZ/IPS logs and SIEM: POSTs to `/_layouts/15/ToolPane.aspx` with the SignOut referer from 3 source IPs; `w3wp.exe` spawning `cmd.exe`/`powershell.exe` (EDR on SP-01); web shell file `spinstall0.aspx` **[GUESS: use a placeholder name in the repo, not a live IOC list]** | SIEM analytics, EDR forensics, FAZ log view; threat pack replay | Answer: first exploit time, attacker IPs, whether machine keys may be stolen (→ rotate) |
| s4 containment plan (MOP) | MOP: VIP restricted, IPS virtual patch on the VIP policy with deep inspection, EDR prevention on SP-01, block IPs, preserve evidence first | — | Evidence preservation step is **before** isolation; rollback for each control |
| s5 containment window | Executes the MOP in the lab | `config` checks: IPS sensor with the pack's signature on the VIP policy, SSL deep inspection for that policy, `attack` check: the threat pack is blocked; `edr` check: SP-01 in prevention | Pack blocked; normal SharePoint requests still pass (existing 17-normal-requests set) |
| s6 hunt | **Hunt plan + results**: hypotheses (lateral movement from SP-01, credential access, persistence), queries in SIEM, results | New SIEM events: SP-01 → DC-01 SMB, a scheduled task on SP-01 | At least 2 hypotheses with query + result; finds the scheduled task |
| s7 eradication & recovery | Plan: rebuild vs clean, patch, rotate ASP.NET machine keys, reset service accounts, remove task | `config`/`edr` checks for remaining controls | Machine-key rotation present (the step people miss) |
| s8 validation | **Control validation**: re-run the attack as a Range sequence (new `S6-toolshell-webshell.yaml`, using the existing pack + `proc:` steps) and show it dies at step 1; second-layer controls stop later steps when step 1's control is disabled (same pattern as K6.03) | `sequence:` checks (`expect`, `by_step`) | Dies at step 1; with IPS off, dies at the shell step by EDR |
| s9 report | **Executive report** (1 page: what happened, impact, what we did, what it cost to wait, decisions needed) + technical appendix | — | Exec page ≤ 350 words; no jargon list (doc check flags e.g. "nftables", "w3wp" in the exec section); decisions section present |
| s10 handover | Hardening backlog (patch SLA for KEVs, VIP exposure review, IPS on all VIPs, EDR coverage), lessons learned, retainer close | — | Backlog items each have owner + date |

### C.3 Shared SecOps content

- 10 flashcards + 8 quiz items across M13.03 (incident response) and M13.06 (SOC stack delivery): token replay vs password theft, why MFA doesn't stop AiTM, what to rotate after ToolShell, evidence before isolation, virtual patching scope, EPS estimation.
- Two interview items in I3: "Walk me through your first hour on a SharePoint zero-day call-out" and "A user with MFA was compromised. How?" with model answers built from these engagements.

---

## 4. Cross-cutting requirements

- **Both skins**, light and dark: the screen frames keep their own `--scr-*` tokens; the panel follows the skin.
- **Phone width (390 px)**: guides and binders usable one-handed; document editing on the phone is allowed but the editor collapses the outline; grids scroll horizontally.
- **Keyboard first** on desktop: Space reveals, 1–4 choose, Enter submits (existing conventions).
- **Accessibility**: status never by colour alone; every mock control has an accessible name; screen frames have `role="img"` + `aria-label` only when non-interactive, otherwise real buttons.
- **Copyright**: original visuals; product menu names allowed; no Fortinet doc text copied (paraphrase, cite guide + page as in CONTENT-SPEC); no live IOCs in the repo (use sinkholed lab picks and placeholders as the threat-feed code already does).
- **Performance**: a guide step renders in < 50 ms on the phone; no images over 50 KB; SVG for diagrams.
- **Sync**: guide progress and documents as events so they replicate (FTSP/1); nothing new on the wire beyond new event types.

## 5. Tests the builder must add

| Test | Where |
|---|---|
| Lint: `kind: guide` and `kind: engagement` schemas, `next:` targets exist, hotspot ids exist in the component's declared list, every stage template exists | `tools/build_labs.py` |
| Walk both DEM.01 cases with reference answers; fail-at-start/pass-at-solution for R5 | `tools/test_labs.mjs` |
| SX.01 / SX.02: each stage's checks fail on the empty template and pass on the model documents + reference lab solution | `tools/test_labs.mjs` (feed `model:` as the learner's document) |
| `doc` / `lld_match` / `decision` unit tests (good, bad, edge: empty table, duplicate A in RACI, LLD row order vs policy order) | new `tools/test_docs.mjs` |
| UI bot: every new screen in both skins at 1300 and 390 px, no console errors, no overlaps | existing headless script |
| Kernel tier (`FTK_V=1`) still agrees with the simulator on the labs touched (F1.01, andes templates) | existing |

## 6. Files to create or change (summary)

Create:
- `content/labs/DEM-01-remote-user-teams-sap.yaml`
- `content/labs/SX-01-remote-workforce-soc.yaml`, `content/labs/SX-02-edge-kev-response.yaml`
- `content/sequences/S5-aitm-session-replay.yaml`, `content/sequences/S6-toolshell-webshell.yaml`
- `content/templates/{handoff,kickoff,discovery,hld,lld,mop,window,atp,handover,intake,triage,hunt,ir-report,exec-report}.md`
- `web/js/labs/guide.js`, `web/js/labs/screens/*.js`, `web/js/labs/binder.js`, `web/js/labs/docedit.js`, `web/js/labs/docchecks.js`
- `web/css/screens.css` (or a section in `web/app.css`)
- `tools/test_docs.mjs`

Change:
- `content/labs/_templates.yaml` (`andes-sase`; `SP-01` in andes/andes-range; consumer router in clinic)
- `content/labs/F1-01-clinic-day-one.yaml` (stages + quick mode)
- `content/17-M14.03-fortisase-operations.yaml`, `content/16-M13.03-incident-response.yaml`, `content/16-M13.06-soc-stack-delivery.yaml`, `content/04-I3-technical-panel.yaml`
- `tools/build_labs.py` (`CHECK_TYPES` += `doc`, `lld_match`, `decision`; kinds `guide`, `engagement`; stage lint)
- `web/js/labs/grader.js`, `view.js` (route `guide`/`engagement` kinds), `diag.js` (`netsh wlan show interfaces`, scripted pathping per case), `soc.js` (`log:` sequence steps), `seq.js`
- `docs/STATUS.md`, `docs/CONTENT-SPEC.md` (document the new kinds and checks), `README.md` status line

## 7. Open questions for José (none block the build)

1. **Branch choice in DEM.01:** random per run, or let him pick Case A / Case B on the start screen? Spec default: start screen with both, plus "Surprise me".
2. **Real UI fidelity:** the mocks follow FortiSASE/FortiClient menu names from public docs, in FortiTatake's own style. If he has current screenshots from his own tenant, the builder can align layouts (screenshots stay out of the repo, as `assets-local/` does for guide figures).
3. **Engagement length:** SX.01/SX.02 at ten stages are 3–4 hours each. OK to count one engagement as a whole sortie's *PS Arena* block across two sessions?
4. **STAR drafts from engagements (§B.6):** keep, or leave interview content strictly to super-cv evidence?

## Sources used for the DEM facts

- FortiSASE Administration Guide, "Digital Experience Monitoring" (endpoint drawer tabs, trace jobs, prerequisites): https://docs.fortinet.com/document/fortisase/latest/administration-guide/407866
- FortiSASE Administration Guide 24.1.56, "Digital Experience": https://docs.fortinet.com/document/fortisase/24.1.56/administration-guide/391955/digital-experience
- Repo: `content/17-M14.03-fortisase-operations.yaml` (DEM unit and the Medellín hop-table quiz this guide expands).
