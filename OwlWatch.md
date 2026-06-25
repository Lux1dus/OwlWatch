# 🦉 OwlWatch: Triage & SOAR Proof of Concept (PoC)

> ```⚠️ Disclaimer: Some screenshots may contain Vietnamese text, as they were captured during a localized SOC testing scenario.```

## 1. Project Scope & Positioning

**Clarification:** OwlWatch is not a standalone software solution meant to replace SIEM or EDR. In a real-world Enterprise SOC environment, OwlWatch's logic would typically be a feature integrated within expensive platforms like Cortex XSOAR (Palo Alto), Splunk SOAR, or Ticketing systems like Jira/ServiceNow.

OwlWatch was built as a **Proof of Concept (PoC)** to simulate and manually implement the **Tier-1 Alert Triage** process. The project demonstrates the ability to understand security data pipelines, integrate APIs, and automate the repetitive tasks of a SOC Analyst.

## 2. The Triage Pipeline

The system acts as a "Bouncer" (filtering layer) standing between the SIEM (Wazuh) and the SOC Team:

<p align="center">
  <img src="media/images/owlwatch/OW-data-pipeline.png" alt="OwlWatch Data Pipeline" width="900">
</p>

| No. | Architecture Layer | Components | Action Description |
| :---: | :--- | :--- | :--- |
| **1** | **Target Environment** | Threat Actor & Windows Endpoint | Where the event originates. The attacker uses Atomic Red Team/LOLBins to execute malicious code. |
| **2** | **Collection Layer** | Sysmon & Wazuh Agent | Low-level monitoring, recording core behaviors (Event 1, 10, 11) and pushing Raw Telemetry to the center. |
| **3** | **SIEM Layer** | Wazuh Manager | The initial "Brain". Applies Custom XML Rules & Regex to correlate events and generate alerts. |
| **4** | **SOAR Layer** (OwlWatch) | OwlWatch Backend & SQLite DB | The orchestration layer: Pre-filtering noise, reconstructing Process Trees, and storing processing history. |
| **5** | **External Intelligence & AI** | VirusTotal API & Gemini API | Extending intelligence: Evaluating file hashes (VT), analyzing context, and automatically generating defensive rules (AI). |
| **6** | **Presentation Layer** | OwlWatch Dashboard UI | Visualizing information (Tactical View), statistical charts, and intuitive incident details. |
| **7** | **Human Layer** | SOC Analyst | The final gatekeeper. Making decisions based on "cooked" data, exporting reports, and creating handling tickets. |

## 3. Core Feature Breakdown

To complete the Pipeline above, OwlWatch is equipped with specialized features that directly solve the pain points of the SOC operations team:

### 3.1. Webhook Receiver & Pre-filtering (Reducing Alert Fatigue)
**Feature:** Opens an internal endpoint to catch the data stream pushed from Wazuh. The system uses Python logic to immediately filter out known noise signals (like `msmpeng.exe` or `cleanmgr.exe`).

**SOC Value:** Only genuinely suspicious behaviors (e.g., accessing `lsass.exe` memory) trigger the deep analysis process. This helps clean up the alert queue, thoroughly solving the "Alert Fatigue" issue.

### 3.2. Automated Context Enrichment
**Feature:** The system automatically queries the VirusTotal API to check Hash Reputation and groups related logs to reconstruct the entire Process Tree.

<p align="center">
  <img src="media/images/owlwatch/dfir-toolkit.png" alt="DFIR Toolkit & Process Tree" width="700">
  <br><br>
  <img src="media/images/owlwatch/VT-context-enrich.png" alt="VirusTotal Context Enrichment" width="400">
</p>

**SOC Value:** Analysts no longer need to manually draw the process flow. The interface clearly indicates parent/child processes and GrantedAccess codes, reducing the Mean Time To Respond (MTTR) from dozens of minutes to just a few seconds.

### 3.3. Forensic Artifact Retrieval (DFIR Toolkit)
**Feature:** Two buttons located in the DFIR Toolkit tab. When clicked, it displays a Cyberpunk-style notification indicating that the command has been queued for the Endpoint EDR to execute.

<p align="center">
  <img src="media/images/owlwatch/dfir-simulations.png" alt="DFIR Toolkit Simulations" width="700">
</p>

**SOC Value:** Although these are just mock buttons, if this system were plugged into Cortex XDR or Velociraptor, these two buttons would trigger a script to pull the MFT log and capture the victim's RAM for analysis.

### 3.4. AI Analyst
**Feature:** All logs and context (Sysmon EventData, Command Lines) are pushed to Google Gemini 2.5 Flash. The AI then acts as a senior SOC Analyst to read and analyze them.

<p align="center">
  <img src="media/images/owlwatch/ai-analysis.png" alt="AI Analysis" width="700">
</p>

**SOC Value:** Instead of translating raw logs line by line, the analyst instantly receives a summary report: Conclusion (True/False Positive), reasoning for anomalies, and mapping the technique to the MITRE ATT&CK framework.

### 3.5. Auto-Mitigation Feedback Loop
**Feature:** Based on the analysis results, the AI automatically generates a valid XML Rule snippet, strictly following Wazuh SIEM syntax.

<p align="center">
  <img src="media/images/owlwatch/suggested-xml-rule.png" alt="Suggested XML Rule" width="900">
</p>

**SOC Value:** When discovering that the system was just bypassed by a new technique, the SOC engineer simply copies this Rule and feeds it back into the SIEM. It creates an active and continuous Proactive Defense loop.

### 3.6. Overview Dashboard
**Feature:** A dark-theme Tactical interface integrated with Chart.js, directly monitoring alert rates and the most attacked Agents.

<p align="center">
  <img src="media/images/owlwatch/dashboard-overview.png" alt="Overview Dashboard" width="900">
</p>

**SOC Value:** Provides a high-level view for management. The team can easily grasp the health status of the entire system on a single screen.

### 3.7. Automated Ticketing & Reporting
**Feature:** Instead of manually copying/pasting data into Word or Email, the system provides 2 automatic reporting buttons:
**- Export Word (.doc):** Creates an Executive Incident Report with full IoC tables and AI reasoning. Used for direct reporting to the CISO.
**- Export Ticket (.md):** Exports BTL1 standard Markdown format to be pasted directly into Ticket management systems (Jira, ServiceNow, TheHive).

| Executive Report | Ticket Report |
| :---: | :---: |
| <img src="media/images/owlwatch/soc-exec-report.png" alt="SOC Executive Report" width="450"> | <img src="media/images/owlwatch/soc-ticket-report.png" alt="SOC Ticket Report" width="450"> |

**SOC Value:** Maximizes time saved on paperwork, maintaining consistency and professionalism when performing Incident Escalation.

### 3.8. Active Response & Mitigation
**Feature:** The interface features built-in tactical control buttons right on the investigation screen:

| Tactical Control | Action Description |
| :--- | :--- |
| **Block Threat IP** | Instantly blocks the malicious IP address, cutting off C2 connections or data exfiltration streams. |
| **Drop (FP)** | Tags as False Positive and clears the queue. |
| **Isolate Node** | The "Red Alert" button - instantly isolates the infected endpoint from the internal network to prevent Lateral Movement. |

<p align="center">
  <img src="media/images/owlwatch/drop-isolate-buttons.png" alt="Active Response Buttons" width="700">
</p>

**SOC Value:** The analyst can order the containment of threats right on the spot. Skipping the cumbersome switching between individual Firewall or EDR interfaces thoroughly optimizes response times.

## 4. Tech Stack

| Component | Technology / Stack | Role in Project |
| :--- | :--- | :--- |
| **Backend Processing** | Python & Flask | Webhook processing, Regex parsing, API Integration. Acts as the bridge between SIEM and AI. |
| **Database** | SQLite | Records Alert status and Incident Logs for Auditing and retrieval. |
| **Frontend Visualization** | HTML/CSS/JS (Vanilla) & Chart.js | UI/UX designed towards displaying information as a DFIR Terminal. Helps Analysts focus on technicalities (Command lines, Process IDs) instead of redundant interfaces. |

## 5. Core Value Proposition

**1. Automated Detection Engineering (Feedback Loop):**
Beyond alerting, OwlWatch actively closes the defense cycle. If the AI detects a bypass (False Negative) or noise (False Positive), it instantly suggests a valid `<rule>` XML snippet for Wazuh, allowing engineers to update the SIEM with a single click.

**2. Drastically Reducing MTTD & MTTR:**
By automating context enrichment, AI analysis, and ticketing, OwlWatch cuts the **Mean Time To Detect** and **Respond** from dozens of minutes down to seconds.

**Conclusion:** OwlWatch demonstrates true Systems Thinking—using code to eliminate the arduous Tier-1 triage fatigue, freeing up human analysts to focus on proactive Threat Hunting.

---

<p align="center">
  <b>Made with 💻 and ☕ by <a href="https://github.com/Lux1dus">Lux1dus</a></b>
</p>

