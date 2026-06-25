#### ⚠️ Disclaimer

This project is a Proof of Concept developed for educational purposes, cybersecurity research, and testing within controlled and authorized environments. The author assumes no liability for any misuse, damage, or illegal activities arising from the use of this project. Using these techniques on systems without explicit permission may violate the law.
<br>

---

# 🛡️ OwlWatch: Full-Stack Triage & SOAR Pipeline (PoC)

<div align="left">
  <img src="https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Flask-Backend-black?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/Vanilla_JS-Frontend-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="Vanilla JS" />
  <br>
  <img src="https://img.shields.io/badge/Gemini_AI-Generative_AI-8E75B2?style=for-the-badge&logo=google" alt="Gemini AI" />
  <img src="https://img.shields.io/badge/VirusTotal-Threat_Intel-394EFF?style=for-the-badge" alt="VirusTotal" />
  <img src="https://img.shields.io/badge/Wazuh-SIEM-00A9E5?style=for-the-badge&logo=wazuh" alt="Wazuh" />
  <img src="https://img.shields.io/badge/Atomic_Red_Team-Framework-red?style=for-the-badge" alt="Atomic Red Team" />
</div>

---

## System Preview

Below is the main interface of the OwlWatch SOC Dashboard in action.

<p align="center">
  <img src="media/gifs/OW-dashboard-preview.gif" alt="OwlWatch Dashboard Preview" width="900">
</p>

Curious about how this system operates in practice and its role in a SOC pipeline?

[👉 Check out OwlWatch!](OwlWatch.md)

---

## I. The Backstory & Motivation

### Origin of the Idea
In the cybersecurity industry, there is a common misconception that simply deploying a SIEM solution (like Wazuh or Splunk) with out-of-the-box rules is enough to protect a system. In reality, when facing Evasion Techniques, LOLBins, and Fileless malware, static traditional Regex-based rules often prove to be "naive," leading to missed alerts (False Negatives) or creating too many false alarms resulting in Alert Fatigue.

### Personal Goals
This project does not aim to develop a software product but focuses on Detection Engineering and SIEM Tuning. The core objectives include:

* Evaluate and demonstrate the limitations of default SIEM rules against real-world attack techniques.
* Better understand the operational principles of open-source tools like Wazuh (SIEM) to leverage and tune them for attack detection.
* Get hands-on experience tracking individual events (Event IDs) generated on Windows when an attack technique is triggered.

---

## II. Project Overview

The project is divided into 2 primary phases, transitioning from offensive simulation to defensive engineering:

| Phase | Core Objective | Description |
| :---: | :--- | :--- |
| **1** | **Attack Simulation & Native Log Analysis** | Simulating the **T1003.001 (OS Credential Dumping)** technique using [**Atomic Red Team**](https://github.com/redcanaryco/atomic-red-team) to expose the blind spots of traditional rule-based SIEM tools. |
| **2** | **Full-Stack Detection Engineering** | Patching the vulnerabilities by tuning endpoints, writing custom PCRE2 rules, and integrating the OwlWatch AI to build an automated Triage pipeline. |

## 🛡️ Phase 1: Attack Simulation & Native Log Analysis

### 2.1. Attack Simulation

We use real-world techniques and the ART framework (T1003.001 tests 10, 11) to simulate LSASS memory dumping. Below are the executed scenarios:

#### Scenario 1: Abusing LOLBins (rundll32.exe & comsvcs.dll)
Leveraging the built-in system tool `rundll32.exe` to call the `comsvcs.dll` library and perform a memory dump. This is a typical Living-off-the-Land (LotL) evasion technique used to bypass static filters.

<p align="center">
  <img src="media/images/section1/testdll.png" alt="Atomic Red Team - LOLBins Execution" width="700">
</p>

The attacker identifies the PID of `lsass.exe` (in this case, 716), then uses `rundll32.exe` to call the `MiniDumpW` function from the `comsvcs.dll` library to directly dump LSASS memory into the `C:\Windows\Temp\lsass_comsvcs_lab.dmp` file.

#### Scenario 2: Test 10 - Fileless Malware (PowerShell Mimikatz)
Simulating Fileless Malware. Using PowerShell to download and execute the Mimikatz payload directly in RAM without writing an `.exe` file to the hard drive.

<p align="center">
  <img src="media/images/section1/art-test10.png" alt="Atomic Red Team - Fileless Mimikatz Execution" width="500">
</p>

The attacker runs Mimikatz with the command `sekurlsa::logonPasswords` to extract user account information and password hashes. From here, they can use John the Ripper / hashcat to crack the passwords or employ **Pass-the-Hash** techniques to directly log into other computers within the same Domain.

In an enterprise environment using Active Directory, if the compromised machine is a Domain Controller, the attacker could **Dump the entire password hashes of all accounts** from the `ntds.dit` database, causing severe damage to enterprise security.

#### Scenario 3: Test 11 - Abusing a Legitimate Debugger (createdump.exe)
Using a legitimate .NET framework tool, `createdump.exe`, to force the system to create a memory dump. This technique takes advantage of the operating system's trust in available Developer Tools.

<p align="center">
  <img src="media/images/section1/art-test11.png" alt="Atomic Red Team - createdump.exe Execution" width="700">
</p>

We successfully execute the command to create a dump file via createdump.exe on a Windows 10 machine.

### 2.2. Forensics & Threat Hunting

After executing the attack simulation scenarios, we use [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) combined with Windows Event Viewer to conduct Threat Hunting. Detailed analysis of Event IDs helps reconstruct the attacker's Kill-chain.

#### Scenario 1: Abusing LOLBins (rundll32.exe & comsvcs.dll)
This is a classic Living-off-the-Land technique, where the attacker leverages legitimate Windows binaries to execute malicious behavior to bypass Signature-based AV mechanisms.

<p align="center">
  <img src="media/images/section1/ev-testdll.png" alt="Sysmon Event ID 10 - rundll32 truy cập LSASS" width="900">
</p>

**Sysmon Trace (Event ID 10 - Process Access):** The system logs the source process `C:\Windows\system32\rundll32.exe` requesting access to the target process `C:\Windows\system32\lsass.exe`.

**Crucial Point (IoA):** The `GrantedAccess` field records the access code `0x1fffff` (PROCESS_ALL_ACCESS). An ordinary process like `rundll32.exe` suddenly requesting maximum privileges into LSASS is an extremely clear Indicator of Attack (IoA).

#### Scenario 2: Fileless Malware (PowerShell Mimikatz)
Test 10 simulates Fileless Malware. Instead of downloading a malicious `.exe` file to the hard drive (which is easily caught by Windows Defender), this technique loads the payload directly into system RAM via PowerShell.

<p align="center">
  <img src="media/images/section1/ev-test10.png" alt="Event Viewer - Test 10 Process Access (Mimikatz)" width="900">
</p>

We can clearly observe how the attacker executes the fileless malware. By using the `IEX (Invoke-Expression)` command combined with `Net.WebClient` to download the `Invoke-Mimikatz.ps1` source code directly from GitHub.

This technique is often accompanied by an Execution Policy Bypass, forcing PowerShell to compile and run the Mimikatz payload entirely in memory (Memory-resident). As a result, the user's NTLM, SHA1, and DPAPI hashes are fully exposed.

**Sysmon Trace (Event ID 1 - Process Creation):** The `powershell.exe` process is spawned.

**Crucial Point (IoC):** The `CommandLine` field exposes the intact malicious command string, including keywords like `IEX`, `DownloadString`, `New-Object Net.WebClient`, and a GitHub URL, which is a classic signature of Fileless attacks.

#### Scenario 3: Abusing a Legitimate Debugger (createdump.exe)
Test 11 uses the legitimate .NET tool `createdump.exe` to create a memory copy of `lsass.exe`, taking advantage of the trust placed in software development tools.

**Sysmon Trace (Combining Event ID 10 and 11):**

<p align="center">
  <img src="media/images/section1/ev-test11.png" alt="Event Viewer - Test 11 Process Access Log" width="900">
</p>

**Event ID 10 (Process Access):** Records `SourceImage` as `createdump.exe` poking directly into the `TargetImage` which is `lsass.exe` (TargetProcessId: 716).

<p align="center">
  <img src="media/images/section1/ev-test11-2.png" alt="Event Viewer - Test 11 Dump File Creation" width="900">
</p>

**Event ID 11 (File Create):** Immediately after reading the memory, the `createdump.exe` process writes the data to the hard drive, with `TargetFilename` pointing to `C:\Users\VICKTE~1\AppData\Local\Temp\dotnet-lsass.dmp`.

**Crucial Point:** Correlating both Event ID 10 and ID 11 at the exact same timestamp provides undeniable digital evidence of unauthorized data extraction.

#### Indicator of Compromise/Attack (IoC/IoA) Summary Table
The table below summarizes the core technical parameters used to build Detection Rules for the SIEM system:

| Attack Technique | Target Image | Source Image | Event ID | Indicator |
| :--- | :--- | :--- | :--- | :--- |
| **Abusing `comsvcs.dll`** | `lsass.exe` | `rundll32.exe` | **10** | Requests `GrantedAccess` code `0x1fffff`. |
| **Fileless Mimikatz** | - | `powershell.exe` | **1** | `CommandLine` contains `IEX`, `DownloadString`, strange URL. |
| **Abusing .NET `createdump`** | `lsass.exe` | `createdump.exe` | **10 & 11** | Real-time correlation between Process Access and File Create. |

### 2.3. The Blind Spots of Traditional SIEM (The Problem)

Although SIEM systems like Wazuh comprehensively collect event logs from Windows Event Viewer, due to their heavy reliance on **Static Regex** filters, the system fails to analyze the full context of the attack.

<p align="center">
  <img src="media/images/section1/wazuh-test-not-catch.png" alt="Wazuh Fails to Catch Correct MITRE Alert" width="900">
</p>

Consequently, the SIEM cannot correlate isolated events to accurately identify the credential dumping technique, resulting in **misaligned mapping or failure to trigger the correct MITRE ATT&CK alert**.

### 2.4. Phase 1 Conclusion

Security systems cannot function effectively if they are just "plug and play." The rigidity of default SIEMs creates significant gaps in SOC operations.

This is the premise for entering Phase 2: Where I directly intervene in the Detection Engineering process to patch the vulnerabilities, while building an automated Triage pipeline to assist in alert analysis.

---


## III. Core Methods

To be truly secure, the foundational SIEM system (Wazuh) needs to be optimized from its roots through **Full-Stack Detection Engineering** before OwlWatch intervenes at the final layer.

## 🛡️ Phase 2: Eliminating System Blind Spots (Full-Stack Detection Engineering)

### 3.1. Eliminating Endpoint Blind Spots (Sensor Tuning)
**The Problem:** Default configurations of Sysmon (on the Wazuh Agent) drop critical logs like memory access (Event ID 10), leading to blind spots against fileless malware techniques.

**The Fix:** Fine-tuning `sysmonconfig.xml` (Sysmon on the Wazuh Agent) to force the agent to collect and forward all Event ID 10 data to the Manager, ensuring high fidelity right at the source.

<p align="center">
  <img src="media/images/section2/edit-conf-wazuh.png" alt="Tuning ossec.conf configuration" width="900">
</p>

### 3.2. Upgrading the SIEM Brain (with Custom Rules)

**The Problem:** The default Wazuh rule set is too rigid (e.g., Rule 92900 only catches `GrantedAccess` `0x1010`), easily bypassed by stealth LOLBins techniques (generating code `0x1fffff`), fileless malware, or legitimate debuggers.

**The Fix:** Rewriting Custom XML Rules using `pcre2` Regex. Dynamically detecting malicious `CallTrace` paths (e.g., `comsvcs.dll` via LOLBins) and abused developer tools (`createdump.exe` in command lines), while effectively filtering out benign administrative access (Task Manager), successfully capturing evasion behaviors and reducing false positives.

<p align="center">
  <img src="media/images/section2/custom-rules.png" alt="Custom Wazuh XML Rules" width="700">
</p>

Results: Wazuh successfully detects and categorizes all simulated scenarios:

**Scenario 1: Abusing LOLBins (rundll32.exe & comsvcs.dll)**
<p align="center">
  <img src="media/images/section2/dll-wazuh-captured.png" alt="Wazuh Dashboard Capturing rundll32" width="900">
</p>

**Scenario 2: Fileless Malware (Fileless Mimikatz)**
<p align="center">
  <img src="media/images/section2/art-test-10-wazuh-captured.png" alt="Wazuh Dashboard Capturing Fileless Mimikatz" width="900">
</p>

**Scenario 3: Abusing Legitimate Debuggers (createdump.exe)**
<p align="center">
  <img src="media/images/section2/art-test-11-wazuh-captured.png" alt="Wazuh Dashboard Capturing createdump.exe" width="900">
</p>


### 3.3. Automated Triage with OwlWatch (Triage & Contextual Analysis)

**The Problem:** Even with an optimized SIEM, verifying alerts and eliminating False Positives still consumes significant manual investigation time for SOC analysts.

**The Fix:** Integrating OwlWatch AI as a senior analyst assistant. Every time the SIEM triggers an alert, the AI automatically analyzes the context, provides **Reasoning**, **Classification (True/False Positive)**, MITRE ATT&CK mapping, and immediately proposes mitigation steps.

Results of OwlWatch AI automated analysis:

**Scenario 1: Abusing LOLBins**
<p align="center">
  <img src="media/images/section2/ai-dll-captured.png" alt="OwlWatch AI Analysis Report - rundll32" width="700">
</p>

<details>
  <summary><b>👀 Click to view the English translation of the AI Analysis</b></summary>
  
  > * **Verdict:** True Positive
  > * **Reasoning:** The `rundll32.exe` process initiated by the standard user `Vick Teem` accessed `lsass.exe` with `0x1FFFFF` (full access) permissions, and the call trace contains `comsvcs.dll`. This is a signature indicator of an attempt to extract credentials from LSASS memory via memory dumping, which is not normal system behavior.
  > * **MITRE ATT&CK:** T1003.001
  > * **Recommendations:** Isolate the affected host, collect forensic evidence, analyze other related processes and network activities, reset credentials for the user `Vick Teem`, and investigate the origin of the malicious behavior.
</details>

**Scenario 2: Fileless Malware (Fileless Mimikatz)**
<p align="center">
  <img src="media/images/section2/art-test-10-ai-captured.png" alt="OwlWatch AI Analysis Report - Test 10" width="700">
</p>

<details>
  <summary><b>👀 Click to view the English translation of the AI Analysis</b></summary>
  
  > * **Verdict:** True Positive
  > * **Reasoning:** The `powershell.exe` process owned by the standard user `Vick Teem` accessed the memory of `lsass.exe` with read permissions (GrantedAccess: `0x1010`). This is highly anomalous behavior and a strong indicator of an attempted credential theft.
  > * **MITRE ATT&CK:** T1003.001
  > * **Recommendations:** Immediately isolate the `Windows10-Agent` (192.168.164.129) system. Investigate the `Vick Teem` account and recent PowerShell process activities to determine the attack's origin. Perform a forensic memory dump of the system if possible.
</details>

**Scenario 3: Abusing Legitimate Debuggers (createdump.exe)**
<p align="center">
  <img src="media/images/section2/art-test-11-ai-captured.png" alt="OwlWatch AI Analysis Report - Test 11" width="700">
</p>

<details>
  <summary><b>👀 Click to view the English translation of the AI Analysis</b></summary>
  
  > * **Verdict:** True Positive
  > * **Reasoning:** The PowerShell process executed `createdump.exe` to create a memory dump of the LSASS process and saved it to a temporary directory. This is anomalous behavior typically used for credential extraction, not a standard system administration task.
  > * **MITRE ATT&CK:** T1003.001
  > * **Recommendations:** Isolate the host, investigate the user `DESKTOP-6UTEIGR\Vick Teem`, and hunt for other attack indicators related to credential extraction.
</details>

**Summary:** The SIEM serves the "Catch" role, while OwlWatch AI fulfills the "Understand" role, creating a complete Full-Stack Detection Engineering pipeline that helps the SOC continuously refine defense rules.

---

## IV. Current Limitations

Like any Proof of Concept, OwlWatch still has several technical bottlenecks when considered at an Enterprise-scale:

| Limitation | Technical Cause | Security Risk |
| :--- | :--- | :--- |
| **External API Dependency** | The intelligence core of OwlWatch relies entirely on Google Gemini and the VirusTotal API. | If these services go down, or the corporate network drops connection, the Triage system goes blind. |
| **AI Rate Limiting & Instability** | If the AI API receives too many logs concurrently, it triggers self-limiting (rate-limiting) and occasionally fails to analyze. | The automated pipeline breaks under heavy loads, leaving critical alerts unattended. |
| **Limited Detection Scope** | OwlWatch currently functions optimally only within the specific attack detection contexts tested in Phase 1. | The AI may produce inaccurate triage results or hallucinate when faced with novel, untested attack vectors. |
| **Hardcoded Flexibility** | Manual log filtering and parsing logic is hardcoded directly within `app.py`. | Any changes to the log structure or adding new rules requires modifying the Python source code, limiting operational flexibility. |
| **Processing Latency** | Synchronous pipeline: Receive Webhook -> Call VirusTotal API -> Call Gemini API -> Render UI. | Each alert takes 3-8 seconds to process. The synchronous flow will become a major bottleneck under heavy load. |
| **Data Privacy** | Full Raw Logs (containing User names, PC Names, Command Lines) are pushed natively to a 3rd-party server (Google Gemini). | Severe violation of internal data security compliance. Risk of exposing infrastructure details. |

---

## V. Future Roadmap

To transition the project from a PoC to a near Production-ready system, I have mapped out the following upgrade roadmap:

| Phase | Upgrade Module | Technical Description | Core Objective |
| :---: | :--- | :--- | :--- |
| **2** | **Caching Mechanism** | Integrate a Redis Database to cache Hashes queried from VirusTotal. | Optimize API costs and eliminate latency when analyzing duplicate files. |
| **3** | **Local LLM Integration** | Transition from Gemini API to running local open-source AI models (e.g., Llama-3, Mistral) via Ollama. | Permanently solve the Data Privacy issue, keeping 100% of sensitive data within the internal network. |
| **4** | **Message Queue** | Introduce RabbitMQ or Kafka between Wazuh and OwlWatch to act as an alert queue. | Enable the system to handle High Availability loads during Alert Storms. |
| **5** | **True Active Response** | Replace "Mock" buttons (Block IP/Isolate Node) with scripts that directly call APIs to Palo Alto Firewalls or EDRs. | Complete the "R" (Response) in SOAR, automating actual containment procedures. |

---

## VI. Key Learnings & Concepts

After independently building the entire **OwlWatch** ecosystem, I have mastered the core practical knowledge of a SOC Engineer / Blue Teamer:

| Area | Skills & Practical Experience |
| :--- | :--- |
| **Detection Engineering** | Gained a basic understanding of how Custom XML Rules work on Wazuh, leveraging AI-assisted suggestions for rule creation. |
| **Telemetry & Log Pipeline** | Thoroughly understood the routing of security data flow from the OS (Sysmon) -> Wazuh Agent -> Wazuh Server -> OwlWatch (Webhook). |
| **Forensics & MITRE ATT&CK** | Knew how to correlate Sysmon Event ID 1 (Process Creation), 10 (Process Access), and 11 (File Create) to accurately identify attack techniques (e.g., T1003.001). |
| **SOAR Automation** | Honed a workflow automation mindset. Knew how to use Python as Middleware to bridge the power of SIEM, Threat Intel (VirusTotal), and Generative AI. |

---

<p align="center">
  <b>Made with 💻 and ☕ by <a href="https://github.com/Lux1dus">Lux1dus</a></b>
</p>
