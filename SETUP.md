# ⚙️ OwlWatch Deployment & Setup Guide

This guide provides instructions on how to set up and run the OwlWatch SOC Dashboard locally.

## 1. Prerequisites

Before running the application, ensure you have the following components established in your lab environment:

* Python 3.8+ installed on your hosting machine.
* A running instance of Wazuh Manager (v4.x+).
* A Windows Endpoint with Wazuh Agent and Sysmon installed and configured to forward Event IDs 1, 10, and 11.
* Active API keys for Google Gemini (for AI analysis) and VirusTotal (for Hash reputation).

## 2. Installation

Clone the repository and install the required Python dependencies:

```bash
git clone https://github.com/<this-repo>.git
cd <this-repo>
pip install -r requirements.txt
```

## 3. Environment Variables

For security reasons, do not hardcode your API keys. Create a `.env` file in the root directory or export them directly to your terminal:

```bash
# Windows (PowerShell)
$env:GEMINI_API_KEY="your_gemini_api_key_here"
$env:VT_API_KEY="your_virustotal_api_key_here"

# Linux/macOS
export GEMINI_API_KEY="your_gemini_api_key_here"
export VT_API_KEY="your_virustotal_api_key_here"
```

## 4. Wazuh Integration (Webhook)

To forward alerts from Wazuh to OwlWatch, add the following integration block to your Wazuh Manager's `/var/ossec/etc/ossec.conf`:

```xml
  <integration>
    <name>custom-webhook</name>
    <hook_url>http://[YOUR_OWLWATCH_IP_ADDRESS]:5000/wazuh-webhook</hook_url>
    <level>3</level>
    <alert_format>json</alert_format>
    <group>sysmon</group>
  </integration>
```

Restart the Wazuh Manager service to apply changes: `systemctl restart wazuh-manager`.

## 5. Running the Dashboard

Start the Flask application:

```bash
python3 app.py
```

By default, the dashboard will be available at `http://localhost:5000` hoặc `http://127.0.0.1:5000`.

## 6. Simulated Testing

To test this pipeline, first make sure to follow [wazuh's guide to setup your Windows Agent with sysmon](https://docs.wazuh.com/current/installation-upgrade/how-to-install-agent-windows.html), and execute a simulated attack using Atomic Red Team or standard LOLBins or the attacks i've used in this project.

Return to the OwlWatch dashboard to view the contextual analysis and auto-generated mitigation rules.

> ```⚠️ Disclaimer: there's already a log pre-filtering in app.py, make sure to reconfigure that to your needs before using this PoC in a real-world environment.```
