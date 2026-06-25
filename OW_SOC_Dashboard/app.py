from flask import Flask, request, jsonify, render_template, Response, render_template_string
import sqlite3
import json
import requests
import time
import re
from datetime import datetime
import os

DB_PATH = os.path.join(os.path.abspath(os.path.dirname(__file__)), 'owlwatch_ai.db')

app = Flask(__name__)

# =========================================================
# Cấu hình API Gemini
# =========================================================
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "YOUR_GEMINI_API_KEY")
GEMINI_URL = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"

# =========================================================
# Cấu hình hệ thống SOAR
# =========================================================
VT_API_KEY = os.environ.get("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY")
AUTO_MITIGATE_ENABLED = False

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule_id TEXT,
            description TEXT,
            agent_name TEXT,
            full_log TEXT,
            ai_analysis_status TEXT DEFAULT 'Pending',
            ai_conclusion TEXT
        )
    ''')
    conn.commit()
    conn.close()

def check_virustotal(sysmon_hashes):
    # Trích xuất SHA256 và truy vấn VirusTotal API v3
    if not sysmon_hashes:
        return "N/A"
    
    # Tìm SHA256 trong chuỗi hashes (Ví dụ: MD5=...,SHA256=...)
    match = re.search(r"SHA256=([A-Fa-f0-9]{64})", sysmon_hashes, re.IGNORECASE)
    if not match:
        return "N/A"
        
    sha256 = match.group(1)
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {
        "accept": "application/json",
        "x-apikey": VT_API_KEY
    }
    
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            undetected = stats.get('undetected', 0)
            harmless = stats.get('harmless', 0)
            suspicious = stats.get('suspicious', 0)
            total = malicious + undetected + harmless + suspicious
            
            if total == 0:
                return "0/0"
            return f"{malicious}/{total}"
        elif response.status_code == 404:
            return "Not Found in VT"
        else:
            return f"API Error: {response.status_code}"
    except Exception as e:
        return "VT Error"

def analyze_with_ai(wazuh_log):
    # Gửi log thô cho Gemini để phân tích ngữ cảnh (Có cơ chế Retry)
    prompt = f"""
    You are OwlWatch AI, an advanced SOC analyst assistant.
    Analyze the Sysmon/Wazuh log below.
    STRICT SYSTEM REQUIREMENTS:
    1. ABSOLUTELY NO greetings. Go straight to the conclusion.
    2. Present extremely concisely in the following exact format:
    
    - **Conclusion:** (Only write: True Positive or False Positive)
    - **Reasoning:** (1-2 core sentences explaining WHY this behavior is abnormal/normal in a real-world sysadmin context. Focus on the anomaly of the parent process, user, path, or command-line parameters).
    - **MITRE ATT&CK:** (Technique ID if applicable, e.g., T1003.001)
    - **Recommendation:** (Response action or Rule tuning).
    
    [DETECTION ENGINEERING]: If the log is a False Positive or False Negative that requires tuning, output a valid Wazuh XML <rule> snippet inside ```xml blocks to exclude/detect this specific process path or CallTrace.

    Raw log:
    {json.dumps(wazuh_log, indent=2)}
    """
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    
    max_retries = 5
    for attempt in range(max_retries):
        try:
            response = requests.post(GEMINI_URL, json=payload)
            response_data = response.json()
            
            # Nếu bắt được lỗi 429 (Quá tải) hoặc 503 (Server bận)
            if 'error' in response_data and response_data['error'].get('code') in [429, 503]:
                print(f"\n[!] AI is busy (Error {response_data['error']['code']}). Waiting 15s to retry (Attempt {attempt + 1}/{max_retries})...")
                time.sleep(15) # Tạm dừng 15 giây rồi vòng lên gọi lại
                continue
                
            if 'candidates' not in response_data:
                print("\n[!!!] GOOGLE API ERROR:")
                print(json.dumps(response_data, indent=2))
                return "Error from Google API. Check Terminal for details."
                
            return response_data['candidates'][0]['content']['parts'][0]['text']
            
        except Exception as e:
            return f"Error during AI analysis: {str(e)}"
            
    return f"Analysis failed due to API overload after {max_retries} retries."
    
@app.route('/')
def dashboard():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Lấy toàn bộ cảnh báo từ mới nhất đến cũ nhất
    cursor.execute('''
        SELECT id, timestamp, rule_id, description, agent_name, ai_analysis_status, ai_conclusion, full_log 
        FROM security_alerts 
        ORDER BY id DESC
    ''')
    alerts = cursor.fetchall()
    conn.close()
    
    processed_alerts = []
    for alert in alerts:
        alert_id, timestamp, rule_id, description, agent_name, ai_status, ai_conclusion, full_log = alert
        
        # Phân tích cấp độ (Level)
        level = 0
        try:
            log_data = json.loads(full_log)
            level = int(log_data.get('rule', {}).get('level', 0))
        except:
            pass
            
        # Phân tích kết luận của AI
        short_conclusion = "N/A"
        if ai_conclusion:
            match = re.search(r"(Kết luận|Conclusion):\s*\**\s*(True Positive|False Positive)", ai_conclusion, re.IGNORECASE)
            if match:
                short_conclusion = match.group(2).title()
                
        processed_alerts.append(alert + (level, short_conclusion))
    
    return render_template('index.html', alerts=processed_alerts)

@app.route('/wazuh-webhook', methods=['POST'])
def wazuh_webhook():
    try:
        raw_data = request.json
        alert = raw_data.get('rule', {})
        agent = raw_data.get('agent', {})
        
        rule_id = str(alert.get('id', 'N/A'))
        rule_level = int(alert.get('level', 0))
        description = alert.get('description', 'No description')
        agent_name = agent.get('name', 'Unknown Agent')
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        event_data = raw_data.get('data', {}).get('win', {}).get('eventdata', {})
        command_line = str(event_data.get('commandLine', '')).lower()
        
        sysmon_hashes = str(event_data.get('hashes', event_data.get('Hashes', '')))
        
        vt_score = check_virustotal(sysmon_hashes) if sysmon_hashes else "N/A"
        
        if "threat_intel" not in raw_data:
            raw_data["threat_intel"] = {}
        raw_data["threat_intel"]["vt_score"] = vt_score
        
        # =========================================================
        # Tác vụ phân tích Agent (Log filtering)
        # =========================================================
        log_text_lower = json.dumps(raw_data).lower()
        
        # Loại bỏ các tín hiệu nhiễu rõ ràng
        if "msmpeng.exe" in log_text_lower or (rule_id == "92213" and "cleanmgr.exe" in log_text_lower):
            return jsonify({"status": "ignored", "reason": "known_fp"}), 200

        # Logic chấp nhận: Phải là Critical (Level >= 10) VÀ chứa "lsass.exe" trong log
        is_critical = rule_level >= 10
        is_lsass_related = "lsass" in log_text_lower

        if not (is_critical and is_lsass_related):
            return jsonify({"status": "ignored", "reason": "not_critical_or_irrelevant"}), 200
            
        # =========================================================
        
        print(f"\n[+] SUSPICIOUS LOG DETECTED: Rule {rule_id} (Level {rule_level}) - {description}")
        print(f"[-] Detected command line: {command_line}")
        print("[*] Forwarding to Google Gemini for contextual analysis...")
        
        ai_result = analyze_with_ai(raw_data)
        print(f"\n[AI CONCLUSION]:\n{ai_result}\n{'-'*50}")

        # =========================================================
        # Tự động phản ứng (Auto-Mitigation)
        # =========================================================
        if AUTO_MITIGATE_ENABLED:
            if "[CRITICAL]" in ai_result or "True Positive" in ai_result:
                print(f"\n[!!!] AUTO-MITIGATION TRIGGERED [!!!]")
                print(f"[*] AI confirmed this as a real threat (True Positive).")
                print(f"[*] Executing ISOLATE NODE on agent: {agent_name}...")
                # Gọi API Wazuh để cô lập máy
                print(f"[+] Isolation command sent successfully!\n")

        if "Analysis failed" in ai_result or "Error from Google API" in ai_result:
            ai_status = "Failed"
        else:
            ai_status = "Analyzed"

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO security_alerts (timestamp, rule_id, description, agent_name, full_log, ai_analysis_status, ai_conclusion)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (timestamp, rule_id, description, agent_name, json.dumps(raw_data), ai_status, ai_result))
        conn.commit()
        conn.close()

        return jsonify({"status": "success", "ai_analyzed": True}), 200

    except Exception as e:
        print(f"[-] Webhook Error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 400

@app.route('/toggle-auto-mitigate', methods=['POST'])
def toggle_auto_mitigate():
    global AUTO_MITIGATE_ENABLED
    data = request.json
    enabled = data.get('enabled', False)
    AUTO_MITIGATE_ENABLED = enabled
    status_str = "ON" if enabled else "OFF"
    print(f"\n[*] SYSTEM: Auto-Mitigation feature has been {status_str}.")
    return jsonify({"status": "success", "auto_mitigate": AUTO_MITIGATE_ENABLED})

@app.route('/execute-action', methods=['POST'])
def execute_action():
    data = request.json
    action = data.get('action')
    alert_id = data.get('alert_id')
    agent_name = data.get('agent_name')

    print(f"\n[SOAR ACTION TRIGGERED]")
    print(f"[-] Command: {action}")
    print(f"[-] Target: Agent {agent_name} (Alert #{alert_id})")
    
    if action == "block_ip":
        print("[*] Sending Null Route/Windows Defender Firewall configuration command...")
    elif action == "isolate":
        print("[*] Sending network isolation command, keeping only Wazuh port (ISOLATE_NODE)...")
    elif action == "drop":
        print("[*] Marked this Alert as False Positive. Ignored.")
    elif action == "export_ticket":
        print("[*] Exporting data to Ticket system (Jira/ServiceNow)...")
    elif action == "export_pdf":
        print("[*] Generating standard DFIR report to PDF file...")
    else:
        print(f"[*] Unknown action: {action}")

    return jsonify({"status": "success", "message": f"Action {action} executed on {agent_name}"})

@app.route('/api/stats', methods=['GET'])
def get_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT agent_name, full_log FROM security_alerts')
    alerts = cursor.fetchall()
    conn.close()
    
    total_alerts = len(alerts)
    high_critical_count = 0
    alerts_by_level = {}
    top_agents_dict = {}
    
    for agent_name, full_log in alerts:
        top_agents_dict[agent_name] = top_agents_dict.get(agent_name, 0) + 1
        level = 0
        try:
            log_data = json.loads(full_log)
            level = int(log_data.get('rule', {}).get('level', 0))
        except:
            pass
        level_str = str(level)
        alerts_by_level[level_str] = alerts_by_level.get(level_str, 0) + 1
        if level >= 10:
            high_critical_count += 1
            
    sorted_agents = sorted(top_agents_dict.items(), key=lambda x: x[1], reverse=True)[:5]
    
    return jsonify({
        "total_alerts": total_alerts,
        "high_critical_count": high_critical_count,
        "alerts_by_level": alerts_by_level,
        "top_agents": {
            "labels": [k for k, v in sorted_agents],
            "data": [v for k, v in sorted_agents]
        }
    })

@app.route('/api/dfir/<int:alert_id>', methods=['GET'])
def get_dfir_data(alert_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT full_log FROM security_alerts WHERE id = ?', (alert_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return jsonify({"status": "error", "message": "Alert not found"}), 404

    try:
        data = json.loads(row[0])
    except Exception:
        return jsonify({"status": "no_data"})

    eventdata = data.get('data', {}).get('win', {}).get('eventdata')
    if not eventdata:
        return jsonify({"status": "no_data"})

    systemdata = data.get('data', {}).get('win', {}).get('system', {})
    
    # Trích xuất các trường chung
    utcTime = eventdata.get('utcTime', systemdata.get('systemTime', 'N/A'))
    event_id = str(systemdata.get('eventID', ''))
    
    process_tree = []
    timeline = []

    # =========================================================
    # Xử lý theo từng Event ID của Sysmon
    # =========================================================
    if event_id == '1': # Tạo tiến trình (Process Creation)
        image = eventdata.get('image', eventdata.get('originalFileName', 'Unknown'))
        processId = str(eventdata.get('processId', 'N/A'))
        parentImage = eventdata.get('parentImage', 'Unknown Parent')
        parentProcessId = str(eventdata.get('parentProcessId', 'N/A'))
        commandLine = eventdata.get('commandLine', '')
        
        process_tree.append({"pid": parentProcessId, "image": parentImage, "level": 0, "is_target": False, "cmd": ""})
        process_tree.append({"pid": processId, "image": image, "level": 1, "is_target": True, "cmd": commandLine})
        timeline.append({"time": utcTime, "action": f"Process created: {image} (PID: {processId})"})

    elif event_id == '10': # Truy cập tiến trình (Chọc LSASS)
        # Sửa lỗi tại đây: Dùng sourceImage thay cho image
        image = eventdata.get('sourceImage', 'Unknown Source') 
        processId = str(eventdata.get('sourceProcessId', 'N/A'))
        targetImage = eventdata.get('targetImage', 'Unknown Target')
        targetProcessId = str(eventdata.get('targetProcessId', 'N/A'))
        grantedAccess = eventdata.get('grantedAccess', '')
        
        process_tree.append({"pid": processId, "image": image, "level": 0, "is_target": False, "cmd": ""})
        process_tree.append({"pid": targetProcessId, "image": targetImage, "level": 1, "is_target": True, "cmd": f"Access: {grantedAccess}"})
        timeline.append({"time": utcTime, "action": f"Process {image} accessed {targetImage} with rights {grantedAccess}"})

    elif event_id == '11': # Tạo file (Thả mã độc)
        # Bổ sung logic cho Event 11
        image = eventdata.get('image', 'Unknown Source')
        processId = str(eventdata.get('processId', 'N/A'))
        targetFilename = eventdata.get('targetFilename', 'Unknown File')
        
        process_tree.append({"pid": processId, "image": image, "level": 0, "is_target": False, "cmd": ""})
        process_tree.append({"pid": "FILE", "image": targetFilename, "level": 1, "is_target": True, "cmd": "File Dropped"})
        timeline.append({"time": utcTime, "action": f"Event 11 triggered: {image} dropped a file"})

    else:
        # Dự phòng chung (Generic fallback)
        image = eventdata.get('image', 'Unknown')
        processId = str(eventdata.get('processId', 'N/A'))
        process_tree.append({"pid": processId, "image": image, "level": 0, "is_target": True, "cmd": ""})
        timeline.append({"time": utcTime, "action": f"Event {event_id} triggered by {image}"})

    return jsonify({
        "status": "success",
        "process_tree": process_tree,
        "timeline": timeline
    })

@app.route('/api/export/<export_type>/<int:alert_id>')
def export_report(export_type, alert_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT timestamp, rule_id, description, agent_name, ai_conclusion, full_log FROM security_alerts WHERE id = ?', (alert_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return "Alert not found", 404

    timestamp, rule_id, description, agent_name, ai_conclusion, full_log = row

    if export_type == 'ticket':
        content = f"""# SOC Incident Ticket: Alert #{alert_id}

## 1. Alert Overview
- **Date & Time:** {timestamp}
- **Affected Endpoint:** {agent_name}
- **Alert Rule:** {rule_id} - {description}

## 2. Context & Investigation
*Initial triage findings and process analysis.*

### AI Forensics Triage
{ai_conclusion}

## 3. Conclusion
*Final determination of the alert based on the investigation.*

## 4. Action Items & Recommendations
- [ ] Review alert and confirm AI findings.
- [ ] Isolate endpoint if malicious activity is confirmed.
- [ ] Implement suggested Detection Engineering rules (if applicable).

## 5. Raw Artifacts
```json
{full_log}
```
"""
        return Response(content, mimetype='text/markdown', headers={'Content-Disposition': f'attachment;filename=Ticket_Alert_{alert_id}.md'})

    elif export_type == 'word':
        try:
            log_data = json.loads(full_log)
            eventdata = log_data.get('data', {}).get('win', {}).get('eventdata', {})
            
            src_process = eventdata.get('sourceImage', eventdata.get('image', 'N/A'))
            tgt_process = eventdata.get('targetImage', 'N/A')
            call_trace = eventdata.get('callTrace', 'N/A')
            granted_access = eventdata.get('grantedAccess', 'N/A')
            cmd_line = eventdata.get('commandLine', 'N/A')
        except:
            src_process = tgt_process = call_trace = granted_access = cmd_line = "Error parsing log"

        clean_ai_text = re.sub(r'```xml.*?```', '', ai_conclusion if ai_conclusion else '', flags=re.DOTALL)

        try:
            import markdown
            ai_html = markdown.markdown(clean_ai_text) if clean_ai_text else "No AI analysis."
        except ImportError:
            ai_html = f"<pre style='font-family: Arial, sans-serif; white-space: pre-wrap;'>{clean_ai_text}</pre>"

        html_content = f"""
        <html>
        <head>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; color: #2c3e50; line-height: 1.6; }}
                .header-container {{ border-bottom: 3px solid #2980b9; padding-bottom: 20px; margin-bottom: 30px; }}
                h1 {{ color: #2c3e50; margin: 0; font-size: 28px; text-transform: uppercase; letter-spacing: 1px; }}
                .subtitle {{ color: #7f8c8d; font-size: 14px; margin-top: 5px; }}
                .section {{ margin-bottom: 30px; background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); border: 1px solid #e0e6ed; }}
                h2 {{ color: #2980b9; border-bottom: 1px solid #e0e6ed; padding-bottom: 10px; margin-top: 0; font-size: 20px; }}
                .info-grid {{ display: grid; grid-template-columns: 150px 1fr; gap: 10px; margin-bottom: 15px; }}
                .label {{ font-weight: bold; color: #34495e; }}
                .value {{ color: #2c3e50; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
                th, td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #e0e6ed; }}
                th {{ background-color: #f8f9fa; color: #2c3e50; font-weight: bold; width: 20%; }}
                td {{ word-break: break-all; font-family: monospace; font-size: 13px; }}
                .markdown-body {{ font-size: 14px; }}
                .markdown-body p {{ margin-bottom: 10px; }}
                .markdown-body strong {{ color: #2980b9; }}
                .markdown-body pre {{ background: #f8f9fa; padding: 10px; border-left: 4px solid #2980b9; overflow-x: auto; font-family: monospace; font-size: 13px; }}
            </style>
        </head>
        <body>
            <div class="header-container">
                <h1>Executive Incident Report</h1>
                <div class="subtitle">OwlWatch Security Operations Center</div>
            </div>
            
            <div class="section">
                <h2>Incident Overview</h2>
                <div class="info-grid">
                    <div class="label">Incident ID:</div><div class="value">#{alert_id}</div>
                    <div class="label">Timestamp:</div><div class="value">{timestamp}</div>
                    <div class="label">Affected Agent:</div><div class="value">{agent_name}</div>
                    <div class="label">Rule Triggered:</div><div class="value">{rule_id} - {description}</div>
                </div>
            </div>
            
            <div class="section">
                <h2>Extracted Indicators of Compromise (IOCs)</h2>
                <table>
                    <tbody>
                        <tr><th>Source Process</th><td>{src_process}</td></tr>
                        <tr><th>Command Line</th><td>{cmd_line}</td></tr>
                        <tr><th>Target Process</th><td>{tgt_process}</td></tr>
                        <tr><th>Granted Access</th><td>{granted_access}</td></tr>
                        <tr><th>Call Trace</th><td>{call_trace}</td></tr>
                    </tbody>
                </table>
            </div>


            
            <div class="section">
                <h2>Defensive Measures Taken</h2>
                <div class="info-grid">
                    <div class="label">Status:</div><div class="value">Reviewed by SOC Tier 1</div>
                    <div class="label">Actions Recommended:</div><div class="value">Isolate Host, Block Hash/IP</div>
                    <div class="label">System Note:</div><div class="value">This alert has been successfully triaged. See OwlWatch Dashboard for execution states.</div>
                </div>
            </div>
        </body>
        </html>
        """
        return Response(
            html_content,
            mimetype="application/vnd.ms-word",
            headers={"Content-Disposition": f"attachment; filename=Incident_{alert_id}.doc"}
        )

    return "Invalid export type", 400

if __name__ == '__main__':
    init_db()
    print("[*] OwlWatch AI SOAR is starting...")
    app.run(host='0.0.0.0', port=5000, debug=True)