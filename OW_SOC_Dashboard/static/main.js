function mockAdvancedDFIR() {
            let out = document.getElementById('dfir-cmd-output');
            out.innerHTML = `<div class="t-line mt-2"><span style="color: var(--warning-yel); font-weight: bold;">> [SYS] COMMAND QUEUED: Awaiting Endpoint EDR Integration to execute remote forensic artifact collection...</span></div>`;
        }

        // Logic chuyển tab

// =========================================================
// Đồng hồ góc phải
// =========================================================
        function tick() {
            document.getElementById('clock').textContent = new Date().toTimeString().slice(0, 8);
        }
        tick(); setInterval(tick, 1000);

        // =========================================================
// Xử lý Tabs trong Offcanvas
// =========================================================
        function switchTab(tabId, btn) {
            document.querySelectorAll('.offcanvas .tab-content').forEach(t => t.style.display = 'none');
            document.querySelectorAll('.offcanvas .c2-tab').forEach(t => t.classList.remove('active'));
            document.getElementById('tab-' + tabId).style.display = 'block';
            btn.classList.add('active');
        }

        // Logic chuyển tab cho Main Wrapper
        function switchMainTab(tabId, btn) {
            document.querySelectorAll('.owlwatch-root > .tab-row .c2-tab').forEach(t => t.classList.remove('active'));
            btn.classList.add('active');
            
            if(tabId === 'overview') {
                document.getElementById('main-overview').style.display = 'block';
                document.getElementById('main-alerts').style.display = 'none';
                loadDashboardStats();
            } else {
                document.getElementById('main-overview').style.display = 'none';
                document.getElementById('main-alerts').style.display = 'flex';
            }
        }

        let levelChartInstance = null;
        let agentChartInstance = null;

        function loadDashboardStats() {
            fetch('/api/stats')
                .then(res => res.json())
                .then(data => {
                    document.getElementById('stat-total').innerText = data.total_alerts;
                    document.getElementById('stat-critical').innerText = data.high_critical_count;
                    document.getElementById('stat-top-node').innerText = data.top_agents.labels.length > 0 ? data.top_agents.labels[0] : 'N/A';
                    
                    const ctxLevel = document.getElementById('levelChart').getContext('2d');
                    const levelLabels = Object.keys(data.alerts_by_level);
                    const levelData = Object.values(data.alerts_by_level);
                    
                    const levelColors = levelLabels.map(l => {
                        const lvl = parseInt(l);
                        if (lvl >= 12) return '#ff3366';
                        if (lvl >= 10) return '#ff8800';
                        if (lvl >= 5) return '#ffcc00';
                        return '#00f0ff';
                    });
                    
                    if (levelChartInstance) levelChartInstance.destroy();
                    levelChartInstance = new Chart(ctxLevel, {
                        type: 'doughnut',
                        data: {
                            labels: levelLabels.map(l => 'Level ' + l),
                            datasets: [{
                                data: levelData,
                                backgroundColor: levelColors,
                                borderColor: '#060b10',
                                borderWidth: 2
                            }]
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            plugins: {
                                legend: { position: 'right', labels: { color: '#4a7b9c', font: { family: "'Share Tech Mono', monospace" } } }
                            }
                        }
                    });
                    
                    const ctxAgent = document.getElementById('agentChart').getContext('2d');
                    if (agentChartInstance) agentChartInstance.destroy();
                    agentChartInstance = new Chart(ctxAgent, {
                        type: 'bar',
                        data: {
                            labels: data.top_agents.labels,
                            datasets: [{
                                label: 'Alerts',
                                data: data.top_agents.data,
                                backgroundColor: '#00f0ff',
                                borderColor: '#0088aa',
                                borderWidth: 1
                            }]
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            scales: {
                                y: {
                                    beginAtZero: true,
                                    grid: { color: '#0c314a' },
                                    ticks: { color: '#4a7b9c', stepSize: 1 }
                                },
                                x: {
                                    grid: { display: false },
                                    ticks: { color: '#4a7b9c' }
                                }
                            },
                            plugins: {
                                legend: { display: false }
                            }
                        }
                    });
                })
                .catch(err => console.error("Failed to load stats:", err));
        }

        // Tải dữ liệu ban đầu
        loadDashboardStats();

        // =========================================================
        // Khởi tạo Offcanvas
        // =========================================================
        const alertPanel = new bootstrap.Offcanvas(document.getElementById('alertDetailPanel'));

        let currentAlertId = null;
        let currentAgentName = null;

        // =========================================================
        // Đổ dữ liệu khi click dòng
        // =========================================================
        function openAlertPanel(id, time, rule, agent, desc, ai_status) {
            currentAlertId = id;
            currentAgentName = agent;
            document.getElementById('panelAlertTime').innerText = time;
            document.getElementById('panelAlertAgent').innerText = agent;
            document.getElementById('panelAlertDesc').innerText = desc;

            let rawMarkdown = document.getElementById('ai-raw-' + id).innerText;
            let rawLogStr = document.getElementById('log-raw-' + id).innerText;
            let vtScore = "N/A";

            // Render chuỗi JSON thô
            try {
                let jsonLog = JSON.parse(rawLogStr);
                document.getElementById('panelRawLog').innerText = JSON.stringify(jsonLog, null, 2);
                if (jsonLog.threat_intel && jsonLog.threat_intel.vt_score) {
                    vtScore = jsonLog.threat_intel.vt_score;
                }
            } catch (e) {
                document.getElementById('panelRawLog').innerText = rawLogStr;
            }

            let vtScoreEl = document.getElementById('vt-score-display');
            vtScoreEl.innerText = vtScore + " ENGINES DETECTED";
            if (vtScore !== "0/0" && vtScore !== "N/A" && vtScore !== "VT Error") {
                vtScoreEl.className = "status-err fw-bold ms-2";
            } else {
                vtScoreEl.className = "status-ok fw-bold ms-2";
            }

            // =========================================================
            // Logic AI Tab
            // =========================================================
            const btnAiIntel = document.querySelector('.c2-tab[onclick*="ai-intel"]');
            const tabAiIntel = document.getElementById('tab-ai-intel');
            const tabRawData = document.getElementById('tab-raw-data');
            const btnRawData = document.querySelector('.c2-tab[onclick*="raw-data"]');

            if (ai_status === 'Analyzed') {
                btnAiIntel.style.display = 'inline-block';
                
                // STAGE 6: Kỹ thuật phát hiện (Detection Engineering)
                const xmlMatch = rawMarkdown.match(/```xml\n([\s\S]*?)```/);
                let panelRule = document.getElementById('panelSuggestedRule');
                if (xmlMatch && xmlMatch[1]) {
                    panelRule.style.display = 'block';
                    document.getElementById('ruleCodeBlock').innerText = xmlMatch[1].trim();
                    
                    document.getElementById('btnCopyRule').onclick = function() {
                        let textarea = document.createElement('textarea');
                        textarea.value = xmlMatch[1].trim();
                        document.body.appendChild(textarea);
                        textarea.select();
                        try {
                            document.execCommand('copy');
                            this.innerText = '> COPIED!';
                            setTimeout(() => this.innerText = '> COPY RULE', 2000);
                        } catch(e) {
                            console.error('Copy failed', e);
                        }
                        document.body.removeChild(textarea);
                    };
                } else {
                    panelRule.style.display = 'none';
                }

                const cleanText = rawMarkdown.replace(/```xml\n[\s\S]*?```/, '');
                document.getElementById('panelAiContent').innerHTML = marked.parse(cleanText);

                switchTab('ai-intel', btnAiIntel);
            } else {
                btnAiIntel.style.display = 'none'; // Giấu nút AI đi
                switchTab('raw-data', btnRawData); // Tự động nhảy sang tab Raw Log
            }

            // =========================================================
            // Logic DFIR Tab
            // =========================================================
            document.getElementById('dfir-process-tree').innerHTML = '<div class="t-line"><span class="t-time">[SYS]</span> <span class="t-info">Loading forensic data...</span></div>';
            document.getElementById('dfir-timeline').innerHTML = '<div class="t-line"><span class="t-time">[SYS]</span> <span class="t-info">Loading forensic data...</span></div>';

            fetch('/api/dfir/' + id)
                .then(res => res.json())
                .then(data => {
                    if (data.status === 'no_data') {
                        let noDataHtml = '<div class="t-line"><span class="t-time">[SYS]</span> <span class="t-info" style="color: var(--danger-red);">No advanced process tracing data available for this alert type.</span></div>';
                        document.getElementById('dfir-process-tree').innerHTML = noDataHtml;
                        document.getElementById('dfir-timeline').innerHTML = noDataHtml;
                    } else {
                        // Cây tiến trình (Process Tree)
                        let treeHtml = '';
                        data.process_tree.forEach(node => {
                            let indent = node.level > 0 ? `ms-${node.level * 3} border-start border-secondary ps-2` : '';
                            let symbol = node.level > 0 ? '↳ ' : '';
                            let colorClass = node.is_target ? 'text-danger fw-bold' : '';
                            let cmd = node.cmd ? ` [${node.cmd}]` : '';
                            treeHtml += `<div class="${indent} ${colorClass}">${symbol}<span class="t-time">PID:${node.pid}</span> ${node.image}${cmd}</div>`;
                        });
                        document.getElementById('dfir-process-tree').innerHTML = treeHtml;

                        // Dòng thời gian (Timeline)
                        let timeHtml = '';
                        data.timeline.forEach(item => {
                            timeHtml += `<div><span class="t-time">${item.time}</span> <span style="color: var(--neon-blue);">${item.action}</span></div>`;
                        });
                        document.getElementById('dfir-timeline').innerHTML = timeHtml;
                    }
                })
                .catch(err => {
                    let errHtml = '<div class="t-line"><span class="t-time">[SYS]</span> <span class="t-info" style="color: var(--danger-red);">Failed to fetch DFIR data.</span></div>';
                    document.getElementById('dfir-process-tree').innerHTML = errHtml;
                    document.getElementById('dfir-timeline').innerHTML = errHtml;
                });

            alertPanel.show();
        }

        // =========================================================
        // Xử lý các nút SOAR Actions
        // =========================================================
        function executeAction(actionType) {
            if (!currentAlertId || !currentAgentName) {
                alert("Please select an alert first!");
                return;
            }

            if (!confirm(`Confirm execution of action [${actionType}] on Agent [${currentAgentName}]?`)) {
                return;
            }

            fetch('/execute-action', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: actionType,
                    alert_id: currentAlertId,
                    agent_name: currentAgentName
                })
            })
                .then(res => res.json())
                .then(data => {
                    alert(data.message);
                })
                .catch(err => {
                    console.error("Error executing action:", err);
                    alert("Error connecting to server.");
                });
        }

        // =========================================================
        // Xử lý nút Auto-Mitigate Toggle
        // =========================================================
        document.getElementById('autoMitigateSwitch').addEventListener('change', function (e) {
            let isEnabled = e.target.checked;
            fetch('/toggle-auto-mitigate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ enabled: isEnabled })
            })
                .then(res => res.json())
                .then(data => {
                    console.log("Auto-Mitigate State:", data.auto_mitigate);
                })
                .catch(err => {
                    console.error("Error changing Auto-Mitigate state:", err);
                    e.target.checked = !isEnabled; // Khôi phục trạng thái (Rollback)
                });
        });

