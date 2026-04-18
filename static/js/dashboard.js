document.addEventListener("DOMContentLoaded", () => {
    const ws = new WebSocket(`ws://${location.host}/ws`);
    
    const epsVal = document.getElementById("eps-val");
    const totalVal = document.getElementById("total-val");
    const criticalVal = document.getElementById("critical-val");
    const alertsContainer = document.getElementById("alerts-container");
    const playbookContent = document.getElementById("playbook-content");
    const alertTemplate = document.getElementById("alert-template");
    
    let criticalCount = 0;
    const alertsData = {}; // Store alert objects by ID

    ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        
        if (msg.type === "metrics") {
            epsVal.textContent = msg.data.eps;
            totalVal.textContent = msg.data.total;
        } 
        else if (msg.type === "alert") {
            addAlert(msg.data);
        }
        else if (msg.type === "history") {
            msg.data.forEach(a => addAlert(a));
        }
    };

    function addAlert(alert) {
        // Clear empty state
        const emptyState = alertsContainer.querySelector('.empty-state');
        if (emptyState) emptyState.remove();

        alertsData[alert.id] = alert;

        if (alert.severity === "Critical") {
            criticalCount++;
            criticalVal.textContent = criticalCount;
        }

        const clone = alertTemplate.content.cloneNode(true);
        const card = clone.querySelector('.alert-card');
        
        card.setAttribute("data-id", alert.id);
        card.setAttribute("data-severity", alert.severity);
        if (alert.is_false_positive) {
            card.setAttribute("data-false", "true");
        }

        const timeStr = new Date(alert.timestamp * 1000).toLocaleTimeString();
        
        card.querySelector('.severity-badge').textContent = alert.is_false_positive ? "FALSE POSITIVE" : alert.severity;
        card.querySelector('.alert-time').textContent = timeStr;
        card.querySelector('.threat-title').textContent = alert.threat_type;
        card.querySelector('.threat-summary').textContent = alert.explanation;
        card.querySelector('.mitre-tag').textContent = alert.mitre_technique;
        
        card.addEventListener('click', () => selectAlert(alert.id, card));

        alertsContainer.prepend(card);
    }

    function selectAlert(id, cardElement) {
        document.querySelectorAll('.alert-card').forEach(c => c.classList.remove('selected'));
        cardElement.classList.add('selected');

        const alert = alertsData[id];
        const timeStr = new Date(alert.timestamp * 1000).toLocaleString();

        const fpWarning = alert.is_false_positive 
            ? `<div class="pb-reasoning" style="border-color: var(--false-pos); color: var(--false-pos); margin-bottom: 1rem;">
                 ⚠️ SYSTEM NOTE: This behavior matches admin profile signatures. Flagged as False Positive.
               </div>`
            : '';

        playbookContent.innerHTML = `
            <div class="playbook-card">
                <div class="pb-header">
                    <h3 style="color: ${alert.severity === 'Critical' ? 'var(--severity-critical)' : 'white'}">${alert.threat_type}</h3>
                    <div class="pb-meta">
                        <span>ID: ${alert.id}</span>
                        <span>Detected: ${timeStr}</span>
                    </div>
                </div>
                ${fpWarning}
                <div class="pb-section">
                    <h4>AI Reasoning Context</h4>
                    <div class="pb-reasoning">${alert.explanation}</div>
                </div>
                <div class="pb-section">
                    <h4>Dynamic Mitigation Playbook</h4>
                    <div class="pb-action">${alert.recommended_action}</div>
                </div>
                <div class="pb-section">
                    <h4>MITRE ATT&CK Mapping</h4>
                    <div class="pb-action" style="border-color: var(--accent-cyan)">${alert.mitre_technique}</div>
                </div>
                <div class="pb-section">
                    <h4>Raw Telemetry Event</h4>
                    <div class="pb-raw mono">${JSON.stringify(alert.trigger_event, null, 2)}</div>
                </div>
            </div>
        `;
    }
});
