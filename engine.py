import time
import json
from collections import defaultdict
from typing import Dict, List, Any

class ThreatEngine:
    def __init__(self):
        # We will keep some state in memory for correlation across the last N seconds
        self.event_window = []
        self.ip_failed_logins = defaultdict(list)
        self.endpoint_connections = defaultdict(list)
        self.exfiltration_tracker = defaultdict(int)
        self.c2_connections = defaultdict(list)
        
        self.alert_history = []
        self.false_positive_threshold = 50000  # Threshold for large payload (e.g., admin transfer)
        
        # MITRE ATT&CK Mappings & Playbooks
        self.playbooks = {
            "Brute Force": {
                "mitre": "T1110.001 - Password Guessing",
                "action": "Automatically blocking IP at Edge Firewall. Issue password reset for targeted user."
            },
            "Lateral Movement": {
                "mitre": "T1021 - Remote Services",
                "action": "Isolating compromised endpoint from internal corporate network. Initiating memory dump."
            },
            "Data Exfiltration": {
                "mitre": "T1041 - Exfiltration Over C2 Channel",
                "action": "Terminating outbound connection. Suspending user account pending review."
            },
            "C2 Beaconing": {
                "mitre": "T1071.001 - Web Protocols",
                "action": "Blacklisting destination IP across all network egress points. Alerting Threat Intel team."
            }
        }

    def process_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Ingest a normalized event, update state, and check for threats.
        Returns a list of generated alerts.
        """
        current_time = time.time()
        self.event_window.append((current_time, event))
        
        # Cleanup old events (sliding window of 60 seconds)
        self.event_window = [(t, e) for t, e in self.event_window if current_time - t < 60]
        
        alerts = []
        layer = event.get('layer')
        
        # 1. BRUTE FORCE DETECTION (Endpoint / Application)
        if layer in ['endpoint', 'application'] and event.get('event_name') == 'failed_login':
            src_ip = event.get('src_ip')
            self.ip_failed_logins[src_ip].append(current_time)
            # Clean up old failed logins
            self.ip_failed_logins[src_ip] = [t for t in self.ip_failed_logins[src_ip] if current_time - t < 30]
            
            if len(self.ip_failed_logins[src_ip]) >= 5:
                # Trigger brute force
                explanation = f"Detected {len(self.ip_failed_logins[src_ip])} failed authentication attempts from {src_ip} within 30 seconds."
                alerts.append(self._generate_alert("Brute Force", "High", 0.95, explanation, False, event))
                self.ip_failed_logins[src_ip] = [] # Reset after alert
                
        # 2. LATERAL MOVEMENT (Network + Endpoint Correlation)
        if layer == 'network' and event.get('dst_port') in [22, 3389]: # SSH or RDP
            src_ip = event.get('src_ip')
            dst_ip = event.get('dst_ip')
            self.endpoint_connections[src_ip].append(dst_ip)
            
            unique_targets = set(self.endpoint_connections[src_ip])
            if len(unique_targets) >= 3:
                explanation = f"Host {src_ip} established admin connections (SSH/RDP) to {len(unique_targets)} different internal hosts recently."
                alerts.append(self._generate_alert("Lateral Movement", "Critical", 0.88, explanation, False, event))
                self.endpoint_connections[src_ip] = []

        # 3. DATA EXFILTRATION & FALSE POSITIVE (Network / App)
        if layer == 'network' and event.get('payload_size', 0) > 10000:
            src_ip = event.get('src_ip')
            user = event.get('user', 'unknown')
            self.exfiltration_tracker[src_ip] += event.get('payload_size', 0)
            
            if self.exfiltration_tracker[src_ip] > 50000:
                is_admin = user == 'admin_service'
                false_positive = is_admin
                
                confidence = 0.4 if is_admin else 0.92
                severity = "Low" if is_admin else "High"
                explanation_prefix = "POTENTIAL FALSE POSITIVE: " if is_admin else ""
                reasoning = f"{explanation_prefix}Host {src_ip} transferred {self.exfiltration_tracker[src_ip]} bytes externally."
                if is_admin:
                    reasoning += " However, user is 'admin_service' performing known bulk backup tasks."
                
                alerts.append(self._generate_alert("Data Exfiltration", severity, confidence, reasoning, false_positive, event))
                self.exfiltration_tracker[src_ip] = 0

        # 4. C2 BEACONING (Network)
        if layer == 'network' and event.get('payload_size', 0) < 500 and event.get('dst_ip', '').startswith("192.168.") == False:
            src_ip = event.get('src_ip')
            dst_ip = event.get('dst_ip')
            self.c2_connections[(src_ip, dst_ip)].append(current_time)
            
            times = self.c2_connections[(src_ip, dst_ip)]
            if len(times) >= 4:
                # Check if periodic (variance between intervals is very low)
                intervals = [times[i] - times[i-1] for i in range(1, len(times))]
                avg_interval = sum(intervals) / len(intervals)
                variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals) if intervals else 0
                
                # If variance is low, it's highly periodic
                if variance < 2.0:
                    explanation = f"Highly periodic low-volume traffic detected from {src_ip} to external IP {dst_ip}. Average interval: {avg_interval:.2f}s."
                    alerts.append(self._generate_alert("C2 Beaconing", "Critical", 0.98, explanation, False, event))
                    self.c2_connections[(src_ip, dst_ip)] = []
                    
        return alerts

    def _generate_alert(self, threat_type: str, severity: str, confidence: float, explanation: str, false_positive: bool, trigger_event: dict) -> dict:
        playbook = self.playbooks.get(threat_type, {})
        alert = {
            "id": f"ALRT-{int(time.time()*1000)}",
            "timestamp": time.time(),
            "threat_type": threat_type,
            "severity": severity,
            "confidence": confidence,
            "explanation": explanation,
            "is_false_positive": false_positive,
            "mitre_technique": playbook.get("mitre", "Unknown"),
            "recommended_action": playbook.get("action", "Manual review required."),
            "trigger_event": trigger_event
        }
        self.alert_history.append(alert)
        return alert

engine = ThreatEngine()
