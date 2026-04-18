import asyncio
import httpx
import random
import time
import uuid

API_URL = "http://localhost:8000/api/ingest_batch"

# Pools for normal generation
IPS = [f"192.168.1.{i}" for i in range(10, 200)]
PORTS = [80, 443, 53, 8080, 22, 3389]
USERS = [f"user_{i}" for i in range(1, 50)] + ["admin_service"]

async def generate_normal_traffic(batch_size=50):
    events = []
    for _ in range(batch_size):
        layer = random.choice(['network', 'endpoint', 'application'])
        if layer == 'network':
            events.append({
                "layer": "network",
                "src_ip": random.choice(IPS),
                "dst_ip": f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
                "dst_port": random.choice(PORTS),
                "payload_size": random.randint(100, 1500),
                "protocol": "TCP"
            })
        elif layer == 'endpoint':
            events.append({
                "layer": "endpoint",
                "src_ip": random.choice(IPS),
                "process_name": random.choice(["chrome.exe", "svchost.exe", "word.exe"]),
                "user": random.choice(USERS),
                "event_name": random.choice(["process_start", "file_read", "login_success"])
            })
        else:
            events.append({
                "layer": "application",
                "src_ip": random.choice(IPS),
                "endpoint": random.choice(["/login", "/api/data", "/home"]),
                "status_code": random.choice([200, 200, 200, 404, 500]),
                "user_agent": "Mozilla/5.0",
                "payload_size": random.randint(500, 5000)
            })
    return events

# Active Attack Generation Functions

def gen_brute_force():
    attacker = "192.168.1.99"
    return [{"layer": "endpoint", "src_ip": attacker, "event_name": "failed_login"} for _ in range(6)]

def gen_lateral_movement():
    attacker = "192.168.1.101"
    targets = ["192.168.1.200", "192.168.1.201", "192.168.1.202"]
    return [{"layer": "network", "src_ip": attacker, "dst_ip": t, "dst_port": 22} for t in targets]

def gen_data_exfiltration():
    # Bad actor exfiltration
    return [{"layer": "network", "src_ip": "192.168.1.55", "user": "user_22", "payload_size": 25000, "dst_ip": "1.2.3.4"}]

def gen_c2_beacon():
    # C2
    return [{"layer": "network", "src_ip": "192.168.1.77", "dst_ip": "185.20.10.5", "payload_size": 150, "dst_port": 443}]

def gen_false_positive():
    return [{"layer": "network", "src_ip": "192.168.1.5", "user": "admin_service", "payload_size": 60000, "dst_ip": "10.0.0.5"}]

async def simulate(mode="stress"):
    async with httpx.AsyncClient() as client:
        print("🚀 Starting High-Speed Threat Simulation Engine...")
        scenario_timers = {
            "brute_force": time.time(),
            "lateral_movement": time.time() + 10,
            "data_exfil": time.time() + 20,
            "c2_beacon": time.time(),
            "false_pos": time.time() + 15
        }
        
        while True:
            batch = await generate_normal_traffic(100) # Generating batches to hit 500+ ev/s
            
            now = time.time()
            if now - scenario_timers["brute_force"] > 45:
                print("💥 Injecting Brute Force...")
                batch.extend(gen_brute_force())
                scenario_timers["brute_force"] = now

            if now - scenario_timers["lateral_movement"] > 60:
                print("💥 Injecting Lateral Movement...")
                batch.extend(gen_lateral_movement())
                scenario_timers["lateral_movement"] = now
                
            if now - scenario_timers["data_exfil"] > 75:
                # Need multiple events to hit the 50k threshold
                print("💥 Injecting Data Exfiltration...")
                batch.extend(gen_data_exfiltration() * 3) 
                scenario_timers["data_exfil"] = now
                
            if now - scenario_timers["c2_beacon"] > 10:
                print("📡 Injecting C2 Beacon pip...")
                batch.extend(gen_c2_beacon())
                scenario_timers["c2_beacon"] = now
                
            if now - scenario_timers["false_pos"] > 90:
                print("⚠️ Injecting False Positive Admin Traffic...")
                batch.extend(gen_false_positive())
                scenario_timers["false_pos"] = now

            try:
                await client.post(API_URL, json=batch, timeout=2.0)
            except Exception as e:
                pass # Server might not be up yet
                
            await asyncio.sleep(0.2) # ~500 events per second (100 * 5)

if __name__ == "__main__":
    asyncio.run(simulate())
