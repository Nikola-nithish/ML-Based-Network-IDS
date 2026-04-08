import sys
import json
import pandas as pd
import joblib
import numpy as np
import time
import threading
import queue
from collections import deque
import subprocess
import os
import hashlib

# --- CONFIGURATION ---
MODEL_PATH = "models/rf_model.pkl"
LABEL_ENC_PATH = "models/label_encoder.pkl"
COLS_PATH = "models/model_columns.pkl"

# Dynamic Configuration

CONFIG = {
    "WHITELIST_IPS": ["10.106.222.64", "127.0.0.1", "::1"],
    "WINDOW_SECONDS": 2.0,
    "DDoS_THRESHOLD_COUNT": 150,
    "CONFIDENCE_THRESHOLD": 0.60,
    "PORT_SCAN_THRESHOLD": 15,    # Alert if >15 distinct ports are hit
    "PORT_SCAN_WINDOW": 3.0,      # within a 3 second window
    "IGNORE_PORTS": [53, 5353, 1900, 5355, 137, 138, 67, 68], # Ignore noisy background protocols (DNS, mDNS, SSDP, DHCP)
    "IGNORE_BROADCAST": True      # Ignore multicast/broadcast chatter
}

# Global Queue & History
alert_queue = queue.Queue()
alert_history = deque(maxlen=1000)


def calculate_file_hash(filepath):
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except:
        return "N/A (Live Stream)"

# --- HEURISTIC TRACKERS ---

class PortScanTracker:
    def __init__(self):
        # Structure: { src_ip: {"ports": {80, 443, 22}, "first_seen": timestamp} }
        self.tracker = {}

    def add_packet(self, src_ip, dst_port, timestamp):
        if src_ip not in self.tracker:
            self.tracker[src_ip] = {"ports": set([dst_port]), "first_seen": timestamp}
        else:
            self.tracker[src_ip]["ports"].add(dst_port)

        tracked_ports = self.tracker[src_ip]["ports"]
        
        # Check if threshold is breached
        if len(tracked_ports) > CONFIG["PORT_SCAN_THRESHOLD"]:
            time_elapsed = timestamp - self.tracker[src_ip]["first_seen"]
            if time_elapsed <= CONFIG["PORT_SCAN_WINDOW"]:
                # Trigger alert and reset the tracker for this IP
                del self.tracker[src_ip]
                return f"Aggressive Scan: {len(tracked_ports)} ports in {time_elapsed:.1f}s"
            else:
                # Window expired but threshold just met, reset tracking window
                self.tracker[src_ip] = {"ports": set([dst_port]), "first_seen": timestamp}
        
        return None

    def cleanup(self, current_time):
        """Removes old state to prevent memory leaks from benign traffic"""
        stale_ips = [ip for ip, data in self.tracker.items() 
                     if current_time - data["first_seen"] > CONFIG["PORT_SCAN_WINDOW"]]
        for ip in stale_ips:
            del self.tracker[ip]


class TrafficWindow:
    def __init__(self):
        self.timestamps = deque()
        self.syn_count = 0

    def add_packet(self, timestamp, state):
        self.timestamps.append({"t": timestamp, "state": state})
        if state == "S0":
            self.syn_count += 1

        while self.timestamps:
            if timestamp - self.timestamps[0]["t"] > CONFIG["WINDOW_SECONDS"]:
                removed = self.timestamps.popleft()
                if removed["state"] == "S0":
                    self.syn_count -= 1
            else:
                break

    def check_ddos(self):
        total_count = len(self.timestamps)
        if total_count > CONFIG["DDoS_THRESHOLD_COUNT"]:
            if self.syn_count / total_count > 0.5:
                return f"DDoS (SYN Flood) - {total_count} pkts/2s"
            return f"DDoS (Volumetric) - {total_count} pkts/2s"
        return None

# --- ML LOADING & PROCESSING ---

def load_models():
    try:
        rf = joblib.load(MODEL_PATH)
        le = joblib.load(LABEL_ENC_PATH)
        cols = joblib.load(COLS_PATH)
        return rf, le, cols
    except Exception as e:
        print(f"❌ Error loading models: {e}")
        return None, None, None


def process_flow(df, rf, le, cols):
    try:
        probs = rf.predict_proba(df)[0]
        max_prob = np.max(probs)
        pred_idx = np.argmax(probs)
        label = le.inverse_transform([pred_idx])[0]

        threshold = CONFIG["CONFIDENCE_THRESHOLD"]
        if label == "PortScan":
            threshold = 0.35

        if max_prob < threshold:
            return "BENIGN"

        return label
    except:
        return "Unknown"


def start_nids_engine():
    rf, le, cols = load_models()
    if not rf:
        return

    window = TrafficWindow()
    scan_tracker = PortScanTracker()
    recent_specific_alerts = {}
    
    loop_counter = 0

    print("🚀 NIDS Engine Started. Monitoring conn.log...")
    try:
        proc = subprocess.Popen(
            ["tail", "-F", "conn.log"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        while True:
            line = proc.stdout.readline()
            if not line:
                break

            try:
                line_str = line.decode("utf-8").strip()
                if not line_str:
                    continue

                data = json.loads(line_str)
                src = data.get("id.orig_h")
                dst = data.get("id.resp_h")
                dst_port = data.get("id.resp_p")  # Extract destination port for tracking
                proto = data.get("proto")
                service = data.get("service") or "unknown"

                log_event = {
                    "type": "LOG",
                    "timestamp": time.strftime("%H:%M:%S"),
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "service": service,
                    "info": f"{data.get('orig_bytes', 0)} bytes | {data.get('conn_state')}",
                }
                
                # --- NOISE FILTERING ---
                # Skip broadcast/multicast and noisy ports before adding to queue or ML
                is_broadcast = dst and (str(dst).startswith("224.") or str(dst).startswith("ff02") or str(dst) == "255.255.255.255")
                is_noisy_port = dst_port in CONFIG.get("IGNORE_PORTS", [])
                
                if (CONFIG.get("IGNORE_BROADCAST") and is_broadcast) or is_noisy_port:
                    continue # Drop noisy background packets completely
                
                alert_queue.put(log_event)

                if src in CONFIG["WHITELIST_IPS"]:
                    continue

                now = time.time()
                loop_counter += 1
                
                # Cleanup old scan tracker entries periodically to save memory
                if loop_counter % 200 == 0:
                    scan_tracker.cleanup(now)

                # Cooldown check: prevent alerting on the same IP too frequently
                if src in recent_specific_alerts and (now - recent_specific_alerts[src] < 5.0):
                    # Still add to DDoS window to prevent floods from going unnoticed after cooldown
                    window.add_packet(now, data.get("conn_state"))
                    continue

                # ==========================================
                # LAYER 1: HEURISTICS (Port Scan Tracker)
                # ==========================================
                if dst_port is not None:
                    scan_alert_msg = scan_tracker.add_packet(src, dst_port, now)
                    if scan_alert_msg:
                        alert = {
                            "timestamp": time.strftime("%H:%M:%S"),
                            "type": "PortScan",
                            "subtype": scan_alert_msg,
                            "src": src,
                            "dst": "Multiple",
                            "conf": "Heuristic 100%"
                        }
                        alert_queue.put(alert)
                        alert_history.append(alert)
                        recent_specific_alerts[src] = now
                        continue  # Skip ML overhead if we already know it's a scan

                # ==========================================
                # LAYER 2: MACHINE LEARNING
                # ==========================================
                df = pd.DataFrame([data])
                expected_cats = ["proto", "service", "conn_state", "history"]
                for col in expected_cats:
                    if col not in df.columns:
                        df[col] = "unknown"
                    else:
                        df[col] = df[col].fillna("unknown")

                drop_cols = [
                    "ts", "uid", "id.orig_h", "id.orig_p", 
                    "id.resp_h", "id.resp_p", "local_orig", "local_resp",
                ]
                df = df.drop(
                    columns=[c for c in drop_cols if c in df.columns], errors="ignore"
                )
                df.fillna(0, inplace=True)
                df = pd.get_dummies(df, columns=expected_cats)
                df = df.reindex(columns=cols, fill_value=0)

                label = process_flow(df, rf, le, cols)

                if label != "BENIGN":
                    alert = {
                        "timestamp": time.strftime("%H:%M:%S"),
                        "type": label,
                        "subtype": "ML Detection",
                        "src": src,
                        "dst": dst,
                        "conf": "High",
                    }
                    alert_queue.put(alert)
                    alert_history.append(alert)
                    recent_specific_alerts[src] = now
                    continue

                # ==========================================
                # LAYER 3: DDoS WINDOW UPDATE & CHECK
                # ==========================================
                window.add_packet(now, data.get("conn_state"))

                ddos_alert = window.check_ddos()
                if ddos_alert:
                    alert = {
                        "timestamp": time.strftime("%H:%M:%S"),
                        "type": "DDoS",
                        "subtype": ddos_alert,
                        "src": src,
                        "dst": dst,
                        "conf": "100%",
                    }
                    alert_queue.put(alert)
                    alert_history.append(alert)
                    recent_specific_alerts[src] = now

            except json.JSONDecodeError:
                pass
            except Exception as e:
                pass

    except Exception as e:
        print(f"Critical NIDS Error: {e}")
