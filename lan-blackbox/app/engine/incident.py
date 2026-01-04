import json
import sqlite3
from datetime import datetime, timedelta
from app.engine.scoring import score_suspects
from app.engine.devices import get_device_name

class IncidentEngine:
    def __init__(self, db_path, config):
        self.db_path = db_path
        self.config = config
        self.current_incident = None

    def check_for_incident(self):
        """Checks all data sources for incident triggers."""
        triggers = []
        
        # --- Gateway Loss Check ---
        gw_loss_pct = self.get_gateway_loss()
        if gw_loss_pct is not None and gw_loss_pct >= self.config['incident_thresholds']['gw_loss_trigger_pct']:
            triggers.append(f"Gateway loss at {gw_loss_pct:.1f}%")

        # --- DNS Failure Check ---
        dns_fails = self.get_dns_failures()
        if dns_fails >= self.config['incident_thresholds']['dns_fail_trigger_count']:
            triggers.append(f"{dns_fails} DNS failures")

        # --- mDNS Rate Check ---
        mdns_pps = self.get_mdns_rate()
        if mdns_pps is not None:
            if mdns_pps >= self.config['incident_thresholds']['mdns_rate_high_pps']:
                triggers.append(f"mDNS flood at {mdns_pps:.1f} pps")
            elif mdns_pps <= self.config['incident_thresholds']['mdns_rate_low_pps']:
                triggers.append(f"mDNS collapse at {mdns_pps:.1f} pps")

        # --- ARP Churn Check ---
        arp_changes = self.get_arp_churn()
        if arp_changes >= self.config['incident_thresholds']['arp_changes_trigger']:
            triggers.append(f"High ARP churn: {arp_changes} events")

        # --- Wi-Fi Deauth Check ---
        deauth_count = self.get_wifi_events()
        if deauth_count >= self.config['incident_thresholds']['wifi_deauth_burst_trigger']:
            triggers.append(f"Wi-Fi deauth burst: {deauth_count} events")

        # --- System Health Check (Router) ---
        system_events = self.get_system_health_events()
        if system_events:
            triggers.append(f"Router Health Alert: {', '.join(system_events)}")

        # --- DHCP Storm Check ---
        dhcp_storms = self.get_dhcp_storms()
        for mac, count in dhcp_storms:
            name = get_device_name(self.db_path, mac)
            triggers.append(f"DHCP Storm: {name} ({count} events/min)")

        # --- DHCP Rejection Check ---
        dhcp_naks = self.get_dhcp_naks()
        for mac in dhcp_naks:
            name = get_device_name(self.db_path, mac)
            triggers.append(f"DHCP Rejection (NAK): {name}")

        if triggers and not self.current_incident:
            self.start_incident(triggers)
        elif not triggers and self.current_incident:
            self.end_incident()
    
    def get_gateway_loss(self):
        """Calculates gateway packet loss over the configured window."""
        window_start = datetime.utcnow() - timedelta(seconds=self.config['incident_thresholds']['gw_loss_window_sec'])
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT AVG(loss_pct) FROM ping_samples WHERE target = ? AND ts >= ?",
                (self.config['network']['gateway_ip'], window_start.isoformat())
            )
            result = cursor.fetchone()
        return result[0] if result and result[0] is not None else 0

    def get_dns_failures(self):
        """Counts DNS failures in the last window."""
        window_start = datetime.utcnow() - timedelta(seconds=self.config['sampling']['dns_interval_sec'] * 5)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT COUNT(*) FROM dns_samples WHERE ok = 0 AND ts >= ?",
                (window_start.isoformat(),)
            )
            result = cursor.fetchone()
        return result[0] if result else 0

    def get_mdns_rate(self):
        """Gets the average mDNS PPS in the last sample window."""
        window_start = datetime.utcnow() - timedelta(seconds=self.config['sampling']['mdns_sample_window_sec'] * 2)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT AVG(pps) FROM mdns_samples WHERE ts >= ?",
                (window_start.isoformat(),)
            )
            result = cursor.fetchone()
        return result[0] if result and result[0] is not None else None

    def get_arp_churn(self):
        """Counts ARP change events in the last 60 seconds."""
        window_start = datetime.utcnow() - timedelta(seconds=60)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT COUNT(*) FROM arp_events WHERE ts >= ? AND event_type != 'new'",
                (window_start.isoformat(),)
            )
            result = cursor.fetchone()
        return result[0] if result else 0

    def get_wifi_events(self):
        """Counts Wi-Fi deauth/disassoc events in the last 60 seconds."""
        window_start = datetime.utcnow() - timedelta(seconds=60)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT COUNT(*) FROM wifi_events WHERE ts >= ? AND (event_type = 'deauth' OR event_type = 'disassoc')",
                (window_start.isoformat(),)
            )
            result = cursor.fetchone()
        return result[0] if result else 0

    def get_system_health_events(self):
        """Checks for critical system health events in the last 60 seconds."""
        window_start = datetime.utcnow() - timedelta(seconds=60)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            # We look for unique event types that occurred
            cursor.execute(
                "SELECT DISTINCT event_type FROM wifi_events WHERE ts >= ? AND event_type IN ('oom', 'panic', 'link_down', 'reboot')",
                (window_start.isoformat(),)
            )
            results = cursor.fetchall()
        return [row[0] for row in results]

    def get_dhcp_storms(self):
        """Identifies devices sending excessive DHCP requests in the last 60 seconds."""
        window_start = datetime.utcnow() - timedelta(seconds=60)
        threshold = self.config['incident_thresholds'].get('dhcp_storm_trigger', 15)
        
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                """
                SELECT mac, COUNT(*) as count 
                FROM wifi_events 
                WHERE ts >= ? AND event_type IN ('dhcp_req', 'dhcp_ack', 'dhcp_nak')
                GROUP BY mac
                HAVING count >= ?
                """,
                (window_start.isoformat(), threshold)
            )
            return cursor.fetchall()

    def get_dhcp_naks(self):
        """Identifies devices that received a DHCP NAK in the last 60 seconds."""
        window_start = datetime.utcnow() - timedelta(seconds=60)
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "SELECT DISTINCT mac FROM wifi_events WHERE ts >= ? AND event_type = 'dhcp_nak'",
                (window_start.isoformat(),)
            )
            results = cursor.fetchall()
        return [row[0] for row in results]

    def diagnose(self, triggers):
        """Analyzes multiple triggers to provide a plain-English diagnosis."""
        t_str = " ".join(triggers).lower()
        
        # 1. Router Crash / Critical Health
        if "router health alert" in t_str:
            if "oom" in t_str:
                return "Router Crash (Out of Memory)"
            if "panic" in t_str:
                return "Router Firmware Crash (Kernel Panic)"
            return "Router Hardware/System Fault"

        # 2. ISP vs Local
        has_internet_loss = "1.1.1.1" in t_str or "dns failures" in t_str
        has_gateway_loss = "gateway loss" in t_str
        
        if has_internet_loss and not has_gateway_loss:
            return "ISP Outage (Internet unreachable, but Router is fine)"
        
        if has_gateway_loss and has_internet_loss:
            return "Total Network Failure (Router and Internet unreachable)"

        # 3. LAN Congestion / Storms
        if "mdns collapse" in t_str or "dhcp storm" in t_str:
            if "dhcp storm" in t_str:
                return "Local Device Malfunction (DHCP/Broadcast Storm)"
            return "Network Congestion (mDNS Collapse)"

        if "mdns flood" in t_str:
            return "Multicast Storm (Potential rogue device)"

        return "Multiple Anomalies Detected"

    def start_incident(self, triggers):
        """Starts a new incident with a diagnosis."""
        start_ts = datetime.utcnow().isoformat()
        diagnosis = self.diagnose(triggers)
        summary = {
            "triggers": triggers,
            "diagnosis": diagnosis
        }
        
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute(
                "INSERT INTO incidents (start_ts, type, summary_json) VALUES (?, ?, ?)",
                (start_ts, diagnosis, json.dumps(summary))
            )
            self.current_incident = cursor.lastrowid
            print(f"INCIDENT {self.current_incident} STARTED: {diagnosis}")
    
    def end_incident(self):
        """Ends the current incident and calculates scores."""
        end_ts = datetime.utcnow().isoformat()
        with sqlite3.connect(self.db_path, timeout=30.0) as db_conn:
            # First get the start_ts of the incident
            cursor = db_conn.cursor()
            cursor.execute("SELECT start_ts FROM incidents WHERE id = ?", (self.current_incident,))
            row = cursor.fetchone()
            start_ts = row[0] if row else None
            
            # Close the incident
            db_conn.execute(
                "UPDATE incidents SET end_ts = ? WHERE id = ?",
                (end_ts, self.current_incident)
            )
        
        print(f"INCIDENT {self.current_incident} ENDED.")
        
        if start_ts:
            print(f"Calculating suspect scores for Incident {self.current_incident}...")
            score_suspects(self.db_path, self.current_incident, start_ts, end_ts)
            
        self.current_incident = None

if __name__ == '__main__':
    import sqlite3
    # Setup a dummy in-memory DB for testing
    conn = sqlite3.connect(':memory:')
    from storage.db import init_db
    # You'd need to adjust paths for this to run standalone
    # init_db(conn, 'app/storage/schema.sql')
    
    # This example is conceptual. A real test would need sample data.
    print("Incident engine conceptual test.")
    # config = { ... } # Load your config
    # engine = IncidentEngine(conn, config)
    # engine.check_for_incident()
