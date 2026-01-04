import json
import sqlite3
from collections import defaultdict

def score_suspects(db_path, incident_id, start_ts, end_ts):
    """Analyzes data within an incident window to score suspect devices."""
    
    scores = defaultdict(lambda: {'total_score': 0, 'reasons': []})

    with sqlite3.connect(db_path) as db_conn:
        # --- ARP Instability Score ---
        cursor = db_conn.cursor()
        cursor.execute(
            "SELECT mac, COUNT(*) FROM arp_events WHERE event_type = 'changed' AND ts >= ? AND ts <= ? GROUP BY mac",
            (start_ts, end_ts)
        )
        for mac, count in cursor.fetchall():
            score = min(100, count * 25) # 4+ changes = max score
            scores[mac]['total_score'] += score
            scores[mac]['reasons'].append(f"IP address changed MAC {count} time(s).")

        # --- Wi-Fi Deauth Score ---
        cursor.execute(
            "SELECT mac, COUNT(*) FROM wifi_events WHERE event_type = 'deauth' AND ts >= ? AND ts <= ? GROUP BY mac",
            (start_ts, end_ts)
        )
        for mac, count in cursor.fetchall():
            score = min(100, count * 10) # 10+ deauths = max score
            scores[mac]['total_score'] += score
            scores[mac]['reasons'].append(f"Deauthenticated {count} time(s).")
            
        # --- mDNS Flooding Score ---
        # Identify devices that were "talkative" during the incident
        cursor.execute(
            "SELECT mac, AVG(pps) FROM mdns_talkers WHERE ts >= ? AND ts <= ? GROUP BY mac",
            (start_ts, end_ts)
        )
        for mac, avg_pps in cursor.fetchall():
            # Scoring: 1 point per PPS, capped at 100
            # A device doing 50 PPS (very high for mDNS) gets 50 points.
            if avg_pps > 1.0: # Ignore low background noise
                score = min(100, int(avg_pps))
                scores[mac]['total_score'] += score
                scores[mac]['reasons'].append(f"High mDNS activity: ~{avg_pps:.1f} packets/sec.")
        
        # Save scores to the database
        for mac, data in scores.items():
            db_conn.execute(
                "INSERT INTO incident_suspects (incident_id, mac, total_score, reasons_json) VALUES (?, ?, ?, ?)",
                (incident_id, mac, data['total_score'], json.dumps(data['reasons']))
            )
            
    print(f"Scored {len(scores)} suspects for incident {incident_id}.")
    return scores

if __name__ == '__main__':
    import sqlite3
    from datetime import datetime, timedelta

    # Setup a dummy in-memory DB for testing
    conn = sqlite3.connect(':memory:')
    # You would need to initialize with your schema
    # init_db(conn, 'app/storage/schema.sql')

    # Insert dummy data for a fake incident
    incident_id = 1
    end_ts = datetime.utcnow()
    start_ts = end_ts - timedelta(minutes=5)
    
    with conn:
        conn.execute("INSERT INTO incidents (id, start_ts, end_ts) VALUES (?, ?, ?)", (incident_id, start_ts.isoformat(), end_ts.isoformat()))
        conn.execute("INSERT INTO arp_events (ts, event_type, ip, mac) VALUES (?, 'changed', '192.168.2.55', 'AA:BB:CC:DD:EE:FF')", (start_ts.isoformat(),))
        conn.execute("INSERT INTO wifi_events (ts, event_type, mac) VALUES (?, 'deauth', 'AA:BB:CC:DD:EE:FF')", (start_ts.isoformat(),))
        conn.execute("INSERT INTO wifi_events (ts, event_type, mac) VALUES (?, 'deauth', 'AA:BB:CC:DD:EE:FF')", (start_ts.isoformat(),))

    
    scores = score_suspects(conn, incident_id, start_ts.isoformat(), end_ts.isoformat())
    print("\nCalculated Scores:")
    for mac, data in scores.items():
        print(f"  MAC: {mac}, Score: {data['total_score']}, Reasons: {data['reasons']}")

    conn.close()
