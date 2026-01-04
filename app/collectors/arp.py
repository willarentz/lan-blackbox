import subprocess
import re
from datetime import datetime
import time
from app.engine.devices import update_device
from app.storage.writer import get_writer

# Keep a simple in-memory cache of the ARP table to detect changes
arp_cache = {}
last_full_scan = 0

def get_arp_table():
    """Reads the system's ARP table using 'ip neigh'."""
    arp_entries = {}
    try:
        result = subprocess.run(['ip', 'neigh'], capture_output=True, text=True, check=True)
        lines = result.stdout.strip().split('\n')
        for line in lines:
            parts = line.split()
            if len(parts) >= 5 and parts[2] == 'lladdr':
                ip = parts[0]
                mac = parts[4]
                arp_entries[ip] = mac
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"Could not read ARP table: {e}")
    return arp_entries

def run_arp_collector(db_path, config):
    """Monitors ARP table for changes and records events."""
    global arp_cache, last_full_scan
    
    current_arp_table = get_arp_table()
    ts = datetime.utcnow().isoformat()
    events = []

    # Check for new or changed entries
    for ip, mac in current_arp_table.items():
        if ip not in arp_cache:
            events.append(('new', ip, mac, None))
            arp_cache[ip] = mac
        elif arp_cache[ip] != mac:
            events.append(('changed', ip, mac, arp_cache[ip]))
            arp_cache[ip] = mac
    
    # Update cache for removed entries (optional, less critical)
    removed_ips = [ip for ip in arp_cache if ip not in current_arp_table]
    for ip in removed_ips:
        del arp_cache[ip]

    writer = get_writer()
    if events and writer:
        for event_type, ip, mac, prev_mac in events:
            writer.submit(
                "INSERT INTO arp_events (ts, event_type, ip, mac, prev_mac) VALUES (?, ?, ?, ?, ?)",
                (ts, event_type, ip, mac, prev_mac)
            )
            print(f"ARP event: {event_type} - IP: {ip}, MAC: {mac}" + (f" (was {prev_mac})" if prev_mac else ""))
            
            # Update Registry
            update_device(db_path, mac, ip=ip)

    # Periodic Full Refresh (every ~60s) to capture devices that might have been missed or need name resolution
    now = time.time()
    if now - last_full_scan > 60:
        print("Running full ARP device registry update...")
        for ip, mac in current_arp_table.items():
            update_device(db_path, mac, ip=ip)
        last_full_scan = now

if __name__ == '__main__':
    # Example usage
    db_path = '../../logs/lanbb.sqlite'
    
    print("Running ARP collector (first run)...")
    run_arp_collector(db_path, None) # Config is not used in this collector
    
    # Simulate a change for demonstration
    arp_cache['192.168.2.100'] = '00:11:22:33:44:55' 
    print("\nRunning ARP collector (second run after simulated change)...")
    run_arp_collector(db_path, None)

    # Verify data insertion
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM arp_events ORDER BY ts DESC LIMIT 1")
        print(f"\nLast ARP event from DB: {cursor.fetchone()}")
