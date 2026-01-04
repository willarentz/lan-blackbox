import subprocess
import json
import sqlite3
from datetime import datetime
import re
import time
import random
from app.engine.devices import update_device
from app.storage.writer import get_writer

def run_tshark_analysis(interface='eth0', duration=10):
    """
    Runs tshark to capture traffic statistics using raw fields.
    Returns a list of top talkers.
    """
    # Capture Source MAC and Frame Length for every packet
    # -l: flush stdout
    # -n: no name resolution (faster)
    cmd = [
        'tshark', '-i', interface, 
        '-a', f'duration:{duration}', 
        '-T', 'fields', 
        '-e', 'eth.src', 
        '-e', 'frame.len',
        '-E', 'separator=,'
    ]

    try:
        print(f"Running tshark command: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        if result.returncode != 0:
            print(f"Tshark failed: {result.stderr}")
            return []

        return aggregate_traffic_data(result.stdout)
    except Exception as e:
        print(f"Error running tshark: {e}")
        return []

def aggregate_traffic_data(output):
    """
    Aggregates raw packet list into top talkers.
    Input format: MAC,Length (one per line)
    """
    stats = {}
    
    for line in output.split('\n'):
        if not line.strip():
            continue
            
        parts = line.split(',')
        if len(parts) >= 2:
            mac = parts[0].strip()
            try:
                length = int(parts[1].strip())
            except ValueError:
                continue
                
            if mac:
                if mac not in stats:
                    stats[mac] = {'tx_pkts': 0, 'tx_bytes': 0}
                stats[mac]['tx_pkts'] += 1
                stats[mac]['tx_bytes'] += length
    
    # Convert to list
    talkers = []
    for mac, data in stats.items():
        talkers.append({
            'mac': mac,
            'tx_pkts': data['tx_pkts'],
            'tx_bytes': data['tx_bytes']
        })
        
    # Sort by Packets descending
    talkers.sort(key=lambda x: x['tx_pkts'], reverse=True)
    return talkers[:10]

def run_traffic_collector(db_path, config):
    """Runs tshark and stores top talkers."""
    iface = config['interfaces']['capture_iface']
    
    print("Running Traffic Analysis...")
    talkers = run_tshark_analysis(iface)
    
    if talkers:
        ts = datetime.utcnow().isoformat()
        try:
            writer = get_writer()
            if writer:
                for t in talkers:
                    writer.submit(
                        """
                        INSERT INTO traffic_stats (ts, mac, tx_pkts, tx_bytes) 
                        VALUES (?, ?, ?, ?)
                        """,
                        (ts, t['mac'], t['tx_pkts'], t['tx_bytes'])
                    )
                    # Register device update (which should also use writer eventually, but for now we rely on it handling its own lock or fix it too)
                    update_device(db_path, t['mac'])
                
                print(f"Logged {len(talkers)} top talkers.")
            else:
                print("Error: DB Writer not initialized")
                        
        except Exception as e:
            print(f"Error submitting traffic stats: {e}")

if __name__ == '__main__':
    # Test run
    db_path = '../../logs/lanbb.sqlite'
    # Mock config
    config = {'interfaces': {'capture_iface': 'eth0'}}
    run_traffic_collector(db_path, config)