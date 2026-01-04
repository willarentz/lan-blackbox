import subprocess
from datetime import datetime
import time
from app.storage.writer import get_writer

def run_mdns_collector(db_path, config):
    """Monitors mDNS traffic, records total rate, and identifies top talkers."""
    iface = config['interfaces']['capture_iface']
    sample_window_sec = config['sampling']['mdns_sample_window_sec']
    ts = datetime.utcnow().isoformat()
    
    # Capture source MAC and IP for every mDNS packet in the window
    cmd = [
        'tshark', '-i', iface, '-a', f'duration:{sample_window_sec}',
        '-T', 'fields', '-e', 'eth.src', '-e', 'ip.src',
        '-Y', 'udp.port==5353'
    ]
    
    try:
        # Run tshark
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        lines = result.stdout.strip().split('\n')
        
        # Process results
        total_packets = 0
        talkers = {} # key: (mac, ip), value: count
        
        for line in lines:
            if not line.strip():
                continue
            parts = line.split('\t')
            if len(parts) >= 1:
                mac = parts[0].strip()
                # IP might be missing or multiple, take the first one if present
                ip = parts[1].strip() if len(parts) > 1 else ""
                
                total_packets += 1
                key = (mac, ip)
                talkers[key] = talkers.get(key, 0) + 1
                
        # Calculate statistics
        pps = total_packets / sample_window_sec
        
        # Store in Database
        writer = get_writer()
        if writer:
            # 1. Store Aggregate Sample
            writer.submit("INSERT INTO mdns_samples (ts, pps) VALUES (?, ?)", (ts, pps))
            
            # 2. Store Top Talkers (devices sending > 5% of traffic or > 5 pps)
            for (mac, ip), count in talkers.items():
                talker_pps = count / sample_window_sec
                if talker_pps > 0.5: 
                    writer.submit(
                        "INSERT INTO mdns_talkers (ts, mac, ip, pps) VALUES (?, ?, ?, ?)",
                        (ts, mac, ip, talker_pps)
                    )
        
        print(f"mDNS rate: {pps:.2f} pps. Recorded {len(talkers)} active talkers.")

    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"Error running tshark for mDNS monitoring: {e}")
    except Exception as e:
        print(f"An error occurred in mDNS collector: {e}")

if __name__ == '__main__':
    import yaml
    # Example usage
    # This requires running as root or with appropriate capabilities
    db_path = '../../logs/lanbb.sqlite'
    with open('../../app/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    print(f"Starting mDNS collector on {config['interfaces']['capture_iface']} for {config['sampling']['mdns_sample_window_sec']} seconds...")
    run_mdns_collector(db_path, config)
    
    # Verify data insertion
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM mdns_samples ORDER BY ts DESC LIMIT 1")
        print(f"\nLast mDNS sample from DB: {cursor.fetchone()}")
