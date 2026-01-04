import dns.resolver
import time
from datetime import datetime
import sqlite3

import dns.resolver
import time
from datetime import datetime
from app.storage.writer import get_writer

def run_dns_collector(db_path, config, hostnames_to_resolve=['www.google.com', 'www.apple.com']):
    """Performs DNS lookups and stores the results."""
    ts = datetime.utcnow().isoformat()
    dns_targets = config['network']['dns_targets']
    
    writer = get_writer()
    if not writer:
        print("Error: DbWriter not initialized")
        return

    for resolver_ip in dns_targets:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [resolver_ip]
        
        for hostname in hostnames_to_resolve:
            ok = 0
            latency_ms = None
            try:
                start_time = time.time()
                resolver.resolve(hostname)
                end_time = time.time()
                latency_ms = (end_time - start_time) * 1000
                ok = 1
            except Exception as e:
                # print(f"DNS lookup failed for {hostname} using {resolver_ip}: {e}")
                pass
            
            writer.submit(
                "INSERT INTO dns_samples (ts, resolver, hostname, ok, latency_ms) VALUES (?, ?, ?, ?, ?)",
                (ts, resolver_ip, hostname, ok, latency_ms)
            )

if __name__ == '__main__':
    import yaml
    # Example usage
    db_path = '../../logs/lanbb.sqlite'
    with open('../../app/config.yaml', 'r') as f:
        config = yaml.safe_load(f)
        
    run_dns_collector(db_path, config)
    print("DNS data collected.")
    
    # Verify data insertion
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM dns_samples ORDER BY ts DESC LIMIT 1")
        print(cursor.fetchone())
