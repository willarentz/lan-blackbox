import os
import time
import glob
from datetime import datetime, timedelta

def get_pcap_dir():
    """Returns the PCAP directory based on environment."""
    # Logic duplicated from server.py, ideally shared in a utils module, 
    # but keeping self-contained here for simplicity.
    if os.path.exists('/pcap'):
        return '/pcap'
    else:
        # Fallback for local testing
        return 'logs/pcap'

def run_pcap_cleanup(config):
    """Deletes PCAP files older than the configured retention period."""
    
    # Check if cleanup is enabled
    if not config.get('capture', {}).get('enable_pcap_cleanup', False):
        return

    retention_days = config.get('capture', {}).get('pcap_retention_days', 3)
    pcap_dir = get_pcap_dir()
    
    if not os.path.exists(pcap_dir):
        return

    print(f"Running PCAP cleanup. Retention: {retention_days} days.")
    
    now = time.time()
    cutoff_time = now - (retention_days * 86400)
    
    count = 0
    deleted_size_mb = 0
    
    try:
        files = glob.glob(os.path.join(pcap_dir, "*.pcap"))
        for f in files:
            if os.path.isfile(f):
                mtime = os.path.getmtime(f)
                if mtime < cutoff_time:
                    size = os.path.getsize(f)
                    os.remove(f)
                    count += 1
                    deleted_size_mb += size / (1024 * 1024)
        
        if count > 0:
            print(f"Cleanup complete: Deleted {count} files ({deleted_size_mb:.2f} MB).")
    except Exception as e:
        print(f"Error during PCAP cleanup: {e}")

if __name__ == '__main__':
    # Test run
    config = {
        'capture': {
            'enable_pcap_cleanup': True,
            'pcap_retention_days': 3
        }
    }
    run_pcap_cleanup(config)
