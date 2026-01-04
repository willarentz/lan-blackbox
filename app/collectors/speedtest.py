import subprocess
import json
from datetime import datetime
import threading
import time
from app.storage.writer import get_writer

def run_speedtest_cli():
    """Runs speedtest-cli and returns the result as a dict."""
    try:
        # Run speedtest-cli and get JSON output
        # --secure ensures HTTPS
        cmd = ["speedtest-cli", "--json", "--secure"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            print(f"Speedtest failed: {result.stderr}")
            return None
        
        data = json.loads(result.stdout)
        return {
            'download_mbps': data['download'] / 1_000_000,
            'upload_mbps': data['upload'] / 1_000_000,
            'ping_ms': data['ping'],
            'jitter_ms': 0 # Basic speedtest-cli doesn't give jitter easily in JSON
        }
    except Exception as e:
        print(f"Error running speedtest: {e}")
        return None

def run_speedtest_collector(db_path, config):
    """Collector function to run speedtest and store results."""
    print("Starting Speedtest...")
    
    stats = run_speedtest_cli()
    if stats:
        ts = datetime.utcnow().isoformat()
        writer = get_writer()
        if writer:
            writer.submit(
                """
                INSERT INTO speed_tests (ts, download_mbps, upload_mbps, ping_ms, jitter_ms) 
                VALUES (?, ?, ?, ?, ?)
                """,
                (ts, stats['download_mbps'], stats['upload_mbps'], stats['ping_ms'], stats['jitter_ms'])
            )
            print(f"Logged Speedtest: {stats['download_mbps']:.1f} Mbps Down / {stats['upload_mbps']:.1f} Mbps Up")
        else:
            print("Error: DbWriter not initialized")

if __name__ == '__main__':
    # Test run
    pass