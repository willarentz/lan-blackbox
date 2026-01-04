import subprocess
import re
from datetime import datetime
import time
import random
from app.storage.writer import get_writer

def calculate_jitter(rtts):
# ...
    # fping -C output goes to stderr
    parsed_results = parse_fping_c_output(result.stderr)
    
    ts = datetime.utcnow().isoformat()
    
    writer = get_writer()
    if writer:
        for target, data in parsed_results.items():
            writer.submit(
                "INSERT INTO ping_samples (ts, target, loss_pct, avg_ms, max_ms, jitter_ms) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, target, data['loss_pct'], data['avg_ms'], data['max_ms'], data['jitter_ms'])
            )
    else:
        print("Error: DbWriter not initialized")

    except Exception as e:
        print(f"An error occurred in ping collector: {e}")

if __name__ == '__main__':
    import yaml
    # Example usage
    db_path = '../../logs/lanbb.sqlite'
    with open('../../app/config.yaml', 'r') as f:
        config = yaml.safe_load(f)

    run_ping_collector(db_path, config)
    print("Ping data collected.")
    
    # Verify data insertion
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM ping_samples ORDER BY ts DESC LIMIT 1")
        print(cursor.fetchone())
