import subprocess
import re
from datetime import datetime
import time
import random
from app.storage.writer import get_writer

def calculate_jitter(rtts):
    """Calculates jitter as the average absolute difference between consecutive RTTs."""
    if len(rtts) < 2:
        return 0.0
    
    diffs = []
    for i in range(len(rtts) - 1):
        diffs.append(abs(rtts[i] - rtts[i+1]))
    
    return sum(diffs) / len(diffs)

def parse_fping_c_output(output):
    """Parses the output of fping -C to extract metrics including jitter."""
    results = {}
    # Output format: target : 1.1 2.2 - 4.4 5.5
    # '-' indicates packet loss
    lines = output.strip().split('\n')
    for line in lines:
        parts = line.split(':')
        if len(parts) < 2:
            continue
            
        target = parts[0].strip()
        raw_rtts = parts[1].strip().split()
        
        valid_rtts = []
        lost_count = 0
        
        for r in raw_rtts:
            if r == '-':
                lost_count += 1
            else:
                try:
                    valid_rtts.append(float(r))
                except ValueError:
                    lost_count += 1 # Treat unparseable as loss
        
        total_count = len(raw_rtts)
        loss_pct = (lost_count / total_count) * 100 if total_count > 0 else 0
        
        if valid_rtts:
            avg_ms = sum(valid_rtts) / len(valid_rtts)
            max_ms = max(valid_rtts)
            jitter_ms = calculate_jitter(valid_rtts)
        else:
            avg_ms = 0.0
            max_ms = 0.0
            jitter_ms = 0.0
            
        results[target] = {
            'loss_pct': loss_pct, 
            'avg_ms': avg_ms, 
            'max_ms': max_ms,
            'jitter_ms': jitter_ms
        }
    return results

def run_ping_collector(db_path, config):
    """Runs fping and stores the results in the database."""
    targets = config['network']['ping_targets']
    try:
        # -C 5: Send 5 packets, output format suitable for parsing stats per target
        # -q: Quiet (only output results)
        cmd = ['fping', '-C', '5', '-q'] + targets
        
        # fping returns non-zero if *any* target is unreachable, but we still get output via stderr
        # We don't use check=True because return code 1 is expected if any host is down
        result = subprocess.run(cmd, capture_output=True, text=True)
        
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
    # Standalone testing not supported with DbWriter without full init
    pass