import socket
import re
import time
from datetime import datetime
from app.engine.devices import update_device
from app.storage.writer import get_writer

# Regex patterns for common Wi-Fi events and System Health (adjust for your router's format)
PATTERNS = {
    # Wi-Fi Events (ASUS wlceventd / hostapd format)
    'deauth': re.compile(r'(?i)(deauth|disassoc).*MAC=([0-9A-Fa-f:]+)|Disassoc ([0-9A-Fa-f:]+)'),
    'connect': re.compile(r'(?i)(connected|associated|Assoc|Auth).*MAC=([0-9A-Fa-f:]+)|(Assoc|Auth) ([0-9A-Fa-f:]+)'),
    
    # System Health Events (Precursors to failure/reboot)
    'oom': re.compile(r'(?i)(out of memory|oom-killer|page allocation failure)'),
    'panic': re.compile(r'(?i)(kernel panic|oops|segfault|CFG80211-ERROR)'),
    'link_down': re.compile(r'(?i)(link down|eth0 down|br0 down)'),
    'reboot': re.compile(r'(?i)(syslogd started: BusyBox|kernel: klogd started|kernel: Linux version)'),
    
    # DHCP Events
    'dhcp_ack': re.compile(r'DHCPACK\(.*\) ([0-9.]+) ([0-9A-Fa-f:]+)\s*([^\s]*)'),
    'dhcp_req': re.compile(r'DHCPREQUEST\(.*\) ([0-9.]+) ([0-9A-Fa-f:]+)\s*([^\s]*)'),
    'dhcp_nak': re.compile(r'DHCPNAK\(.*\) ([0-9.]+) ([0-9A-Fa-f:]+)\s*([^\s]*)'),
    'dhcp_discover': re.compile(r'DHCPDISCOVER\(.*\) (?:([0-9.]+)\s+)?([0-9A-Fa-f:]+)'),
    'dhcp_offer': re.compile(r'DHCPOFFER\(.*\) ([0-9.]+) ([0-9A-Fa-f:]+)'),

    # Firewall / Security
    'firewall': re.compile(r'(?i)(DROP|REJECT|BLOCK).*SRC=([0-9.]+)'),

    # Generic Errors (Catch-all for interesting logs)
    'generic_error': re.compile(r'(?i)(error|failed|failure|crit|alert|emerg)'),
}

def parse_log_line(line):
    """Parses a syslog line for known Wi-Fi and System events."""
    for event_type, pattern in PATTERNS.items():
        match = pattern.search(line)
        if match:
            # Handle Wi-Fi Client Events
            if event_type in ['deauth', 'connect']:
                mac = next((g for g in match.groups() if g and len(g) == 17 and ":" in g), None)
                reason = match.group(0) 
                return {'type': event_type, 'mac': mac, 'reason': reason, 'hostname': None}
            
            # Handle System/Router Events
            elif event_type in ['oom', 'panic', 'link_down', 'reboot']:
                return {'type': event_type, 'mac': 'ROUTER', 'reason': match.group(0), 'hostname': None}

            # Handle DHCP Events
            elif event_type in ['dhcp_ack', 'dhcp_req', 'dhcp_nak']:
                ip = match.group(1)
                mac = match.group(2)
                hostname = match.group(3) if match.lastindex >= 3 else None
                if hostname == "": hostname = None
                return {'type': event_type, 'mac': mac, 'reason': f"IP: {ip}", 'hostname': hostname}
            
            elif event_type == 'dhcp_discover':
                ip = match.group(1)
                mac = match.group(2)
                reason = f'Discovery (Req IP: {ip})' if ip else 'Discovery'
                return {'type': event_type, 'mac': mac, 'reason': reason, 'hostname': None}
            
            elif event_type == 'dhcp_offer':
                ip = match.group(1)
                mac = match.group(2)
                return {'type': event_type, 'mac': mac, 'reason': f"Offer: {ip}", 'hostname': None}

            # Handle Firewall Events
            elif event_type == 'firewall':
                src_ip = match.group(2)
                return {'type': event_type, 'mac': None, 'reason': f"Blocked SRC: {src_ip}", 'hostname': None}

            # Handle Generic Errors
            elif event_type == 'generic_error':
                return {'type': 'system_error', 'mac': 'ROUTER', 'reason': match.group(0), 'hostname': None}
                
    return None

def run_syslog_server(db_path, config):
    """Listens for syslog messages over UDP, parses Wi-Fi events, and stores them via DbWriter."""
    host = config['router_logs'].get('syslog_host', '0.0.0.0')
    port = config['router_logs'].get('syslog_port', 5514)
    
    print(f"Starting syslog UDP server on {host}:{port}")
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    try:
        sock.bind((host, port))
    except Exception as e:
        print(f"Failed to bind syslog server to {host}:{port}: {e}")
        return

    writer = get_writer()
    if not writer:
        print("Fatal: DbWriter not initialized")
        return

    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                line = data.decode('utf-8', errors='ignore').strip()
                if not line:
                    continue
                
                event = parse_log_line(line)
                ts = datetime.utcnow().isoformat()
                
                # 1. Always log to raw syslog table
                writer.submit(
                    "INSERT INTO syslog_raw (ts, host, message) VALUES (?, ?, ?)",
                    (ts, addr[0], line)
                )

                if event:
                    # 2. Log to structured wifi_events table
                    writer.submit(
                        "INSERT INTO wifi_events (ts, mac, event_type, reason) VALUES (?, ?, ?, ?)",
                        (ts, event['mac'], event['type'], event['reason'])
                    )
                    print(f"Logged Event from {addr}: {event}")
                    
                    # 3. Update Device Registry
                    if event['mac']:
                        ip = None
                        hostname = event.get('hostname')
                        if event.get('reason') and event['reason'].startswith("IP: "):
                            ip = event['reason'].split(": ")[1]
                        
                        # We still call update_device directly for now as it handles complex read-check-update logic
                        # Ideally this should also be refactored to use the writer or submit a custom task
                        update_device(db_path, event['mac'], ip=ip, hostname=hostname)

            except Exception as inner_e:
                print(f"Error processing syslog message: {inner_e}")

    except Exception as e:
        print(f"Fatal error in syslog server: {e}")
    finally:
        sock.close()

if __name__ == '__main__':
    # Standalone testing not supported with DbWriter without full init
    pass
