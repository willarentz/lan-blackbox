import sqlite3
import socket
from datetime import datetime
from manuf import manuf
from app.storage.writer import get_writer

# Initialize parser once
try:
    p = manuf.MacParser(update=False)
except Exception:
    p = None # Graceful fallback if manuf DB fails

def try_resolve_hostname(ip):
    """Attempts to resolve hostname via Reverse DNS."""
    try:
        # Short timeout for resolution
        socket.setdefaulttimeout(1)
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except Exception:
        return None

def update_device(db_path, mac, ip=None, hostname=None):
    """Updates the device registry with seen activity."""
    if not mac or mac == 'ROUTER':
        return

    ts = datetime.utcnow().isoformat()
    
    # If we have an IP but no hostname, try to resolve it
    if ip and not hostname:
        hostname = try_resolve_hostname(ip)
    
    # READ: Check state first using a read-only connection
    # WAL mode allows this concurrent with the writer thread
    row = None
    try:
        with sqlite3.connect(db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute("SELECT * FROM devices WHERE mac = ?", (mac,))
            row = cursor.fetchone()
    except Exception as e:
        print(f"Error reading device registry: {e}")
        return

    writer = get_writer()
    if not writer:
        return

    if row:
        # Update existing
        updates = []
        params = []
        
        updates.append("last_seen = ?")
        params.append(ts)
        
        if ip:
            updates.append("last_ip = ?")
            params.append(ip)
        
        if hostname:
            updates.append("label = ?")
            params.append(hostname)
            
        # If vendor is missing, try to resolve it
        if p and not row[3]: # vendor is index 3
            vendor = p.get_manuf(mac)
            if vendor:
                updates.append("vendor = ?")
                params.append(vendor)

        if updates:
            sql = f"UPDATE devices SET {', '.join(updates)} WHERE mac = ?"
            params.append(mac)
            writer.submit(sql, params)
        
    else:
        # Insert new
        vendor = p.get_manuf(mac) if p else None
        writer.submit(
            "INSERT INTO devices (mac, first_seen, last_seen, vendor, last_ip, label) VALUES (?, ?, ?, ?, ?, ?)",
            (mac, ts, ts, vendor, ip, hostname)
        )

def get_device_name(db_path, mac):
    """Returns a friendly name for the MAC (Label > Vendor > MAC)."""
    if mac == 'ROUTER':
        return "Router"
        
    try:
        with sqlite3.connect(db_path, timeout=30.0) as db_conn:
            cursor = db_conn.cursor()
            cursor.execute("SELECT label, vendor FROM devices WHERE mac = ?", (mac,))
            row = cursor.fetchone()
            
            if row:
                label, vendor = row
                if label:
                    return label
                if vendor:
                    return f"{vendor} ({mac[-8:]})"
    except Exception:
        pass # Fallback to MAC if DB fails
    
    return mac