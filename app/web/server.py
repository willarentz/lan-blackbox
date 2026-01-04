from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from app.storage.db import get_db, init_db
import sqlite3
import yaml
import os
import json
import glob
from datetime import datetime, timedelta
from app.engine.devices import get_device_name

app = FastAPI()
templates = Jinja2Templates(directory="app/web/templates")

def get_config():
    # Path is relative to the project root /opt/lan-blackbox
    with open('app/config.yaml', 'r') as f:
        return yaml.safe_load(f)

def get_pcap_dir():
    """Returns the PCAP directory based on environment."""
    # In Docker, this is mapped to /pcap. Locally, it might be different.
    if os.path.exists('/pcap'):
        return '/pcap'
    else:
        return 'logs/pcap'

@app.post("/api/reset_db")
async def reset_database():
    config = get_config()
    db_path = config['storage']['sqlite_path']
    
    try:
        # 1. Delete the file if it exists
        if os.path.exists(db_path):
            os.remove(db_path)
        
        # 2. Re-initialize the schema
        schema_path = 'app/storage/schema.sql'
        init_db(db_path, schema_path)
        
        return JSONResponse(content={"status": "success", "message": "Database has been reset."})
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to reset database: {str(e)}")

@app.post("/api/delete_pcaps")
async def delete_pcaps():
    pcap_dir = get_pcap_dir()
    try:
        files = glob.glob(os.path.join(pcap_dir, "*.pcap"))
        count = 0
        for f in files:
            os.remove(f)
            count += 1
        return JSONResponse(content={"status": "success", "message": f"Deleted {count} PCAP files."})
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete PCAP files: {str(e)}")

@app.get("/api/stats")
async def get_stats(range: str = "1h", db: sqlite3.Connection = Depends(lambda: get_db(get_config()))):
    cursor = db.cursor()
    
    # Determine window and grouping
    now = datetime.utcnow()
    group_by_sql = ""
    
    if range == "24h":
        start_dt = now - timedelta(hours=24)
        # Group by 5 minutes (300 seconds)
        # SQLite: strftime('%s', ts) gets epoch. / 300 * 300 rounds to nearest 5 min bucket.
        group_by_sql = "GROUP BY (strftime('%s', ts) / 300)"
    elif range == "7d":
        start_dt = now - timedelta(days=7)
        # Group by 1 hour (3600 seconds)
        group_by_sql = "GROUP BY (strftime('%s', ts) / 3600)"
    else: # Default 1h
        start_dt = now - timedelta(hours=1)
        group_by_sql = "" # Raw data
        
    start_ts = start_dt.isoformat()
    
    config = get_config()
    db_path = config['storage']['sqlite_path']
    gateway_ip = config['network']['gateway_ip']

    # 1. Ping Stats (Gateway)
    # We use MIN(ts) as the representative timestamp for the bucket
    if group_by_sql:
        query = f"""
            SELECT MIN(ts) as ts, AVG(avg_ms) as avg_ms, AVG(loss_pct) as loss_pct, AVG(jitter_ms) as jitter_ms 
            FROM ping_samples 
            WHERE target = ? AND ts >= ? 
            {group_by_sql} 
            ORDER BY ts ASC
        """
    else:
        query = """
            SELECT ts, avg_ms, loss_pct, jitter_ms 
            FROM ping_samples 
            WHERE target = ? AND ts >= ? 
            ORDER BY ts ASC
        """
        
    cursor.execute(query, (gateway_ip, start_ts))
    ping_data = [dict(row) for row in cursor.fetchall()]
    
    # 2. mDNS Stats
    if group_by_sql:
        query = f"""
            SELECT MIN(ts) as ts, AVG(pps) as pps 
            FROM mdns_samples 
            WHERE ts >= ? 
            {group_by_sql} 
            ORDER BY ts ASC
        """
    else:
        query = """
            SELECT ts, pps 
            FROM mdns_samples 
            WHERE ts >= ? 
            ORDER BY ts ASC
        """
        
    cursor.execute(query, (start_ts,))
    mdns_data = [dict(row) for row in cursor.fetchall()]

    # 3. Speed Test History (Always Last 7 Days if range is large, else 24h)
    # If viewing 7d stats, show 7d speed history too
    speed_since = (now - timedelta(days=7)).isoformat() if range == "7d" else (now - timedelta(hours=24)).isoformat()
    cursor.execute(
        "SELECT ts, download_mbps, upload_mbps, ping_ms FROM speed_tests WHERE ts >= ? ORDER BY ts ASC",
        (speed_since,)
    )
    speed_data = [dict(row) for row in cursor.fetchall()]

    # 4. Top Talkers (Latest Snapshot) - Unchanged
    cursor.execute("SELECT MAX(ts) FROM traffic_stats")
    latest_ts_row = cursor.fetchone()
    talkers_data = []
    
    if latest_ts_row and latest_ts_row[0]:
        latest_ts = latest_ts_row[0]
        cursor.execute(
            "SELECT mac, tx_pkts, tx_bytes FROM traffic_stats WHERE ts = ? ORDER BY tx_pkts DESC LIMIT 10",
            (latest_ts,)
        )
        rows = cursor.fetchall()
        for row in rows:
            t = dict(row)
            t['device_name'] = get_device_name(db_path, t['mac'])
            talkers_data.append(t)
    
    return {
        "range": range,
        "ping": ping_data,
        "mdns": mdns_data,
        "speed": speed_data,
        "talkers": talkers_data
    }

@app.get("/", response_class=HTMLResponse)
async def read_root(request: Request, db: sqlite3.Connection = Depends(lambda: get_db(get_config()))):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM incidents ORDER BY start_ts DESC LIMIT 20")
    rows = cursor.fetchall()
    
    incidents = []
    for row in rows:
        inc = dict(row)
        # Parse summary triggers and diagnosis
        try:
            summary = json.loads(inc['summary_json'])
            inc['triggers'] = ", ".join(summary.get('triggers', []))
            inc['diagnosis'] = summary.get('diagnosis', 'Unknown Issue')
        except:
            inc['triggers'] = None
            inc['diagnosis'] = 'Unknown Issue'
        incidents.append(inc)

    # Get latest syslog status
    cursor.execute("SELECT ts, event_type, reason FROM wifi_events ORDER BY ts DESC LIMIT 1")
    last_syslog = cursor.fetchone()
    syslog_status = dict(last_syslog) if last_syslog else None

    return templates.TemplateResponse("index.html", {"request": request, "incidents": incidents, "syslog_status": syslog_status})

@app.get("/incident/{incident_id}", response_class=HTMLResponse)
async def read_incident(incident_id: int, request: Request, db: sqlite3.Connection = Depends(lambda: get_db(get_config()))):
    cursor = db.cursor()
    
    # Get Incident Details
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    row = cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    incident = dict(row)
    triggers = []
    diagnosis = "Unknown Issue"
    try:
        summary = json.loads(incident['summary_json'])
        triggers = summary.get('triggers', [])
        diagnosis = summary.get('diagnosis', 'Unknown Issue')
    except:
        pass

    # Get Suspects
    cursor.execute("SELECT * FROM incident_suspects WHERE incident_id = ? ORDER BY total_score DESC", (incident_id,))
    suspect_rows = cursor.fetchall()
    
    suspects = []
    for r in suspect_rows:
        s = dict(r)
        try:
            s['reasons'] = json.loads(s['reasons_json'])
        except:
            s['reasons'] = []
        suspects.append(s)

    return templates.TemplateResponse("incident.html", {
        "request": request,
        "incident": incident,
        "triggers": triggers,
        "diagnosis": diagnosis,
        "suspects": suspects
    })

@app.get("/pcaps", response_class=HTMLResponse)
async def list_pcaps(request: Request):
    pcap_dir = get_pcap_dir()
    # Ensure directory exists to avoid errors if no pcaps yet
    if not os.path.exists(pcap_dir):
        files_data = []
    else:
        files = glob.glob(os.path.join(pcap_dir, "*.pcap"))
        files.sort(key=os.path.getmtime, reverse=True)
        
        files_data = []
        for f in files:
            files_data.append({
                "name": os.path.basename(f),
                "size_mb": os.path.getsize(f) / (1024*1024)
            })

    return templates.TemplateResponse("pcaps.html", {"request": request, "files": files_data})

@app.get("/pcaps/{filename}")
async def download_pcap(filename: str):
    pcap_dir = get_pcap_dir()
    file_path = os.path.join(pcap_dir, filename)
    if os.path.exists(file_path):
        return FileResponse(file_path, filename=filename)
    else:
        raise HTTPException(status_code=404, detail="File not found")

@app.get("/syslog", response_class=HTMLResponse)
async def view_syslog(request: Request, db: sqlite3.Connection = Depends(lambda: get_db(get_config()))):
    cursor = db.cursor()
    # Now wifi_events only contains parsed events
    cursor.execute("SELECT * FROM wifi_events ORDER BY ts DESC LIMIT 100")
    rows = cursor.fetchall()
    
    logs = []
    config = get_config() # get_config() creates a fresh dict, maybe we should cache it but for now it's fine.
    # Actually get_device_name needs db_path.
    db_path = config['storage']['sqlite_path']

    for row in rows:
        log = dict(row)
        if log.get('mac') and log['mac'] != 'ROUTER':
            log['device_name'] = get_device_name(db_path, log['mac'])
        else:
            log['device_name'] = log.get('mac')
        logs.append(log)

    return templates.TemplateResponse("syslog.html", {"request": request, "logs": logs})

@app.get("/raw_logs", response_class=HTMLResponse)
async def view_raw_logs(request: Request, db: sqlite3.Connection = Depends(lambda: get_db(get_config()))):
    cursor = db.cursor()
    # Check if table exists (it might not if no logs received yet and schema update didn't run on fresh install)
    # But init_db runs schema.sql, so it should be fine.
    try:
        cursor.execute("SELECT * FROM syslog_raw ORDER BY ts DESC LIMIT 1000")
        logs = [dict(row) for row in cursor.fetchall()]
    except sqlite3.OperationalError:
        logs = []
        
    return templates.TemplateResponse("raw_logs.html", {"request": request, "logs": logs})