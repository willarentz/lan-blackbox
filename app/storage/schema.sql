-- PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    vendor TEXT,
    last_ip TEXT,
    label TEXT
);

CREATE TABLE IF NOT EXISTS ping_samples (
    ts TEXT NOT NULL,
    target TEXT NOT NULL,
    loss_pct REAL NOT NULL,
    avg_ms REAL,
    max_ms REAL,
    jitter_ms REAL
);

CREATE TABLE IF NOT EXISTS dns_samples (
    ts TEXT NOT NULL,
    resolver TEXT NOT NULL,
    hostname TEXT NOT NULL,
    ok INTEGER NOT NULL, -- 0 for fail, 1 for success
    latency_ms REAL
);

CREATE TABLE IF NOT EXISTS mdns_samples (
    ts TEXT NOT NULL,
    pps REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS mdns_talkers (
    ts TEXT NOT NULL,
    mac TEXT,
    ip TEXT,
    pps REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS arp_events (
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL, -- e.g., 'new', 'changed'
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    prev_mac TEXT
);

CREATE TABLE IF NOT EXISTS wifi_events (
    ts TEXT NOT NULL,
    mac TEXT,
    event_type TEXT NOT NULL,
    reason TEXT,
    extra TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    start_ts TEXT NOT NULL,
    end_ts TEXT,
    type TEXT,
    summary_json TEXT
);

CREATE TABLE IF NOT EXISTS incident_snapshots (
    incident_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    snapshot_json TEXT,
    FOREIGN KEY(incident_id) REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS incident_suspects (
    incident_id INTEGER NOT NULL,
    mac TEXT NOT NULL,
    total_score REAL NOT NULL,
    reasons_json TEXT,
    FOREIGN KEY(incident_id) REFERENCES incidents(id),
    FOREIGN KEY(mac) REFERENCES devices(mac)
);

CREATE TABLE IF NOT EXISTS syslog_raw (
    ts TEXT NOT NULL,
    host TEXT,
    message TEXT
);

CREATE TABLE IF NOT EXISTS speed_tests (
    ts TEXT NOT NULL,
    download_mbps REAL,
    upload_mbps REAL,
    ping_ms REAL,
    jitter_ms REAL
);

CREATE TABLE IF NOT EXISTS traffic_stats (
    ts TEXT NOT NULL,
    mac TEXT NOT NULL,
    tx_pkts INTEGER,
    tx_bytes INTEGER
);
