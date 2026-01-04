# LAN Blackbox - Autonomous Network Diagnostic Analyst

**LAN Blackbox** is a professional-grade network diagnostic tool designed to run on a Raspberry Pi (or any Linux host). It acts as an always-on "flight recorder" for your home or small office network, proactively monitoring health, detecting anomalies, and diagnosing root causes of connectivity issues.

Unlike simple monitoring tools that just ping Google, LAN Blackbox performs deep analysis of Layer 2 (Ethernet/Wi-Fi) and Layer 3 (IP) traffic to differentiate between ISP outages, router crashes, Wi-Fi congestion, and rogue devices.

---

## 🚀 Key Features

### 1. 🧠 Intelligent Diagnosis Engine
Instead of just logging errors, the system "connects the dots" to provide plain-English conclusions:
*   **"ISP Outage"** (Internet unreachable, but local Gateway is fine)
*   **"Router Crash (Out of Memory)"** (Correlates mDNS collapse with router syslog OOM errors)
*   **"Local Device Malfunction"** (Detects DHCP Storms or NAK loops)
*   **"Multicast Storm"** (Identifies devices flooding the network)

### 2. 📡 Comprehensive Monitoring
*   **Internet Quality:** Tracks **Jitter**, **Packet Loss**, and **Speed Tests** (Download/Upload) to detect bufferbloat and degradation.
*   **Wi-Fi Health:** Ingests router **syslogs** to track deauth/disassoc bursts and signal issues.
*   **Local Traffic:** Monitors **mDNS/Multicast rates** (critical for HomeKit/Sonos stability) and **ARP churn**.
*   **Traffic Inspector:** Identifies **Top Talkers** (Broadcast/Multicast) without needing a mirror port.

### 3. 🕵️ Asset Intelligence
*   **Device Registry:** Automatically discovers and catalogs devices on your network.
*   **Smart Identification:** Resolves **Hostnames** (via DHCP) and **Vendors** (via OUI) to turn "00:11:22:33:44:55" into "Apple TV (Living Room)".

### 4. 📊 Modern Dashboard
*   **Live Charts:** Visual history of Latency, Packet Loss, and mDNS activity.
*   **Incident Timeline:** Clear view of ongoing and past incidents with severity highlighting.
*   **Router Events:** Live view of router logs, highlighting critical errors (Panic, OOM, Rejections).
*   **PCAP Management:** Automatic ring-buffer packet capture during incidents for deep forensic analysis.

---

## 🛠️ Tech Stack
*   **Core:** Python 3.11+
*   **Database:** SQLite (local, structured storage)
*   **Networking:** `fping`, `tcpdump`, `tshark`, `speedtest-cli`
*   **Web UI:** FastAPI + Jinja2 Templates + Bootstrap 5 + Chart.js
*   **Deployment:** Docker + Docker Compose

---

## 📦 Installation & Setup

### Prerequisites
*   A Raspberry Pi (Recommended: Pi 4 or newer) running Linux.
*   **Wired Ethernet Connection** to your router (Critical for accurate monitoring).
*   Docker & Docker Compose installed.

### 1. Clone & Configure
```bash
git clone <repository_url> lan-blackbox
cd lan-blackbox
```

Edit `lan-blackbox/app/config.yaml` to match your network:
```yaml
network:
  gateway_ip: 192.168.1.1       # Your Router IP
  ping_targets: [1.1.1.1, 8.8.8.8] 

router_logs:
  syslog_port: 5514             # UDP port to receive router logs
```

### 2. Configure Your Router
Log into your router's administration page and enable **Remote Log Server** (Syslog).
*   **Server IP:** The IP address of your Raspberry Pi.
*   **Port:** `5514` (matches config above).

### 3. Run with Docker
```bash
docker-compose up -d --build
```

The dashboard will be available at **http://<PI_IP>:8989**.

---

## 📖 Operational Guide

### The Dashboard
*   **Incidents:** The main view shows active and resolved incidents. Click an incident to see the **Diagnosis**, **Triggers** (e.g., "DHCP Storm"), and **Suspect Devices**.
*   **Packet Captures:** Download `.pcap` files for analysis in Wireshark.
*   **Router Events:** View parsed syslog messages. Use the **Raw Logs** button for the full firehose.

### Troubleshooting Network Issues
1.  **"My internet is slow."**
    *   Check the **Gateway Latency** chart. High Jitter? likely congestion/bufferbloat.
    *   Check **Speed Test** results in the database (or add a chart for it).
2.  **"My smart home devices aren't responding."**
    *   Look for **mDNS Collapse** incidents.
    *   Check **Router Events** for `OOM` or `Link Down` errors.
3.  **"A specific device keeps dropping."**
    *   Search **Router Events** for `deauth` or `disassoc` messages for that MAC.
    *   Check if it is flagged as a **Suspect** in an incident.

---

## 📂 Project Structure
```
lan-blackbox/
├── app/
│   ├── collectors/       # Data gathering modules (Ping, DNS, Syslog, Traffic)
│   ├── engine/           # Logic brain (Incident detection, Diagnosis, Scoring)
│   ├── storage/          # Database schema and access
│   ├── web/              # FastAPI server and UI
│   │   └── templates/    # Jinja2 HTML templates
│   ├── config.yaml       # User configuration
│   └── main.py           # Application entrypoint & scheduler
├── logs/                 # Persistent storage (DB, PCAPs)
├── docker-compose.yml    # Container orchestration
└── Dockerfile            # Build definition
```

## 🛡️ License
MIT License. Open source and free to use.
