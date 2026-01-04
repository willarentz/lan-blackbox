import time
import yaml
import schedule
import threading
import uvicorn

from app.collectors import ping, dns, arp, mdns_rate, syslog_server, speedtest, traffic_analyzer
from app.engine.incident import IncidentEngine
from app.engine import cleanup
from app.storage.db import init_db
from app.storage.writer import init_writer
from app.web.server import app as fastapi_app

def load_config():
    """Loads the configuration from the YAML file."""
    # This path is relative to the WORKDIR /opt/lan-blackbox
    with open('app/config.yaml', 'r') as f:
        return yaml.safe_load(f)

def run_continuously(interval=1):
    """Decorator to run jobs in a dedicated thread."""
    cease_continuous_run = threading.Event()

    class ScheduleThread(threading.Thread):
        @classmethod
        def run(cls):
            while not cease_continuous_run.is_set():
                schedule.run_pending()
                time.sleep(interval)

    continuous_thread = ScheduleThread()
    continuous_thread.start()
    return cease_continuous_run

def run_web_server(config):
    """Runs the FastAPI web server."""
    uvicorn.run(fastapi_app, host="0.0.0.0", port=config['web_server']['port'])

def main():
    """Main application entrypoint."""
    config = load_config()
    
    db_path = config['storage']['sqlite_path']
    schema_path = 'app/storage/schema.sql'
    
    # Initialize the database schema
    init_db(db_path, schema_path)
    
    # Initialize the Async DB Writer
    init_writer(db_path)
    
    # CORRECT: Initialize the incident engine with the db_path string
    incident_engine = IncidentEngine(db_path, config)

    # --- Schedule all collector jobs ---
    # Each job gets the db_path string to create its own connection
    schedule.every(config['sampling']['ping_interval_sec']).seconds.do(ping.run_ping_collector, db_path, config)
    schedule.every(config['sampling']['dns_interval_sec']).seconds.do(dns.run_dns_collector, db_path, config)
    schedule.every(config['sampling']['arp_interval_sec']).seconds.do(arp.run_arp_collector, db_path, config)
    schedule.every(config['sampling']['mdns_sample_window_sec']).seconds.do(mdns_rate.run_mdns_collector, db_path, config)
    
    # Speedtest (default 60 mins)
    st_interval = config['sampling'].get('speedtest_interval_minutes', 60)
    schedule.every(st_interval).minutes.do(speedtest.run_speedtest_collector, db_path, config)

    # Traffic Analyzer (Top Talkers) - every minute
    schedule.every(60).seconds.do(traffic_analyzer.run_traffic_collector, db_path, config)

    # PCAP Cleanup - every 6 hours
    schedule.every(6).hours.do(cleanup.run_pcap_cleanup, config)

    schedule.every(5).seconds.do(incident_engine.check_for_incident)

    # --- Initial Run ---
    # Trigger these once at startup so the dashboard isn't empty
    print("Performing initial collector runs...")
    threading.Thread(target=traffic_analyzer.run_traffic_collector, args=(db_path, config), daemon=True).start()
    threading.Thread(target=speedtest.run_speedtest_collector, args=(db_path, config), daemon=True).start()

    # --- Start background threads ---
    # Syslog server runs in its own dedicated thread
    syslog_thread = threading.Thread(
        target=syslog_server.run_syslog_server, 
        args=(db_path, config), 
        daemon=True
    )
    syslog_thread.start()

    # Web server runs in its own dedicated thread
    web_server_thread = threading.Thread(
        target=run_web_server, 
        args=(config,), 
        daemon=True
    )
    web_server_thread.start()

    print("LAN Blackbox started. Collectors and web server are running.")
    
    # Start the main scheduling loop
    stop_run_continuously = run_continuously()
    try:
        # Keep the main thread alive
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping LAN Blackbox...")
        stop_run_continuously.set()

if __name__ == "__main__":
    main()