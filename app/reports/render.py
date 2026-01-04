import sqlite3
import json
import argparse
from ..storage.db import get_db_connection

def render_incident_report(db_conn, limit=10):
    """Renders a report of the most recent incidents."""
    cursor = db_conn.cursor()
    
    print("--- LAN Blackbox: Incident Report ---")
    
    # Get last N incidents
    cursor.execute("SELECT * FROM incidents ORDER BY start_ts DESC LIMIT ?", (limit,))
    incidents = cursor.fetchall()
    
    if not incidents:
        print("No incidents recorded.")
        return

    for incident in incidents:
        print("\n=================================================")
        print(f" Incident ID: {incident['id']}")
        print(f"   Start Time: {incident['start_ts']}")
        print(f"     End Time: {incident['end_ts'] or 'Ongoing'}")
        
        summary = json.loads(incident['summary_json']) if incident['summary_json'] else {}
        print(f"   Triggers: {summary.get('triggers', 'N/A')}")
        
        # Get suspects for this incident
        cursor.execute(
            "SELECT * FROM incident_suspects WHERE incident_id = ? ORDER BY total_score DESC",
            (incident['id'],)
        )
        suspects = cursor.fetchall()
        
        if suspects:
            print("\n   --- Top Suspects ---")
            for suspect in suspects:
                reasons = json.loads(suspect['reasons_json'])
                print(f"     - MAC: {suspect['mac']} (Score: {suspect['total_score']:.0f})")
                for reason in reasons:
                    print(f"       - {reason}")
        else:
            print("\n   No specific suspects identified.")
            
    print("\n=================================================")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Generate a report of network incidents.")
    parser.add_argument('--db-path', default='../../logs/lanbb.sqlite', help="Path to the SQLite database.")
    parser.add_argument('--limit', type=int, default=10, help="Number of incidents to show.")
    args = parser.parse_args()

    try:
        conn = get_db_connection(args.db_path)
        render_incident_report(conn, args.limit)
        conn.close()
    except sqlite3.OperationalError as e:
        print(f"Error connecting to database: {e}")
        print("Please ensure the database exists and the path is correct.")

