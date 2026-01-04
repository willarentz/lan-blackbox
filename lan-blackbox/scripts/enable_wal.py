import sqlite3
import os

db_path = 'logs/lanbb.sqlite'

if not os.path.exists(db_path):
    print(f"Database {db_path} does not exist yet.")
else:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Check current mode
    cursor.execute("PRAGMA journal_mode;")
    mode = cursor.fetchone()[0]
    print(f"Current journal mode: {mode}")
    
    if mode.upper() != 'WAL':
        print("Enabling WAL mode...")
        cursor.execute("PRAGMA journal_mode=WAL;")
        conn.commit()
        
        cursor.execute("PRAGMA journal_mode;")
        new_mode = cursor.fetchone()[0]
        print(f"New journal mode: {new_mode}")
    else:
        print("WAL mode is already enabled.")
    
    conn.close()
