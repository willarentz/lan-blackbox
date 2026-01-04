import sqlite3
import os
import time
import random

def get_db_connection(db_path):
    """Establishes a connection to the SQLite database, ensuring the directory exists."""
    # Ensure the directory for the database exists before trying to connect.
    db_dir = os.path.dirname(db_path)
    if not os.path.exists(db_dir):
        os.makedirs(db_dir)
        
    # Increase timeout to 30s to handle high concurrency
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    
    # Enable Write-Ahead Logging (WAL) for better concurrency
    conn.execute("PRAGMA journal_mode=WAL;")
    
    conn.row_factory = sqlite3.Row
    return conn

def execute_with_retry(func, max_retries=5, delay=0.2):
    """Retries a database operation if it hits a lock."""
    for i in range(max_retries):
        try:
            return func()
        except sqlite3.OperationalError as e:
            if "locked" in str(e):
                if i < max_retries - 1:
                    sleep_time = delay * (1 + random.random()) # Jitter
                    time.sleep(sleep_time)
                    continue
            raise e

def init_db(db_path, schema_path):
    """Initializes the database from the schema file."""
    if not os.path.exists(os.path.dirname(db_path)):
        os.makedirs(os.path.dirname(db_path))
    
    conn = get_db_connection(db_path)
    with open(schema_path, 'r') as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
    print(f"Database initialized at {db_path}")

def get_db(config):
    """Returns a database connection."""
    db_path = config['storage']['sqlite_path']
    return get_db_connection(db_path)
