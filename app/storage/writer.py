import sqlite3
import threading
import queue
import time
import os

class DbWriter(threading.Thread):
    def __init__(self, db_path):
        super().__init__(daemon=True)
        self.db_path = db_path
        self.queue = queue.Queue()
        self.running = True
        
        # Ensure db directory exists
        db_dir = os.path.dirname(db_path)
        if not os.path.exists(db_dir):
            os.makedirs(db_dir)

    def run(self):
        """Main loop that processes write queries sequentially."""
        conn = None
        while self.running:
            try:
                # Open connection only when needed, or keep open? 
                # Keeping open is better for WAL mode performance.
                if conn is None:
                    conn = sqlite3.connect(self.db_path, timeout=60.0, check_same_thread=False)
                    conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA synchronous=NORMAL;") # Faster writes, slightly less safe but okay for logs
                
                # Get a batch of queries (up to 100)
                batch = []
                try:
                    # Blocking get for first item
                    item = self.queue.get(timeout=1.0)
                    batch.append(item)
                    
                    # Non-blocking get for rest
                    for _ in range(99):
                        try:
                            batch.append(self.queue.get_nowait())
                        except queue.Empty:
                            break
                except queue.Empty:
                    continue # Loop back and check running status

                # Execute batch
                cursor = conn.cursor()
                try:
                    with conn:
                        for sql, params in batch:
                            cursor.execute(sql, params)
                except sqlite3.Error as e:
                    print(f"DbWriter Error: {e}")
                    # If DB is corrupt or locked hard, maybe close/reopen?
                    # For now just log. Ideally we might want to retry specific failed items but
                    # batching makes that hard.
                
                # Mark tasks as done
                for _ in batch:
                    self.queue.task_done()

            except Exception as e:
                print(f"DbWriter Critical Error: {e}")
                if conn:
                    try: conn.close()
                    except: pass
                    conn = None
                time.sleep(1) # Backoff before reconnecting

        if conn:
            conn.close()

    def submit(self, sql, params=()):
        """Submit a query to be executed asynchronously."""
        self.queue.put((sql, params))

# Global instance
_writer = None
_lock = threading.Lock()

def init_writer(db_path):
    global _writer
    with _lock:
        if _writer is None:
            _writer = DbWriter(db_path)
            _writer.start()
    return _writer

def get_writer():
    return _writer
