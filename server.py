from fastapi import FastAPI
from pydantic import BaseModel
from datetime import datetime, timedelta
import sqlite3
import hashlib
import os

app = FastAPI()

DB_FILE = "licenses.db"

# ===== INIT DATABASE =====
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            license_key TEXT PRIMARY KEY,
            expire_date TEXT,
            machine_id TEXT,
            max_devices INTEGER
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ===== REQUEST MODEL =====
class LicenseRequest(BaseModel):
    license_key: str
    machine_id: str

# ===== HASH MACHINE ID =====
def hash_machine(machine_id):
    return hashlib.sha256(machine_id.encode()).hexdigest()

# ===== VERIFY LICENSE =====
@app.post("/verify")
def verify_license(data: LicenseRequest):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()

    c.execute("SELECT expire_date, machine_id, max_devices FROM licenses WHERE license_key=?",
              (data.license_key,))
    row = c.fetchone()

    if not row:
        conn.close()
        return {"status": "invalid"}

    expire_date, stored_machine, max_devices = row

    # check expire
    if datetime.strptime(expire_date, "%Y-%m-%d") < datetime.now():
        conn.close()
        return {"status": "expired"}

    hashed_machine = hash_machine(data.machine_id)

    # First activation
    if stored_machine is None:
        c.execute("UPDATE licenses SET machine_id=? WHERE license_key=?",
                  (hashed_machine, data.license_key))
        conn.commit()
        conn.close()
        return {"status": "valid"}

    # Machine check
    if stored_machine != hashed_machine:
        conn.close()
        return {"status": "device_limit"}

    conn.close()
    return {"status": "valid"}


# ===== CREATE LICENSE (admin only) =====
@app.post("/create")
def create_license(days: int):
    license_key = hashlib.sha256(os.urandom(32)).hexdigest()[:16].upper()
    expire_date = (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")

    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("INSERT INTO licenses VALUES (?, ?, NULL, 1)",
              (license_key, expire_date))
    conn.commit()
    conn.close()

    return {
        "license_key": license_key,
        "expire_date": expire_date
    }