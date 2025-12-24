from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import threading
import uvicorn
import pandas as pd
from firewall_engine import engine
from database import get_db_connection, init_db, check_threat, add_threat

# Init DB
init_db()

app = FastAPI(title="Firewall Simulator")

# CORS (Allow frontend to talk to backend)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Static Files (Frontend)
app.mount("/static", StaticFiles(directory="static"), name="static")

# --- API ENDPOINTS ---

@app.get("/")
async def read_root():
    # Serve the main HTML dashboard
    with open("static/index.html", "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())

@app.get("/api/status")
def get_status():
    return {"running": engine.running}

@app.post("/api/control")
def control_sniffer(action: str):
    if action == "start":
        if not engine.running:
            t = threading.Thread(target=engine.start_sniffer, daemon=True)
            t.start()
        return {"status": "started"}
    elif action == "stop":
        engine.stop_sniffer()
        return {"status": "stopped"}

@app.get("/api/logs")
def get_logs():
    conn = get_db_connection()
    try:
        # Get last 50 logs
        df = pd.read_sql_query("SELECT * FROM logs ORDER BY id DESC LIMIT 50", conn)
        return df.to_dict(orient="records")
    finally:
        conn.close()

@app.get("/api/stats")
def get_stats():
    conn = get_db_connection()
    try:
        total = conn.execute("SELECT count(*) FROM logs").fetchone()[0]
        blocked = conn.execute("SELECT count(*) FROM logs WHERE action LIKE 'BLOCK%'").fetchone()[0]
        
        # Protocol breakdown
        protocols = pd.read_sql_query("SELECT protocol, count(*) as count FROM logs GROUP BY protocol", conn)
        
        return {
            "total_packets": total,
            "blocked_packets": blocked,
            "allowed_packets": total - blocked,
            "protocols": protocols.to_dict(orient="records")
        }
    finally:
        conn.close()
        
@app.get("/api/threats")
def get_threats():
    conn = get_db_connection()
    try:
        df = pd.read_sql_query("SELECT * FROM threat_intel", conn)
        return df.to_dict(orient="records")
    finally:
        conn.close()

@app.post("/api/threats")
def create_threat(ip: str, notes: str = "Manual Block"):
    if add_threat(ip, 100, notes):
        return {"status": "added", "ip": ip}
    return {"status": "error"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
