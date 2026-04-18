from fastapi import FastAPI, BackgroundTasks, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import List, Dict, Any
from engine import engine
import asyncio
import json
import time

app = FastAPI(title="Threat Detection Engine API")

# Mount static files for the dashboard
app.mount("/static", StaticFiles(directory="static"), name="static")


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        # Send history on connect
        if engine.alert_history:
            await websocket.send_text(json.dumps({"type": "history", "data": engine.alert_history}))

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        text = json.dumps(message)
        failed = []
        for connection in self.active_connections:
            try:
                await connection.send_text(text)
            except Exception:
                failed.append(connection)
        for f in failed:
            self.disconnect(f)

manager = ConnectionManager()
metrics = {"events_processed": 0, "start_time": time.time()}

@app.get("/")
def read_root():
    return FileResponse("static/index.html")

@app.post("/api/ingest_batch")
async def ingest_batch(batch: List[Dict[str, Any]]):
    metrics["events_processed"] += len(batch)
    
    alerts = []
    for event in batch:
        event_alerts = engine.process_event(event)
        if event_alerts:
            alerts.extend(event_alerts)
            
    if alerts:
        # Broadcast all generated alerts
        for alert in alerts:
            await manager.broadcast({"type": "alert", "data": alert})
            
    return {"status": "ok"}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Keep connection alive
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

async def metric_broadcaster():
    """Background task to broadcast EPS (Events Per Second) to the frontend"""
    last_processed = 0
    while True:
        await asyncio.sleep(1)
        eps = metrics["events_processed"] - last_processed
        last_processed = metrics["events_processed"]
        await manager.broadcast({"type": "metrics", "data": {"eps": eps, "total": metrics["events_processed"]}})

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(metric_broadcaster())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
