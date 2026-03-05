"""
Real-Time AI Threat Intelligence Dashboard
==========================================
Backend API — main.py  (FastAPI + WebSockets)

• Consumes threat-alerts and ai-explanations from Kafka
• Persists every alert to PostgreSQL
• Pushes live alerts to all connected browser clients via WebSocket
• Exposes REST endpoints for historical data and statistics
"""

import os
import json
import asyncio
import logging
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [BACKEND] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
DATABASE_URL    = os.getenv("DATABASE_URL", "postgresql://threat_user:threat_pass@localhost:5432/threat_db")
CORS_ORIGINS    = os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",")

# ── WebSocket connection manager ──────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)
        log.info(f"WS client connected — total: {len(self.active)}")

    def disconnect(self, ws: WebSocket):
        self.active.remove(ws)
        log.info(f"WS client disconnected — total: {len(self.active)}")

    async def broadcast(self, data: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active.remove(ws)

manager = ConnectionManager()

# ── Database setup (SQLAlchemy async) ─────────────────────────────────────────
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy import Column, String, Float, DateTime, JSON, Integer, select, func, desc

DB_URL  = DATABASE_URL.replace("postgresql://", "postgresql+asyncpg://")
engine  = create_async_engine(DB_URL, echo=False, pool_pre_ping=True)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
Base    = declarative_base()

class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id             = Column(Integer, primary_key=True, autoincrement=True)
    threat_id      = Column(String, unique=True, index=True)
    timestamp      = Column(DateTime(timezone=True))
    threat_type    = Column(String, index=True)
    severity       = Column(String, index=True)
    src_ip         = Column(String)
    dst_ip         = Column(String)
    description    = Column(String)
    evidence       = Column(JSON)
    confidence     = Column(Float)
    ai_explanation = Column(JSON, nullable=True)

async def get_db():
    async with AsyncSessionLocal() as session:
        yield session

async def save_alert(alert: dict):
    async with AsyncSessionLocal() as db:
        try:
            ts = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))
            obj = ThreatAlert(
                threat_id      = alert["threat_id"],
                timestamp      = ts,
                threat_type    = alert["threat_type"],
                severity       = alert["severity"],
                src_ip         = alert["src_ip"],
                dst_ip         = alert["dst_ip"],
                description    = alert["description"],
                evidence       = alert.get("evidence", {}),
                confidence     = alert.get("confidence", 0.0),
                ai_explanation = alert.get("ai_explanation"),
            )
            db.add(obj)
            await db.commit()
        except Exception as e:
            log.error(f"DB save error: {e}")
            await db.rollback()

# ── Kafka consumer tasks ──────────────────────────────────────────────────────

async def kafka_consumer_loop(topic: str, group_id: str):
    """Async wrapper around blocking kafka consumer."""
    import threading

    loop = asyncio.get_event_loop()

    def _consume():
        from kafka import KafkaConsumer
        for attempt in range(20):
            try:
                consumer = KafkaConsumer(
                    topic,
                    bootstrap_servers=KAFKA_BOOTSTRAP,
                    value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                    group_id=group_id,
                    auto_offset_reset="latest",
                )
                log.info(f"Kafka consumer ready — topic: {topic}")
                for msg in consumer:
                    alert = msg.value
                    # schedule coroutines on the event loop from this thread
                    asyncio.run_coroutine_threadsafe(
                        handle_alert(alert), loop
                    )
            except Exception as e:
                log.warning(f"Kafka consumer error ({attempt+1}/20): {e}")
                import time; time.sleep(5)

    t = threading.Thread(target=_consume, daemon=True)
    t.start()


async def handle_alert(alert: dict):
    await save_alert(alert)
    await manager.broadcast({"type": "new_alert", "data": alert})
    log.info(f"Broadcast: {alert['threat_type']} [{alert['severity']}]")


# ── App lifespan ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    log.info("Database tables ready ✓")

    # Start Kafka consumers
    await kafka_consumer_loop("threat-alerts",   "backend-alerts")
    await kafka_consumer_loop("ai-explanations", "backend-ai")
    log.info("Kafka consumers started ✓")

    yield
    await engine.dispose()


# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="AI Threat Intelligence Dashboard API",
    description="Real-time network threat detection with AI explanations",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── WebSocket endpoint ────────────────────────────────────────────────────────

@app.websocket("/ws/threats")
async def ws_threats(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        # Keep alive — wait for client disconnect
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)


# ── REST endpoints ────────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.get("/api/threats")
async def get_threats(
    page:        int = Query(1, ge=1),
    limit:       int = Query(50, ge=1, le=200),
    severity:    Optional[str] = None,
    threat_type: Optional[str] = None,
):
    async with AsyncSessionLocal() as db:
        q = select(ThreatAlert).order_by(desc(ThreatAlert.id))
        if severity:
            q = q.where(ThreatAlert.severity == severity.upper())
        if threat_type:
            q = q.where(ThreatAlert.threat_type == threat_type.upper())

        total_q = select(func.count()).select_from(q.subquery())
        total   = (await db.execute(total_q)).scalar()

        q       = q.offset((page - 1) * limit).limit(limit)
        rows    = (await db.execute(q)).scalars().all()

        return {
            "total": total,
            "page":  page,
            "limit": limit,
            "data":  [_row_to_dict(r) for r in rows],
        }


@app.get("/api/threats/{threat_id}")
async def get_threat(threat_id: str):
    async with AsyncSessionLocal() as db:
        row = (await db.execute(
            select(ThreatAlert).where(ThreatAlert.threat_id == threat_id)
        )).scalar_one_or_none()
        if not row:
            from fastapi import HTTPException
            raise HTTPException(404, "Threat not found")
        return _row_to_dict(row)


@app.get("/api/stats")
async def get_stats():
    async with AsyncSessionLocal() as db:
        total = (await db.execute(
            select(func.count()).select_from(ThreatAlert)
        )).scalar()

        by_severity = (await db.execute(
            select(ThreatAlert.severity, func.count())
            .group_by(ThreatAlert.severity)
        )).all()

        by_type = (await db.execute(
            select(ThreatAlert.threat_type, func.count())
            .group_by(ThreatAlert.threat_type)
            .order_by(desc(func.count()))
        )).all()

        recent_24h = (await db.execute(
            select(func.count()).select_from(ThreatAlert).where(
                ThreatAlert.timestamp >= datetime.now(timezone.utc).replace(hour=0, minute=0, second=0)
            )
        )).scalar()

        return {
            "total_alerts":    total,
            "alerts_today":    recent_24h,
            "by_severity":     dict(by_severity),
            "by_threat_type":  dict(by_type),
            "ws_clients":      len(manager.active),
        }


def _row_to_dict(r: ThreatAlert) -> dict:
    return {
        "id":             r.id,
        "threat_id":      r.threat_id,
        "timestamp":      r.timestamp.isoformat() if r.timestamp else None,
        "threat_type":    r.threat_type,
        "severity":       r.severity,
        "src_ip":         r.src_ip,
        "dst_ip":         r.dst_ip,
        "description":    r.description,
        "evidence":       r.evidence,
        "confidence":     r.confidence,
        "ai_explanation": r.ai_explanation,
    }
