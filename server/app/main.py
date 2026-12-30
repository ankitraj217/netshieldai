
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import engine
from app.models import Base
from app.api.routers import (
    auth,
    audit_logs,
    teams,
    users,
    traffic,
    anomaly,
    intrusion,
    alerts,
    analytics,
    ai_detection,
)

# Create database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="NetShield AI - User Management API",
    version="1.0.0",
)

# CORS configuration
cors_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv(
        "CORS_ORIGINS"
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(teams.router)
app.include_router(audit_logs.router)
app.include_router(traffic.router)
app.include_router(anomaly.router)
app.include_router(intrusion.router)
app.include_router(alerts.router)
app.include_router(analytics.router)
app.include_router(ai_detection.router)


@app.get("/")
def root():
    return {
        "status": "running",
        "module": "Module 1 - User Management & RBAC",
    }
