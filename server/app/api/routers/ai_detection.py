from collections import defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.api.audit import log_audit_event
from app.api.dependencies import get_current_user, require_roles
from app.database import get_db
from app.models import AIModelRun, AIPredictionRecord, NetworkFlow, User
from app.schemas import (
    AIBehaviorProfileItem,
    AIDetectionOverviewResponse,
    AIModelRunRow,
    AIPredictRequest,
    AIPredictionRow,
    AITrainRequest,
)
from app.services.ai_engine import RESTRICTED_PORTS, ai_engine

router = APIRouter(prefix="/api/ai-detection", tags=["AI Detection Module"])


@router.get("/overview", response_model=AIDetectionOverviewResponse)
def get_ai_detection_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    models_db = db.query(AIModelRun).order_by(AIModelRun.trained_at.desc(), AIModelRun.id.desc()).all()
    preds_db = (
        db.query(AIPredictionRecord)
        .order_by(AIPredictionRecord.predicted_at.desc(), AIPredictionRecord.id.desc())
        .limit(40)
        .all()
    )

    flows = db.query(NetworkFlow).limit(300).all()
    ip_stats = defaultdict(lambda: {"count": 0, "bytes": 0, "syns": 0, "priv_hits": 0})
    for f in flows:
        st = ip_stats[f.source_ip]
        st["count"] += 1
        st["bytes"] += f.packet_length or 0
        if f.flag and "SYN" in f.flag.upper():
            st["syns"] += 1
        if (f.destination_port or 0) in RESTRICTED_PORTS:
            st["priv_hits"] += 1

    behaviors = [
        AIBehaviorProfileItem(
            ip_address=ip,
            behavior_label=(
                "Lateral Probe" if st["priv_hits"] >= 2 else ("Volumetric Burst" if st["syns"] >= 2 else "Normal")
            ),
            flow_count=st["count"],
            avg_packet_size=round(st["bytes"] / max(st["count"], 1), 1),
            syn_count=st["syns"],
            risk_score=min(95, 15 + st["priv_hits"] * 25 + st["syns"] * 12),
        )
        for ip, st in sorted(ip_stats.items(), key=lambda x: x[1]["priv_hits"] * 2 + x[1]["syns"], reverse=True)[:10]
    ]

    artifacts = ai_engine.list_artifacts()
    avg_f1 = round(sum(m.f1_score for m in models_db) / len(models_db), 1) if models_db else 0.0
    latest_ver = models_db[0].model_version if models_db else ("sklearn-db-v1" if artifacts else "unfitted-v0")

    return AIDetectionOverviewResponse(
        models=[AIModelRunRow.model_validate(m) for m in models_db],
        predictions=[AIPredictionRow.model_validate(p) for p in preds_db],
        behaviors=behaviors,
        total_models=len(models_db),
        total_predictions=len(preds_db),
        avg_f1_score=avg_f1,
        critical_predictions=sum(1 for p in preds_db if p.severity == "Critical"),
        artifact_loaded=len(artifacts) > 0,
        active_model_version=latest_ver,
        available_artifacts=artifacts,
    )


@router.post("/reload-artifact")
def reload_artifact(current_user: User = Depends(require_roles(["Administrator", "Team Lead", "Security Analyst"]))):
    loaded = ai_engine.reload_all()
    return {"loaded": len(loaded) > 0, "artifacts": loaded}


@router.post("/train", response_model=AIModelRunRow)
def train_ai_model(
    body: AITrainRequest,
    current_user: User = Depends(require_roles(["Administrator", "Team Lead", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    flows = db.query(NetworkFlow).order_by(NetworkFlow.timestamp.desc()).limit(2000).all()
    metrics = ai_engine.train_on_flows(
        flows=flows,
        model_name=body.model_name.strip(),
        model_type=body.model_type.strip(),
        dataset_name=body.dataset_name.strip(),
    )

    run = AIModelRun(
        model_name=body.model_name.strip(),
        model_type=body.model_type.strip(),
        dataset_name=body.dataset_name.strip(),
        sample_count=metrics["sample_count"],
        accuracy=metrics["accuracy"],
        precision_score=metrics["precision_score"],
        recall_score=metrics["recall_score"],
        f1_score=metrics["f1_score"],
        false_positive_rate=metrics["false_positive_rate"],
        metrics_source=metrics["metrics_source"],
        model_version=metrics["model_version"],
        artifact_path=metrics["artifact_path"],
        status="READY",
        trained_by=current_user.name or current_user.email,
        trained_at=datetime.utcnow(),
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action="AI_MODEL_TRAINED",
        target_type="AI_MODEL_RUN",
        status="SUCCESS",
        details={"model_name": run.model_name, "f1_score": run.f1_score, "source": run.metrics_source},
    )
    return AIModelRunRow.model_validate(run)


@router.post("/predict", response_model=AIPredictionRow)
def run_ai_prediction(
    body: AIPredictRequest,
    current_user: User = Depends(require_roles(["Administrator", "Team Lead", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    res = ai_engine.predict_flow(
        model_name=body.model_name.strip(),
        source_ip=body.source_ip.strip(),
        port=body.port,
        packet_length=body.packet_length,
        protocol=body.protocol.strip().upper(),
        flag=body.flag,
    )
    pred = AIPredictionRecord(
        model_name=body.model_name.strip(),
        source_ip=body.source_ip.strip(),
        target_ip=body.target_ip.strip(),
        protocol=body.protocol.strip().upper(),
        port=body.port,
        predicted_class=res["predicted_class"],
        behavior_label=res["behavior_label"],
        confidence_score=res["confidence_score"],
        risk_score=res["risk_score"],
        severity=res["severity"],
        rationale=res["rationale"],
        inference_source=res["inference_source"],
        model_version=res["model_version"],
        predicted_at=datetime.utcnow(),
    )
    db.add(pred)
    db.commit()
    db.refresh(pred)

    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action="AI_PREDICTION_RUN",
        target_type="AI_PREDICTION",
        status="SUCCESS",
        details={"source_ip": pred.source_ip, "predicted_class": pred.predicted_class},
    )
    return AIPredictionRow.model_validate(pred)