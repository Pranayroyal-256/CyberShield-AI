from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.telemetry import AnomalyResult
from app.models.user import User
from app.services.anomaly.detector import run_anomaly_detection

router = APIRouter(prefix="/api/anomaly", tags=["ML Anomaly Detection"])


class AnomalyAnalyzeRequest(BaseModel):
    records: Optional[List[Dict[str, Any]]] = None
    contamination: float = Field(0.1, ge=0.02, le=0.4)


@router.post("/analyze")
def analyze_anomalies(
    payload: AnomalyAnalyzeRequest = AnomalyAnalyzeRequest(),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        output = run_anomaly_detection(
            records=payload.records,
            contamination=payload.contamination,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    row = AnomalyResult(
        user_id=current_user.id,
        dataset_name=output["dataset_name"],
        model_version=output["model_version"],
        total_records=output["total_records"],
        anomaly_count=output["anomaly_count"],
        avg_anomaly_score=output["avg_anomaly_score"],
        results_json={"records": output["records"]},
        evaluation_json=output["evaluation"],
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    output["result_id"] = row.id
    output["created_at"] = row.created_at.isoformat()
    return output


@router.get("/results")
def list_anomaly_results(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(AnomalyResult)
        .filter(AnomalyResult.user_id == current_user.id)
        .order_by(AnomalyResult.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": r.id,
                "dataset_name": r.dataset_name,
                "model_version": r.model_version,
                "total_records": r.total_records,
                "anomaly_count": r.anomaly_count,
                "avg_anomaly_score": r.avg_anomaly_score,
                "evaluation": r.evaluation_json,
                "records": r.results_json.get("records", []),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }
