from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.telemetry import SecurityPostureSnapshot
from app.models.user import User
from app.services.posture_service import compute_security_posture, record_posture_snapshot

router = APIRouter(prefix="/api/posture", tags=["Security Posture"])


@router.get("/score")
def get_posture_score(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return record_posture_snapshot(db, current_user)


@router.get("/history")
def get_posture_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityPostureSnapshot)
        .filter(SecurityPostureSnapshot.user_id == current_user.id)
        .order_by(SecurityPostureSnapshot.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "count": len(rows),
        "history": [
            {
                "id": r.id,
                "overall_score": r.overall_score,
                "categories": r.categories_json,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/recommendations")
def get_posture_recommendations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    posture = compute_security_posture(db, current_user)
    return {
        "overall_score": posture["overall_score"],
        "weaknesses": posture["weaknesses"],
        "recommendations": posture["recommendations"],
    }
