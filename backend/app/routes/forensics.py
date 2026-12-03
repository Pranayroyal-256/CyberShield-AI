from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.telemetry import ForensicTimelineEvent
from app.models.user import User

router = APIRouter(prefix="/api/forensics", tags=["Digital Forensics Timeline"])


@router.get("/timeline")
def get_forensic_timeline(
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(ForensicTimelineEvent).filter(ForensicTimelineEvent.user_id == current_user.id)
    if category and category != "all":
        query = query.filter(ForensicTimelineEvent.category == category)
    if severity and severity != "all":
        query = query.filter(ForensicTimelineEvent.severity == severity)
    if q:
        query = query.filter(ForensicTimelineEvent.description.ilike(f"%{q.strip()}%"))

    total = query.count()
    order_col = ForensicTimelineEvent.created_at.asc() if order == "asc" else ForensicTimelineEvent.created_at.desc()
    rows = query.order_by(order_col).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "timezone_standard": "UTC",
        "events": [
            {
                "id": e.id,
                "scan_id": e.scan_id,
                "investigation_id": e.investigation_id,
                "event_type": e.event_type,
                "category": e.category,
                "severity": e.severity,
                "description": e.description,
                "evidence_ref": e.evidence_ref,
                "metadata": e.metadata_json,
                "created_at": e.created_at.isoformat(),
            }
            for e in rows
        ],
    }


@router.get("/timeline/{event_id}")
def get_forensic_event_detail(
    event_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = (
        db.query(ForensicTimelineEvent)
        .filter(ForensicTimelineEvent.id == event_id, ForensicTimelineEvent.user_id == current_user.id)
        .first()
    )
    if not ev:
        raise HTTPException(status_code=404, detail="Forensic timeline event not found.")

    return {
        "id": ev.id,
        "scan_id": ev.scan_id,
        "investigation_id": ev.investigation_id,
        "event_type": ev.event_type,
        "category": ev.category,
        "severity": ev.severity,
        "description": ev.description,
        "evidence_ref": ev.evidence_ref,
        "metadata": ev.metadata_json,
        "created_at": ev.created_at.isoformat(),
    }
