from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.scan import Scan
from app.models.user import User

router = APIRouter(prefix="/api/history", tags=["Scan History"])


@router.get("")
def list_history(
    scan_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    sort: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Scan).filter(Scan.user_id == current_user.id)
    if scan_type and scan_type != "all":
        query = query.filter(Scan.scan_type == scan_type.lower())
    if severity and severity != "all":
        query = query.filter(Scan.severity == severity.lower())
    if q:
        query = query.filter(Scan.input_value.ilike(f"%{q.strip()}%"))

    total = query.count()
    order_col = Scan.created_at.asc() if sort == "asc" else Scan.created_at.desc()
    items = query.order_by(order_col).offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "input_value": s.input_value,
                "risk_score": s.risk_score,
                "severity": s.severity,
                "created_at": s.created_at.isoformat(),
            }
            for s in items
        ],
    }


@router.get("/{scan_id}")
def get_history_item(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    return {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "input_value": scan.input_value,
        "risk_score": scan.risk_score,
        "severity": scan.severity,
        "result": scan.result,
        "created_at": scan.created_at.isoformat(),
    }


@router.delete("/{scan_id}")
def delete_history_item(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    db.delete(scan)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}
