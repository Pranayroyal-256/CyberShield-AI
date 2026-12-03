from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.investigation import MITRETechniqueMapping
from app.models.user import User
from app.services.investigation.mitre_service import MITRE_REFERENCE_METADATA, MITRE_TECHNIQUES

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK"])


@router.get("/techniques")
def list_mitre_techniques(current_user: User = Depends(get_current_user)):
    return {
        "reference": MITRE_REFERENCE_METADATA,
        "techniques": MITRE_TECHNIQUES,
    }


@router.get("/mappings")
def list_mitre_mappings(
    scan_id: int | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(MITRETechniqueMapping).filter(MITRETechniqueMapping.user_id == current_user.id)
    if scan_id is not None:
        query = query.filter(MITRETechniqueMapping.scan_id == scan_id)

    rows = query.order_by(MITRETechniqueMapping.created_at.desc()).limit(100).all()
    return {
        "reference": MITRE_REFERENCE_METADATA,
        "count": len(rows),
        "mappings": [
            {
                "id": r.id,
                "scan_id": r.scan_id,
                "technique_id": r.technique_id,
                "technique_name": r.technique_name,
                "tactic": r.tactic,
                "confidence": r.confidence,
                "evidence_description": r.evidence_description,
                "related_indicators": r.related_indicators,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }
