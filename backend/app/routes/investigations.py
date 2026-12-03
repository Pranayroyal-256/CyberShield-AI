from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.investigation import Investigation, InvestigationRelationship
from app.models.scan import Scan
from app.models.telemetry import ForensicTimelineEvent
from app.models.user import User
from app.services.investigation.graph_service import (
    attach_scan_evidence_to_investigation,
    build_graph_payload,
)

router = APIRouter(prefix="/api/investigations", tags=["Threat Investigations"])


class CreateInvestigationRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    scan_ids: List[int] = Field(default_factory=list)


class AttachScanRequest(BaseModel):
    scan_id: int


class AddRelationshipRequest(BaseModel):
    source_node_label: str = Field(..., min_length=1, max_length=200)
    source_node_type: str = Field(..., pattern="^(url|domain|ip|file|indicator|intelligence_source|security_event|investigation)$")
    target_node_label: str = Field(..., min_length=1, max_length=200)
    target_node_type: str = Field(..., pattern="^(url|domain|ip|file|indicator|intelligence_source|security_event|investigation)$")
    relationship_type: str = Field(..., min_length=2, max_length=64)
    relationship_category: str = Field(..., pattern="^(directly_observed|intelligence_source|inferred)$")
    evidence_description: str = Field(..., min_length=5, max_length=1000)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_investigation(
    payload: CreateInvestigationRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = Investigation(
        user_id=current_user.id,
        title=payload.title.strip(),
        description=payload.description.strip(),
        status="open",
    )
    db.add(inv)
    db.flush()

    db.add(
        ForensicTimelineEvent(
            user_id=current_user.id,
            investigation_id=inv.id,
            event_type="investigation_created",
            category="investigation",
            severity="info",
            description=f"Created Threat Investigation '{inv.title}'.",
            evidence_ref=f"investigation:{inv.id}",
            metadata_json={"title": inv.title},
        )
    )

    attached_count = 0
    for sid in payload.scan_ids:
        scan = db.query(Scan).filter(Scan.id == sid, Scan.user_id == current_user.id).first()
        if scan:
            attached_count += attach_scan_evidence_to_investigation(db, inv, scan)
            db.add(
                ForensicTimelineEvent(
                    user_id=current_user.id,
                    scan_id=scan.id,
                    investigation_id=inv.id,
                    event_type="evidence_added",
                    category="investigation",
                    severity=scan.severity,
                    description=f"Attached scan #{scan.id} ({scan.input_value}) to investigation '{inv.title}'.",
                    evidence_ref=f"investigation:{inv.id}",
                    metadata_json={"scan_id": scan.id},
                )
            )

    db.commit()
    db.refresh(inv)
    return {
        "id": inv.id,
        "title": inv.title,
        "description": inv.description,
        "status": inv.status,
        "relationships_added": attached_count,
        "created_at": inv.created_at.isoformat(),
    }


@router.get("")
def list_investigations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(Investigation)
        .filter(Investigation.user_id == current_user.id)
        .order_by(Investigation.created_at.desc())
        .all()
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": inv.id,
                "title": inv.title,
                "description": inv.description,
                "status": inv.status,
                "relationship_count": len(inv.relationships),
                "created_at": inv.created_at.isoformat(),
            }
            for inv in rows
        ],
    }


@router.get("/{investigation_id}")
def get_investigation(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.user_id == current_user.id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    return {
        "id": inv.id,
        "title": inv.title,
        "description": inv.description,
        "status": inv.status,
        "created_at": inv.created_at.isoformat(),
        "relationships": [
            {
                "id": r.id,
                "source_node_label": r.source_node_label,
                "source_node_type": r.source_node_type,
                "target_node_label": r.target_node_label,
                "target_node_type": r.target_node_type,
                "relationship_type": r.relationship_type,
                "relationship_category": r.relationship_category,
                "evidence_description": r.evidence_description,
            }
            for r in inv.relationships
        ],
    }


@router.post("/{investigation_id}/attach-scan")
def attach_scan_to_investigation(
    investigation_id: int,
    payload: AttachScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.user_id == current_user.id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    scan = db.query(Scan).filter(Scan.id == payload.scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    added = attach_scan_evidence_to_investigation(db, inv, scan)
    db.add(
        ForensicTimelineEvent(
            user_id=current_user.id,
            scan_id=scan.id,
            investigation_id=inv.id,
            event_type="evidence_added",
            category="investigation",
            severity=scan.severity,
            description=f"Attached scan #{scan.id} evidence to investigation '{inv.title}'.",
            evidence_ref=f"investigation:{inv.id}",
            metadata_json={"scan_id": scan.id, "relationships_added": added},
        )
    )
    db.commit()
    return {"attached": True, "relationships_added": added}


@router.post("/{investigation_id}/relationships", status_code=status.HTTP_201_CREATED)
def add_manual_relationship(
    investigation_id: int,
    payload: AddRelationshipRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.user_id == current_user.id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    rel = InvestigationRelationship(
        investigation_id=inv.id,
        source_node_key=f"{payload.source_node_type}:{payload.source_node_label.strip().lower()}",
        source_node_label=payload.source_node_label.strip(),
        source_node_type=payload.source_node_type,
        target_node_key=f"{payload.target_node_type}:{payload.target_node_label.strip().lower()}",
        target_node_label=payload.target_node_label.strip(),
        target_node_type=payload.target_node_type,
        relationship_type=payload.relationship_type.strip(),
        relationship_category=payload.relationship_category,
        evidence_description=payload.evidence_description.strip(),
    )
    db.add(rel)
    db.add(
        ForensicTimelineEvent(
            user_id=current_user.id,
            investigation_id=inv.id,
            event_type="evidence_added",
            category="investigation",
            severity="info",
            description=f"Analyst recorded {payload.relationship_category} relationship '{payload.relationship_type}'.",
            evidence_ref=f"investigation:{inv.id}",
            metadata_json={"source": payload.source_node_label, "target": payload.target_node_label},
        )
    )
    db.commit()
    db.refresh(rel)
    return {"id": rel.id, "relationship_type": rel.relationship_type}


@router.get("/{investigation_id}/graph")
def get_investigation_graph(
    investigation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.user_id == current_user.id)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    rels = (
        db.query(InvestigationRelationship)
        .filter(InvestigationRelationship.investigation_id == inv.id)
        .all()
    )
    graph = build_graph_payload(rels)
    return {
        "investigation": {
            "id": inv.id,
            "title": inv.title,
            "description": inv.description,
            "status": inv.status,
        },
        "graph": graph,
    }
