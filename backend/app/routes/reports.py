import os
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.scan import Report, Scan
from app.models.telemetry import ForensicTimelineEvent
from app.models.user import User
from app.services.report_service import generate_scan_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


class GenerateReportRequest(BaseModel):
    scan_id: int
    format: str = Field("pdf", pattern="^(pdf|csv)$")


@router.get("")
def list_reports(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(Report)
        .filter(Report.user_id == current_user.id)
        .order_by(Report.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": r.id,
                "scan_id": r.scan_id,
                "report_format": r.report_format,
                "filename": os.path.basename(r.report_path),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def create_report(
    payload: GenerateReportRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == payload.scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    try:
        report = generate_scan_report(db, current_user.id, scan, payload.format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    db.add(
        ForensicTimelineEvent(
            user_id=current_user.id,
            scan_id=scan.id,
            event_type="report_generated",
            category="reporting",
            severity="info",
            description=f"Generated {report.report_format.upper()} report #{report.id} for scan #{scan.id}.",
            evidence_ref=f"report:{report.id}",
            metadata_json={"format": report.report_format},
        )
    )
    db.commit()

    return {
        "id": report.id,
        "scan_id": report.scan_id,
        "report_format": report.report_format,
        "filename": os.path.basename(report.report_path),
        "download_url": f"/api/reports/{report.id}/download",
        "created_at": report.created_at.isoformat(),
    }


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = (
        db.query(Report)
        .filter(Report.id == report_id, Report.user_id == current_user.id)
        .first()
    )
    if not report or not os.path.exists(report.report_path):
        raise HTTPException(status_code=404, detail="Report file not found.")

    media_type = "application/pdf" if report.report_format == "pdf" else "text/csv"
    return FileResponse(
        path=report.report_path,
        media_type=media_type,
        filename=os.path.basename(report.report_path),
    )
