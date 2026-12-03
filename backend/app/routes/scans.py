from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.scan import Indicator, IntelligenceSource, Scan
from app.models.user import User
from app.services.detection.file_scanner import safely_analyze_uploaded_file
from app.services.detection.ip_analyzer import validate_and_analyze_ip
from app.services.detection.url_scanner import validate_and_analyze_url
from app.services.intelligence.providers import query_abuseipdb, query_urlhaus, query_virustotal
from app.services.monitoring.ws_manager import ws_manager
from app.services.scan_pipeline import persist_scan_with_etie

router = APIRouter(prefix="/api/scan", tags=["Scanners & ETIE"])


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)


class IpScanRequest(BaseModel):
    ip: str = Field(..., min_length=2, max_length=64)


@router.post("/url")
async def scan_url(
    payload: UrlScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        detector_output = validate_and_analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    skip_reason = "skipped_ssrf_private_target" if detector_output["ssrf_blocked"] else ""
    vt = await query_virustotal("url", detector_output["normalized_url"], skip_reason=skip_reason)
    uh = await query_urlhaus("url", detector_output["normalized_url"], skip_reason=skip_reason)

    response = await persist_scan_with_etie(
        db=db,
        user_id=current_user.id,
        scan_type="url",
        input_value=detector_output["normalized_url"],
        detector_output=detector_output,
        intelligence_sources=[vt, uh],
    )
    if response["risk_score"] >= 40:
        await ws_manager.broadcast_event({
            "type": "new_threat_event",
            "scan_id": response["scan_id"],
            "title": f"{response['severity'].upper()} URL Risk Detected",
            "severity": response["severity"],
            "indicator": response["input_value"],
            "is_simulated": False,
            "created_at": response["created_at"],
        })
    return response


@router.post("/ip")
async def scan_ip(
    payload: IpScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        detector_output = validate_and_analyze_ip(payload.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    skip_reason = "" if detector_output["is_public"] else f"skipped_non_public_{detector_output['scope']}"
    vt = await query_virustotal("ip", detector_output["ip"], skip_reason=skip_reason)
    abuse = await query_abuseipdb(detector_output["ip"], skip_reason=skip_reason)

    response = await persist_scan_with_etie(
        db=db,
        user_id=current_user.id,
        scan_type="ip",
        input_value=detector_output["ip"],
        detector_output=detector_output,
        intelligence_sources=[vt, abuse],
    )
    if response["risk_score"] >= 40:
        await ws_manager.broadcast_event({
            "type": "new_threat_event",
            "scan_id": response["scan_id"],
            "title": f"{response['severity'].upper()} IP Risk Detected",
            "severity": response["severity"],
            "indicator": response["input_value"],
            "is_simulated": False,
            "created_at": response["created_at"],
        })
    return response


@router.post("/file")
async def scan_file(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        detector_output = await safely_analyze_uploaded_file(file)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    sha256_hash = detector_output["sha256"]
    vt = await query_virustotal("file", sha256_hash)
    uh = await query_urlhaus("file", sha256_hash)

    response = await persist_scan_with_etie(
        db=db,
        user_id=current_user.id,
        scan_type="file",
        input_value=f"{detector_output['filename']} (sha256:{sha256_hash[:16]}...)",
        detector_output=detector_output,
        intelligence_sources=[vt, uh],
    )
    if response["risk_score"] >= 40:
        await ws_manager.broadcast_event({
            "type": "new_threat_event",
            "scan_id": response["scan_id"],
            "title": f"{response['severity'].upper()} File Risk Detected",
            "severity": response["severity"],
            "indicator": detector_output["filename"],
            "is_simulated": False,
            "created_at": response["created_at"],
        })
    return response


@router.get("/{scan_id}/explanation")
def get_scan_explanation(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    sources = db.query(IntelligenceSource).filter(IntelligenceSource.scan_id == scan.id).all()
    return {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "input_value": scan.input_value,
        "risk_score": scan.risk_score,
        "severity": scan.severity,
        "created_at": scan.created_at.isoformat(),
        "detector_details": scan.result.get("detector_details", {}),
        "etie": scan.result.get("etie", {}),
        "narrative": scan.result.get("narrative", {}),
        "mitre_mappings": scan.result.get("mitre_mappings", []),
        "intelligence_sources": [
            {
                "id": s.id,
                "provider": s.provider,
                "status": s.status,
                "lookup_timestamp": s.lookup_timestamp.isoformat(),
                "verification_status": s.verification_status,
                "response_summary": s.response_summary,
            }
            for s in sources
        ],
    }


@router.get("/{scan_id}/indicators")
def get_scan_indicators(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    rows = db.query(Indicator).filter(Indicator.scan_id == scan.id).all()
    return {
        "scan_id": scan.id,
        "count": len(rows),
        "indicators": [
            {
                "id": r.id,
                "indicator_type": r.indicator_type,
                "indicator_value": r.indicator_value,
                "severity": r.severity,
                "explanation": r.explanation,
                "score_contribution": r.score_contribution,
                "evidence_quality": r.evidence_quality,
                "detection_method": r.detection_method,
                "confidence": r.confidence,
                "recommended_action": r.recommended_action,
            }
            for r in rows
        ],
    }
