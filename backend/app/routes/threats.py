from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.scan import Indicator, IntelligenceSource, Scan
from app.models.user import User

router = APIRouter(prefix="/api/threats", tags=["Threat Intelligence"])

# Approximate country centroids used ONLY when an external provider explicitly reports a country_code.
COUNTRY_CENTROIDS = {
    "US": ("United States", 39.8, -98.6),
    "DE": ("Germany", 51.2, 10.4),
    "GB": ("United Kingdom", 55.3, -3.4),
    "FR": ("France", 46.2, 2.2),
    "NL": ("Netherlands", 52.1, 5.3),
    "SG": ("Singapore", 1.35, 103.8),
    "JP": ("Japan", 36.2, 138.2),
    "IN": ("India", 20.6, 78.9),
    "BR": ("Brazil", -14.2, -51.9),
    "AU": ("Australia", -25.3, 133.8),
    "CA": ("Canada", 56.1, -106.3),
}

SIMULATED_DEMO_MARKERS = [
    {
        "id": "demo-1",
        "indicator": "203.0.113.45 (RFC 5737 Demo)",
        "location": "Frankfurt, DE (Simulated Demo Marker)",
        "lat": 50.11,
        "lon": 8.68,
        "source": "Authorized Demo Generator",
        "severity": "high",
        "lookup_timestamp": "Simulated Demo Dataset",
        "evidence_status": "simulated_demo_location",
        "is_simulated": True,
    },
    {
        "id": "demo-2",
        "indicator": "198.51.100.77 (RFC 5737 Demo)",
        "location": "Virginia, US (Simulated Demo Marker)",
        "lat": 38.9,
        "lon": -77.0,
        "source": "Authorized Demo Generator",
        "severity": "critical",
        "lookup_timestamp": "Simulated Demo Dataset",
        "evidence_status": "simulated_demo_location",
        "is_simulated": True,
    },
    {
        "id": "demo-3",
        "indicator": "192.0.2.99 (RFC 5737 Demo)",
        "location": "Singapore, SG (Simulated Demo Marker)",
        "lat": 1.35,
        "lon": 103.82,
        "source": "Authorized Demo Generator",
        "severity": "moderate",
        "lookup_timestamp": "Simulated Demo Dataset",
        "evidence_status": "simulated_demo_location",
        "is_simulated": True,
    },
]


@router.get("/globe")
def get_globe_markers(
    include_simulated: bool = Query(True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Return threat intelligence markers for the 3D globe.
    Never invents geolocation for IPs; only plots source-reported country centroids
    or explicitly labeled simulated demonstration markers.
    """
    ip_scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id, Scan.scan_type == "ip")
        .order_by(Scan.created_at.desc())
        .limit(30)
        .all()
    )

    markers = []
    unlocated_count = 0
    for s in ip_scans:
        geo = s.result.get("detector_details", {}).get("geolocation", {})
        cc = (geo.get("country_code") or "").upper()
        if cc in COUNTRY_CENTROIDS:
            cname, lat, lon = COUNTRY_CENTROIDS[cc]
            markers.append({
                "id": f"scan-{s.id}",
                "scan_id": s.id,
                "indicator": s.input_value,
                "location": f"{cname} ({cc}) — Country-level source report",
                "lat": lat,
                "lon": lon,
                "source": geo.get("availability", "External Provider"),
                "severity": s.severity,
                "lookup_timestamp": s.created_at.isoformat(),
                "evidence_status": "source_reported_country_centroid",
                "is_simulated": False,
            })
        else:
            unlocated_count += 1

    if include_simulated:
        markers.extend(SIMULATED_DEMO_MARKERS)

    return {
        "disclaimer": (
            "This globe visualizes only verified source-reported country locations from your scans "
            "and explicitly labeled simulated demo markers. It does not represent all global cyberattacks "
            "or precise IP street-level geolocation."
        ),
        "verified_source_markers": sum(1 for m in markers if not m["is_simulated"]),
        "simulated_markers": sum(1 for m in markers if m["is_simulated"]),
        "unlocated_ip_scans": unlocated_count,
        "markers": markers,
    }


@router.get("")
def list_threats(
    severity: str | None = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    query = db.query(Scan).filter(Scan.user_id == current_user.id, Scan.risk_score >= 20)
    if severity and severity != "all":
        query = query.filter(Scan.severity == severity.lower())

    total = query.count()
    items = (
        query.order_by(Scan.risk_score.desc(), Scan.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "providers": [
            {
                "name": "VirusTotal",
                "configured": bool(settings.VIRUSTOTAL_API_KEY),
                "capabilities": ["URL", "IP", "File SHA-256"],
            },
            {
                "name": "AbuseIPDB",
                "configured": bool(settings.ABUSEIPDB_API_KEY),
                "capabilities": ["IPv4", "IPv6"],
            },
            {
                "name": "URLhaus",
                "configured": bool(settings.URLHAUS_API_KEY),
                "capabilities": ["Malicious URLs", "Payload SHA-256"],
            },
        ],
        "items": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "input_value": s.input_value,
                "risk_score": s.risk_score,
                "severity": s.severity,
                "created_at": s.created_at.isoformat(),
                "summary": s.result.get("etie", {}).get("structured_explanation", {}).get("what_was_detected", ""),
            }
            for s in items
        ],
    }


@router.get("/{threat_id}")
def get_threat_detail(
    threat_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == threat_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Threat record not found.")

    indicators = db.query(Indicator).filter(Indicator.scan_id == scan.id).all()
    sources = db.query(IntelligenceSource).filter(IntelligenceSource.scan_id == scan.id).all()
    return {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "input_value": scan.input_value,
        "risk_score": scan.risk_score,
        "severity": scan.severity,
        "created_at": scan.created_at.isoformat(),
        "etie": scan.result.get("etie", {}),
        "indicators": [
            {
                "indicator_type": i.indicator_type,
                "indicator_value": i.indicator_value,
                "severity": i.severity,
                "score_contribution": i.score_contribution,
                "evidence_quality": i.evidence_quality,
                "explanation": i.explanation,
            }
            for i in indicators
        ],
        "intelligence_sources": [
            {
                "provider": s.provider,
                "status": s.status,
                "verification_status": s.verification_status,
                "lookup_timestamp": s.lookup_timestamp.isoformat(),
                "response_summary": s.response_summary,
            }
            for s in sources
        ],
    }
