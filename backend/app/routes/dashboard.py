from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.investigation import Investigation
from app.models.scan import Scan
from app.models.telemetry import ForensicTimelineEvent, SecurityPostureSnapshot, ThreatEvent
from app.models.user import User

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
        .all()
    )
    total_scans = len(scans)
    severity_counts = Counter(s.severity.lower() for s in scans)
    threats_detected = sum(1 for s in scans if s.risk_score >= 20)
    critical_alerts = severity_counts.get("critical", 0)
    safe_scans = severity_counts.get("low", 0)

    unacknowledged_events = (
        db.query(ThreatEvent)
        .filter(
            (ThreatEvent.user_id == current_user.id) | (ThreatEvent.user_id.is_(None)),
            ThreatEvent.acknowledged.is_(False),
        )
        .order_by(ThreatEvent.created_at.desc())
        .limit(8)
        .all()
    )

    latest_posture = (
        db.query(SecurityPostureSnapshot)
        .filter(SecurityPostureSnapshot.user_id == current_user.id)
        .order_by(SecurityPostureSnapshot.created_at.desc())
        .first()
    )

    if latest_posture:
        posture_score = latest_posture.overall_score
        posture_status = "measured"
    elif total_scans == 0:
        posture_score = None
        posture_status = "insufficient_data"
    else:
        avg_risk = sum(s.risk_score for s in scans) / total_scans
        posture_score = max(10, min(100, round(100 - avg_risk * 0.75)))
        posture_status = "derived_from_scans"

    # Build 7-day trend buckets from actual user scan timestamps
    today = datetime.now(timezone.utc).date()
    trend_buckets = {
        (today - timedelta(days=i)).isoformat(): {"date": (today - timedelta(days=i)).isoformat(), "total": 0, "threats": 0, "safe": 0}
        for i in range(6, -1, -1)
    }
    for s in scans:
        d_key = s.created_at.date().isoformat()
        if d_key in trend_buckets:
            trend_buckets[d_key]["total"] += 1
            if s.risk_score >= 20:
                trend_buckets[d_key]["threats"] += 1
            else:
                trend_buckets[d_key]["safe"] += 1

    investigations = (
        db.query(Investigation)
        .filter(Investigation.user_id == current_user.id)
        .order_by(Investigation.created_at.desc())
        .limit(5)
        .all()
    )

    recommendations = []
    if total_scans == 0:
        recommendations.append(
            "Run your first URL, IP, or File scan to establish baseline telemetry and compute a Security Posture Score."
        )
    if critical_alerts > 0:
        recommendations.append(
            f"Prioritize review of {critical_alerts} critical-severity scan finding(s) in ETIE and isolate affected indicators."
        )
    if any(e.severity == "critical" and not e.acknowledged for e in unacknowledged_events):
        recommendations.append("Acknowledge or investigate unacknowledged critical monitoring alerts.")
    if not investigations and total_scans > 0:
        recommendations.append("Create a Threat Investigation case to map relationships across your analyzed indicators.")

    return {
        "total_scans": total_scans,
        "threats_detected": threats_detected,
        "critical_alerts": critical_alerts,
        "safe_scans": safe_scans,
        "security_posture_score": posture_score,
        "security_posture_status": posture_status,
        "severity_distribution": [
            {"name": "Low", "value": severity_counts.get("low", 0), "color": "#00FF9C"},
            {"name": "Moderate", "value": severity_counts.get("moderate", 0), "color": "#00F5FF"},
            {"name": "High", "value": severity_counts.get("high", 0), "color": "#A855F7"},
            {"name": "Critical", "value": severity_counts.get("critical", 0), "color": "#FF3355"},
        ],
        "threat_trends": list(trend_buckets.values()),
        "recent_investigations": [
            {
                "id": inv.id,
                "title": inv.title,
                "status": inv.status,
                "created_at": inv.created_at.isoformat(),
            }
            for inv in investigations
        ],
        "live_alerts": [
            {
                "id": ev.id,
                "title": ev.title,
                "severity": ev.severity,
                "indicator": ev.indicator,
                "is_simulated": ev.is_simulated,
                "acknowledged": ev.acknowledged,
                "created_at": ev.created_at.isoformat(),
            }
            for ev in unacknowledged_events
        ],
        "ai_recommendations": recommendations,
    }


@router.get("/activity")
def get_dashboard_activity(
    limit: int = Query(15, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .all()
    )
    timeline = (
        db.query(ForensicTimelineEvent)
        .filter(ForensicTimelineEvent.user_id == current_user.id)
        .order_by(ForensicTimelineEvent.created_at.desc())
        .limit(limit)
        .all()
    )

    return {
        "recent_scans": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "input_value": s.input_value,
                "risk_score": s.risk_score,
                "severity": s.severity,
                "created_at": s.created_at.isoformat(),
            }
            for s in scans
        ],
        "recent_timeline_events": [
            {
                "id": t.id,
                "event_type": t.event_type,
                "category": t.category,
                "severity": t.severity,
                "description": t.description,
                "created_at": t.created_at.isoformat(),
            }
            for t in timeline
        ],
    }
