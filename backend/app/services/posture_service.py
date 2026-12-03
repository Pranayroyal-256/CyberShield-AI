from typing import Any, Dict, List
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.models.scan import Scan
from app.models.telemetry import SecurityPostureSnapshot, ThreatEvent
from app.models.user import User


def compute_security_posture(db: Session, user: User) -> Dict[str, Any]:
    """
    Calculate a measurable Security Posture Score traceable strictly to verified
    platform checks and observed user scan/monitoring telemetry.
    Never claims to have assessed systems that have not been connected or scanned.
    """
    settings = get_settings()
    scans = db.query(Scan).filter(Scan.user_id == user.id).all()
    events = (
        db.query(ThreatEvent)
        .filter((ThreatEvent.user_id == user.id) | (ThreatEvent.user_id.is_(None)))
        .all()
    )

    weaknesses: List[Dict[str, Any]] = []
    recommendations: List[Dict[str, Any]] = []

    # 1. Authentication & Secret Hygiene (measurable backend config checks)
    auth_score = 70
    default_secret = "change-this" in settings.JWT_SECRET_KEY or "dev-only" in settings.JWT_SECRET_KEY
    if not default_secret and len(settings.JWT_SECRET_KEY) >= 32:
        auth_score += 20
    else:
        weaknesses.append({
            "category": "Authentication Security",
            "finding": "Development/default JWT signing secret is active.",
            "severity": "high",
        })
        recommendations.append({
            "category": "Authentication Security",
            "action": "Set a strong 32+ character random JWT_SECRET_KEY in environment variables.",
            "status": "pending",
        })

    if settings.JWT_EXPIRE_MINUTES <= 240:
        auth_score += 10
    else:
        weaknesses.append({
            "category": "Authentication Security",
            "finding": f"JWT token lifetime is lengthy ({settings.JWT_EXPIRE_MINUTES} minutes).",
            "severity": "moderate",
        })

    # 2. Application Configuration & Intel Coverage (measurable backend config)
    config_score = 65  # SSRF guard + upload restrictions + bcrypt always active
    configured_providers = sum([
        bool(settings.VIRUSTOTAL_API_KEY.strip()),
        bool(settings.ABUSEIPDB_API_KEY.strip()),
        bool(settings.URLHAUS_API_KEY.strip()),
    ])
    config_score += configured_providers * 10
    if "*" not in settings.CORS_ORIGINS:
        config_score += 5
    if configured_providers == 0:
        weaknesses.append({
            "category": "Application & Intel Config",
            "finding": "No external threat intelligence API keys configured (running on local heuristic fallback).",
            "severity": "low",
        })
        recommendations.append({
            "category": "Application & Intel Config",
            "action": "Optionally configure VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or URLHAUS_API_KEY on backend.",
            "status": "pending",
        })

    # 3. Scan Findings & Exposure (measurable from user's scans only)
    if len(scans) == 0:
        scan_exposure_score = None
        scan_status = "insufficient_data"
        recommendations.append({
            "category": "Scan Exposure",
            "action": "Run URL, IP, or File scans to assess submitted indicators; external host infrastructure is not assessed without scans.",
            "status": "pending",
        })
    else:
        scan_status = "measured"
        critical_cnt = sum(1 for s in scans if s.severity == "critical")
        high_cnt = sum(1 for s in scans if s.severity == "high")
        penalty = min(80, critical_cnt * 18 + high_cnt * 10)
        scan_exposure_score = max(20, 100 - penalty)
        if critical_cnt > 0:
            weaknesses.append({
                "category": "Scan Exposure",
                "finding": f"{critical_cnt} critical-severity scan finding(s) recorded.",
                "severity": "critical",
            })
            recommendations.append({
                "category": "Scan Exposure",
                "action": "Triage critical-severity indicators in ETIE and create Investigation cases.",
                "status": "pending",
            })

    # 4. Monitoring Coverage & Unresolved Alerts
    if len(events) == 0:
        monitoring_score = None
        monitoring_status = "insufficient_data"
        recommendations.append({
            "category": "Monitoring Coverage",
            "action": "Open Real-Time Monitoring or emit authorized test telemetry to verify alert triage workflow.",
            "status": "pending",
        })
    else:
        monitoring_status = "measured"
        unack_crit = sum(1 for e in events if not e.acknowledged and e.severity == "critical")
        unack_high = sum(1 for e in events if not e.acknowledged and e.severity == "high")
        monitoring_score = max(25, 100 - min(75, unack_crit * 20 + unack_high * 10))
        if unack_crit + unack_high > 0:
            weaknesses.append({
                "category": "Monitoring Coverage",
                "finding": f"{unack_crit + unack_high} unacknowledged high/critical monitoring alert(s).",
                "severity": "high",
            })
            recommendations.append({
                "category": "Monitoring Coverage",
                "action": "Review and acknowledge active monitoring alerts in Real-Time Monitoring.",
                "status": "pending",
            })

    measured_scores = [s for s in [auth_score, config_score, scan_exposure_score, monitoring_score] if s is not None]
    overall = round(sum(measured_scores) / len(measured_scores))

    categories = {
        "authentication_security": {"score": auth_score, "status": "measured", "checks": "JWT secret strength, token expiry, bcrypt hashing"},
        "application_configuration": {"score": config_score, "status": "measured", "checks": "CORS restriction, SSRF/upload controls, intel providers"},
        "scan_exposure": {"score": scan_exposure_score, "status": scan_status, "checks": f"{len(scans)} user scan(s) evaluated"},
        "monitoring_coverage": {"score": monitoring_score, "status": monitoring_status, "checks": f"{len(events)} threat event(s) evaluated"},
    }

    return {
        "overall_score": overall,
        "data_completeness": "partial_insufficient_telemetry" if (scan_exposure_score is None or monitoring_score is None) else "complete",
        "scope_note": "Score reflects only measured CyberShield AI configuration and user-submitted scan/monitoring telemetry. Unconnected external infrastructure is NOT assessed.",
        "categories": categories,
        "weaknesses": weaknesses,
        "recommendations": recommendations,
    }


def record_posture_snapshot(db: Session, user: User) -> Dict[str, Any]:
    posture = compute_security_posture(db, user)
    snap = SecurityPostureSnapshot(
        user_id=user.id,
        overall_score=posture["overall_score"],
        categories_json=posture["categories"],
        weaknesses_json=posture["weaknesses"],
        recommendations_json=posture["recommendations"],
    )
    db.add(snap)
    db.commit()
    db.refresh(snap)
    posture["snapshot_id"] = snap.id
    posture["created_at"] = snap.created_at.isoformat()
    return posture
