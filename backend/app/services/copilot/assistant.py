from typing import Any, Dict, List, Optional
import httpx
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.logging import logger
from app.models.investigation import Investigation, MITRETechniqueMapping
from app.models.scan import Scan
from app.models.telemetry import AnomalyResult
from app.models.user import User


def build_grounded_context(db: Session, user: User, scan_id: Optional[int] = None) -> Dict[str, Any]:
    """Gather factual backend context for the Copilot without modifying scores."""
    target_scan = None
    if scan_id is not None:
        target_scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == user.id).first()
    if target_scan is None:
        target_scan = (
            db.query(Scan)
            .filter(Scan.user_id == user.id)
            .order_by(Scan.created_at.desc())
            .first()
        )

    recent_scans = (
        db.query(Scan).filter(Scan.user_id == user.id).order_by(Scan.created_at.desc()).limit(5).all()
    )
    investigations = (
        db.query(Investigation)
        .filter(Investigation.user_id == user.id)
        .order_by(Investigation.created_at.desc())
        .limit(3)
        .all()
    )
    mitre_rows = (
        db.query(MITRETechniqueMapping)
        .filter(MITRETechniqueMapping.user_id == user.id)
        .order_by(MITRETechniqueMapping.created_at.desc())
        .limit(5)
        .all()
    )
    latest_anomaly = (
        db.query(AnomalyResult)
        .filter(AnomalyResult.user_id == user.id)
        .order_by(AnomalyResult.created_at.desc())
        .first()
    )

    return {
        "focus_scan": {
            "id": target_scan.id,
            "scan_type": target_scan.scan_type,
            "input_value": target_scan.input_value,
            "risk_score": target_scan.risk_score,
            "severity": target_scan.severity,
            "etie": target_scan.result.get("etie", {}),
        }
        if target_scan
        else None,
        "recent_scan_count": len(recent_scans),
        "investigations": [{"id": i.id, "title": i.title, "status": i.status} for i in investigations],
        "mitre_mappings": [
            {"technique_id": m.technique_id, "name": m.technique_name, "confidence": m.confidence}
            for m in mitre_rows
        ],
        "latest_anomaly": {
            "dataset_name": latest_anomaly.dataset_name,
            "anomaly_count": latest_anomaly.anomaly_count,
            "total_records": latest_anomaly.total_records,
        }
        if latest_anomaly
        else None,
    }


def _deterministic_copilot_reply(message: str, ctx: Dict[str, Any]) -> str:
    q = message.lower()
    focus = ctx.get("focus_scan")

    parts: List[str] = []
    parts.append("### Advisory Analysis (Deterministic Grounded Mode)\n")

    if "mitre" in q:
        mappings = ctx.get("mitre_mappings", [])
        if mappings:
            parts.append("**Confirmed Evidence-Supported MITRE ATT&CK Mappings:**")
            for m in mappings:
                parts.append(f"- `{m['technique_id']}` **{m['name']}** (confidence: {m['confidence']})")
        else:
            parts.append(
                "**Confirmed Facts:** No scans currently meet the evidence threshold for MITRE ATT&CK mapping. "
                "CyberShield AI does not map techniques without supporting behavioral or intelligence evidence."
            )
    elif "anomaly" in q or "ml" in q:
        anom = ctx.get("latest_anomaly")
        if anom:
            parts.append(
                f"**Latest ML Anomaly Run (`{anom['dataset_name']}`):** Flagged **{anom['anomaly_count']}** "
                f"outlier(s) out of {anom['total_records']} records."
            )
            parts.append(
                "**Important Limitation:** Statistical anomaly scores indicate deviation from baseline, not proof of malicious activity."
            )
        else:
            parts.append("**Missing Information:** No ML Anomaly Detection run has been executed yet. Open *ML Anomaly Detection* to analyze a batch.")
    elif "investigation" in q or "incident" in q or "summary" in q:
        invs = ctx.get("investigations", [])
        if invs:
            parts.append("**Active Investigations:**")
            for inv in invs:
                parts.append(f"- Case #{inv['id']}: **{inv['title']}** (status: `{inv['status']}`)")
        else:
            parts.append("**Missing Information:** You have not created an Investigation case yet.")
        if focus:
            parts.append(
                f"\n**Focus Scan #{focus['id']} (`{focus['input_value']}`):** Deterministic ETIE heuristic risk score is "
                f"**{focus['risk_score']}/100 ({focus['severity'].upper()})**."
            )
    elif focus:
        etie = focus.get("etie", {})
        exp = etie.get("structured_explanation", {})
        parts.append(
            f"**Confirmed Scan Telemetry (`#{focus['id']}` — {focus['scan_type'].upper()}):** `{focus['input_value']}`\n"
            f"- **ETIE Heuristic Risk Score:** `{focus['risk_score']}/100` (`{focus['severity'].upper()}`) — *immutable deterministic score*\n"
            f"- **Summary:** {exp.get('what_was_detected', 'N/A')}"
        )
        top = exp.get("important_contributing_indicators", [])
        if top:
            parts.append("\n**Contributing Indicators:**")
            for t in top[:5]:
                parts.append(f"- `{t['indicator']}` (`+{t['contribution']}` pts, quality: `{t['evidence_quality']}`)")
        missing = exp.get("missing_or_unavailable_evidence", [])
        if missing:
            parts.append("\n**Missing / Unavailable Evidence:**")
            for m in missing[:3]:
                parts.append(f"- {m}")
        steps = exp.get("recommended_next_steps", [])
        if steps:
            parts.append("\n**Recommended Defensive Actions (Advisory):**")
            for s in steps[:4]:
                parts.append(f"- {s}")
    else:
        parts.append(
            "**Missing Information:** No scan telemetry is available in your account yet. "
            "Run a URL, IP, or File scan first so I can explain specific indicators, evidence quality, and defensive next steps."
        )

    parts.append(
        "\n> *Safety Notice: CyberShield Copilot is strictly advisory. It cannot alter ETIE risk scores or execute operational actions without explicit analyst approval.*"
    )
    return "\n".join(parts)


async def generate_copilot_response(
    db: Session,
    user: User,
    message: str,
    scan_id: Optional[int] = None,
) -> Dict[str, Any]:
    ctx = build_grounded_context(db, user, scan_id=scan_id)
    settings = get_settings()

    if settings.LLM_PROVIDER.lower() == "openai" and settings.LLM_API_KEY.strip():
        base_url = settings.LLM_BASE_URL.strip() or "https://api.openai.com/v1"
        system_prompt = (
            "You are CyberShield AI Security Copilot. Strictly obey these rules:\n"
            "1. You are advisory only and CANNOT execute actions or modify ETIE risk scores.\n"
            "2. Distinguish confirmed facts from hypotheses.\n"
            "3. Never fabricate threat intelligence, IPs, hashes, or evidence.\n"
            "4. Explicitly identify missing or unavailable evidence.\n"
            "5. State that any operational containment requires explicit human approval."
        )
        try:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"{base_url.rstrip('/')}/chat/completions",
                    headers={"Authorization": f"Bearer {settings.LLM_API_KEY.strip()}"},
                    json={
                        "model": settings.LLM_MODEL,
                        "temperature": 0.2,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": f"Backend Context:\n{ctx}\n\nAnalyst Question: {message}"},
                        ],
                    },
                )
            if resp.status_code == 200:
                return {
                    "mode": f"llm:{settings.LLM_MODEL}",
                    "reply": resp.json()["choices"][0]["message"]["content"].strip(),
                    "context_scan_id": ctx["focus_scan"]["id"] if ctx.get("focus_scan") else None,
                }
        except Exception as exc:
            logger.warning("Copilot LLM request failed, falling back to deterministic mode: %s", type(exc).__name__)

    return {
        "mode": "deterministic_fallback",
        "reply": _deterministic_copilot_reply(message, ctx),
        "context_scan_id": ctx["focus_scan"]["id"] if ctx.get("focus_scan") else None,
    }
