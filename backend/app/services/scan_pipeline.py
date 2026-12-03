from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy.orm import Session
from app.models.investigation import MITRETechniqueMapping
from app.models.scan import Indicator, IntelligenceSource, Scan
from app.models.telemetry import ForensicTimelineEvent, ThreatEvent
from app.services.explainability.etie_engine import evaluate_etie
from app.services.explainability.llm_formatter import format_explanation_narrative
from app.services.investigation.mitre_service import map_evidence_to_mitre


async def persist_scan_with_etie(
    *,
    db: Session,
    user_id: int,
    scan_type: str,
    input_value: str,
    detector_output: Dict[str, Any],
    intelligence_sources: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Run ETIE evaluation, optional narrative formatting, MITRE mapping,
    and persist Scan, Indicators, IntelligenceSources, ForensicTimelineEvents,
    and ThreatEvents atomically.
    """
    started_at = datetime.now(timezone.utc)

    etie_result = evaluate_etie(
        scan_type=scan_type,
        target_value=input_value,
        raw_indicators=detector_output.get("indicators", []),
        intelligence_sources=intelligence_sources,
        extra_context=detector_output,
    )
    narrative_info = await format_explanation_narrative(etie_result, input_value, scan_type)
    mitre_mappings = map_evidence_to_mitre(scan_type, etie_result)

    # Enrich IP geolocation ONLY from verified external intel if present
    if scan_type == "ip":
        geo = dict(detector_output.get("geolocation", {}))
        for src in intelligence_sources:
            if src.get("verification_status") == "verified":
                summary = src.get("response_summary", {})
                if summary.get("country_code") or summary.get("country"):
                    geo["country_code"] = summary.get("country_code") or summary.get("country")
                    geo["isp"] = summary.get("isp") or summary.get("as_owner")
                    geo["asn"] = summary.get("asn")
                    geo["availability"] = f"Source-reported by {src.get('provider')}"
                    break
        detector_output["geolocation"] = geo

    full_result_payload = {
        "detector_details": {k: v for k, v in detector_output.items() if k != "indicators"},
        "etie": etie_result,
        "narrative": narrative_info,
        "mitre_mappings": mitre_mappings,
    }

    scan = Scan(
        user_id=user_id,
        scan_type=scan_type,
        input_value=input_value,
        risk_score=etie_result["risk_score"],
        severity=etie_result["severity"],
        result=full_result_payload,
    )
    db.add(scan)
    db.flush()

    for ind in etie_result["indicators"]:
        db.add(
            Indicator(
                scan_id=scan.id,
                indicator_type=ind["indicator_type"],
                indicator_value=ind["indicator_value"],
                severity=ind["severity"],
                explanation=ind["why_it_matters"],
                score_contribution=ind["score_contribution"],
                evidence_quality=ind["evidence_quality"],
                detection_method=ind["detection_method"],
                confidence=ind["confidence"],
                recommended_action=ind["recommended_action"],
            )
        )

    for src in intelligence_sources:
        db.add(
            IntelligenceSource(
                scan_id=scan.id,
                provider=src["provider"],
                status=src["status"],
                verification_status=src["verification_status"],
                response_summary=src.get("response_summary", {}),
            )
        )

    for m in mitre_mappings:
        db.add(
            MITRETechniqueMapping(
                scan_id=scan.id,
                user_id=user_id,
                technique_id=m["technique_id"],
                technique_name=m["technique_name"],
                tactic=m["tactic"],
                confidence=m["confidence"],
                evidence_description=m["evidence_description"],
                related_indicators=m["related_indicators"],
            )
        )

    # Forensic timeline provenance events (UTC)
    db.add(
        ForensicTimelineEvent(
            user_id=user_id,
            scan_id=scan.id,
            event_type="scan_started",
            category="scanner",
            severity="info",
            description=f"Started {scan_type.upper()} security analysis for '{input_value}'.",
            evidence_ref=f"scan:{scan.id}",
            metadata_json={"scan_type": scan_type},
            created_at=started_at,
        )
    )
    db.add(
        ForensicTimelineEvent(
            user_id=user_id,
            scan_id=scan.id,
            event_type="intelligence_lookup_completed",
            category="threat_intel",
            severity="info",
            description=(
                "Completed external intelligence checks: "
                + ", ".join(f"{s['provider']}={s['status']}" for s in intelligence_sources)
            ),
            evidence_ref=f"scan:{scan.id}",
            metadata_json={"providers": [s["provider"] for s in intelligence_sources]},
        )
    )
    db.add(
        ForensicTimelineEvent(
            user_id=user_id,
            scan_id=scan.id,
            event_type="scan_completed",
            category="etie",
            severity=etie_result["severity"],
            description=(
                f"Completed {scan_type.upper()} ETIE evaluation: score {etie_result['risk_score']}/100 "
                f"({etie_result['severity']})."
            ),
            evidence_ref=f"scan:{scan.id}",
            metadata_json={"risk_score": etie_result["risk_score"], "rule_version": etie_result["rule_version"]},
        )
    )

    if etie_result["risk_score"] >= 40:
        db.add(
            ForensicTimelineEvent(
                user_id=user_id,
                scan_id=scan.id,
                event_type="threat_detected",
                category="alert",
                severity=etie_result["severity"],
                description=f"Elevated risk detected ({etie_result['severity'].upper()}) for {scan_type.upper()} '{input_value}'.",
                evidence_ref=f"scan:{scan.id}",
                metadata_json={"risk_score": etie_result["risk_score"]},
            )
        )
        threat_ev = ThreatEvent(
            user_id=user_id,
            scan_id=scan.id,
            title=f"{etie_result['severity'].upper()} {scan_type.upper()} Risk Detected",
            description=etie_result["structured_explanation"]["what_was_detected"],
            source_type="scanner",
            is_simulated=False,
            severity=etie_result["severity"],
            indicator=input_value[:500],
        )
        db.add(threat_ev)
        db.add(
            ForensicTimelineEvent(
                user_id=user_id,
                scan_id=scan.id,
                event_type="alert_generated",
                category="monitoring",
                severity=etie_result["severity"],
                description=f"Generated live alert for elevated {scan_type.upper()} scan #{scan.id}.",
                evidence_ref=f"scan:{scan.id}",
                metadata_json={"is_simulated": False},
            )
        )

    db.commit()
    db.refresh(scan)

    return {
        "scan_id": scan.id,
        "scan_type": scan.scan_type,
        "input_value": scan.input_value,
        "risk_score": scan.risk_score,
        "severity": scan.severity,
        "created_at": scan.created_at.isoformat(),
        "detector_details": full_result_payload["detector_details"],
        "etie": etie_result,
        "narrative": narrative_info,
        "intelligence_sources": intelligence_sources,
        "mitre_mappings": mitre_mappings,
    }
