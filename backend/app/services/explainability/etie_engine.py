from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

RULE_VERSION = "ETIE-v1.2.0"

# Configurable deterministic heuristic weights (0-100 scale, capped at 100)
RULE_WEIGHTS: Dict[str, Tuple[int, str]] = {
    # URL rules
    "url_private_ip_ssrf_guard": (25, "high"),
    "url_ip_literal_host": (25, "high"),
    "url_no_https": (12, "moderate"),
    "url_excessive_length": (14, "moderate"),
    "url_long_length": (7, "low"),
    "url_at_symbol": (22, "high"),
    "url_double_slash_path": (12, "moderate"),
    "url_excessive_hyphens": (12, "moderate"),
    "url_shortener_detected": (16, "moderate"),
    "url_deep_subdomain": (15, "moderate"),
    "url_unusual_tld": (14, "moderate"),
    "url_brand_impersonation": (28, "high"),
    "url_multiple_phishing_keywords": (18, "high"),
    "url_single_phishing_keyword": (8, "low"),
    "url_idn_homograph": (26, "high"),
    # IP rules
    "ip_non_public_scope": (10, "low"),
    "ip_public_routable_baseline": (0, "low"),
    # File rules
    "file_double_extension": (35, "critical"),
    "file_magic_extension_mismatch": (32, "critical"),
    "file_executable_or_script": (20, "high"),
    "file_high_entropy": (18, "moderate"),
    "file_suspicious_script_tokens": (28, "high"),
    # Verified External Intelligence rules
    "intel_virustotal_detections": (42, "critical"),
    "intel_abuseipdb_reported": (35, "high"),
    "intel_urlhaus_listed": (45, "critical"),
}


def severity_from_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "moderate"
    return "low"


def evaluate_etie(
    *,
    scan_type: str,
    target_value: str,
    raw_indicators: List[Dict[str, Any]],
    intelligence_sources: List[Dict[str, Any]],
    extra_context: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """
    Core Explainable Threat Intelligence Engine (ETIE).
    - Deduplicates indicators by canonical (indicator_type, normalized_value)
    - Computes deterministic 0-100 heuristic risk score (NOT a compromise probability)
    - Separates verified evidence, heuristics, inferred relationships, and unavailable evidence
    - Generates a structured 7-part explanation
    """
    seen_keys = set()
    evaluated_indicators: List[Dict[str, Any]] = []
    deduped_count = 0

    # Combine detector indicators + verified intel indicators
    combined = list(raw_indicators)
    for src in intelligence_sources:
        for ind in src.get("indicators", []):
            combined.append(ind)

    total_score = 0
    for item in combined:
        ind_type = str(item.get("indicator_type", "unknown")).strip()
        ind_val = str(item.get("indicator_value", "")).strip()
        dedup_key = (ind_type.lower(), ind_val.lower())
        if dedup_key in seen_keys:
            deduped_count += 1
            continue
        seen_keys.add(dedup_key)

        rule_id = item.get("rule_id", "")
        weight, default_sev = RULE_WEIGHTS.get(rule_id, (10, "moderate"))
        severity = item.get("severity") or default_sev

        # Apply contribution while capping overall score at 100
        contribution = weight
        total_score += contribution

        evaluated_indicators.append({
            "rule_id": rule_id,
            "indicator_type": ind_type,
            "indicator_value": ind_val,
            "why_it_matters": item.get("why_it_matters", ""),
            "severity": severity,
            "score_contribution": contribution,
            "detection_method": item.get("detection_method", "rule_engine"),
            "evidence_quality": item.get("evidence_quality", "heuristic"),
            "confidence": item.get("confidence", "medium"),
            "recommended_action": item.get("recommended_action", "Monitor and validate with trusted telemetry."),
        })

    final_score = max(0, min(100, total_score))
    overall_severity = severity_from_score(final_score)

    # Categorize evidence transparency
    verified_evidence = [
        ind for ind in evaluated_indicators if ind["evidence_quality"] == "verified_intelligence"
    ]
    heuristic_findings = [
        ind for ind in evaluated_indicators if ind["evidence_quality"] in ("heuristic", "structural_observation")
    ]
    inferred_relationships: List[Dict[str, Any]] = []
    if len(heuristic_findings) >= 2 and final_score >= 40:
        inferred_relationships.append({
            "description": (
                f"Co-occurrence of {len(heuristic_findings)} structural/lexical anomalies elevates suspicion "
                "beyond any single isolated indicator."
            ),
            "confidence": "medium",
            "basis": [f["indicator_type"] for f in heuristic_findings[:4]],
        })

    unavailable_evidence: List[str] = []
    for src in intelligence_sources:
        if src.get("verification_status") != "verified":
            unavailable_evidence.append(
                f"{src.get('provider')}: {src.get('status')} ({src.get('response_summary', {}).get('message') or src.get('response_summary', {}).get('reason') or 'not verified'})"
            )
    if scan_type == "ip" and extra_context:
        geo = extra_context.get("geolocation", {})
        if not geo.get("country") and not geo.get("asn"):
            unavailable_evidence.append("IP Geolocation & ASN: Unavailable without an external GeoIP/IP-intel response.")

    # Build structured 7-part explanation
    significant_indicators = [i for i in evaluated_indicators if i["score_contribution"] > 0]
    significant_indicators.sort(key=lambda x: x["score_contribution"], reverse=True)

    if significant_indicators:
        what_detected = (
            f"Analyzed {scan_type.upper()} target '{target_value}' and identified "
            f"{len(significant_indicators)} risk-contributing indicator(s) under {RULE_VERSION}."
        )
        why_suspicious = " ".join(
            f"[{ind['indicator_type']} (+{ind['score_contribution']})] {ind['why_it_matters']}"
            for ind in significant_indicators[:3]
        )
    else:
        what_detected = (
            f"Analyzed {scan_type.upper()} target '{target_value}' under {RULE_VERSION}; "
            "no malicious or elevated-risk indicators were triggered by current local rules."
        )
        why_suspicious = (
            "No suspicious heuristic anomalies or verified threat-feed hits were detected. "
            "Absence of findings does not guarantee safety if external intelligence providers were unavailable."
        )

    recommended_next_steps: List[str] = []
    seen_actions = set()
    for ind in significant_indicators:
        act = ind.get("recommended_action", "").strip()
        if act and act not in seen_actions:
            seen_actions.add(act)
            recommended_next_steps.append(act)
    if not recommended_next_steps:
        recommended_next_steps.append(
            "Continue standard monitoring; configure external threat intelligence API keys if deeper reputation verification is needed."
        )

    structured_explanation = {
        "what_was_detected": what_detected,
        "why_it_is_suspicious": why_suspicious,
        "important_contributing_indicators": [
            {
                "indicator": ind["indicator_type"],
                "value": ind["indicator_value"],
                "contribution": ind["score_contribution"],
                "evidence_quality": ind["evidence_quality"],
            }
            for ind in significant_indicators[:6]
        ],
        "overall_severity": overall_severity,
        "verified_evidence": [
            f"{v['indicator_type']}: {v['indicator_value']}" for v in verified_evidence
        ] or ["No verified external malicious intelligence hits recorded for this scan."],
        "missing_or_unavailable_evidence": unavailable_evidence or ["All queried intelligence checks returned verified status."],
        "recommended_next_steps": recommended_next_steps,
    }

    return {
        "rule_version": RULE_VERSION,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "risk_score": final_score,
        "severity": overall_severity,
        "score_nature": "Heuristic risk score (0-100) derived from deterministic weighted indicators; NOT a statistical probability of system compromise.",
        "deduplicated_indicators_removed": deduped_count,
        "indicators": evaluated_indicators,
        "evidence_transparency": {
            "verified_evidence": verified_evidence,
            "heuristic_findings": heuristic_findings,
            "inferred_relationships": inferred_relationships,
            "unavailable_evidence": unavailable_evidence,
        },
        "structured_explanation": structured_explanation,
    }
