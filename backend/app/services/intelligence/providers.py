import base64
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import httpx
from app.core.config import get_settings
from app.core.logging import logger

# In-memory TTL cache: key -> (expires_at_epoch, result_dict)
_INTEL_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
CACHE_TTL_SECONDS = 900  # 15 minutes


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_cached(cache_key: str) -> Optional[Dict[str, Any]]:
    entry = _INTEL_CACHE.get(cache_key)
    if not entry:
        return None
    expires_at, payload = entry
    if time.time() > expires_at:
        _INTEL_CACHE.pop(cache_key, None)
        return None
    cached_copy = dict(payload)
    cached_copy["status"] = "cached"
    cached_copy["cached_from_timestamp"] = payload.get("lookup_timestamp")
    cached_copy["evidence_freshness"] = "cached_within_15m"
    return cached_copy


def _set_cached(cache_key: str, payload: Dict[str, Any]) -> None:
    _INTEL_CACHE[cache_key] = (time.time() + CACHE_TTL_SECONDS, payload)


def clear_intel_cache() -> None:
    _INTEL_CACHE.clear()


async def query_virustotal(target_type: str, target_value: str, *, skip_reason: str = "") -> Dict[str, Any]:
    """Query VirusTotal v3 API for url, ip, or file sha256. Safe fallback when unconfigured."""
    ts = _utc_now_iso()
    if skip_reason:
        return {
            "provider": "VirusTotal",
            "status": skip_reason,
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "skipped",
            "response_summary": {"reason": skip_reason},
            "indicators": [],
        }

    settings = get_settings()
    api_key = settings.VIRUSTOTAL_API_KEY.strip()
    if not api_key:
        return {
            "provider": "VirusTotal",
            "status": "unavailable_no_api_key",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "VIRUSTOTAL_API_KEY not configured on backend; local analysis used."},
            "indicators": [],
        }

    cache_key = f"vt:{target_type}:{target_value}"
    cached = _get_cached(cache_key)
    if cached:
        return cached

    if target_type == "url":
        url_id = base64.urlsafe_b64encode(target_value.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif target_type == "ip":
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{target_value}"
    elif target_type == "file":
        endpoint = f"https://www.virustotal.com/api/v3/files/{target_value}"
    else:
        return {
            "provider": "VirusTotal",
            "status": "unsupported_target",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {},
            "indicators": [],
        }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})

        if resp.status_code == 429:
            return {
                "provider": "VirusTotal",
                "status": "rate_limited",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": 429, "message": "VirusTotal API quota/rate limit reached."},
                "indicators": [],
            }
        if resp.status_code == 404:
            result = {
                "provider": "VirusTotal",
                "status": "queried_not_found",
                "lookup_timestamp": ts,
                "verification_status": "verified",
                "evidence_freshness": "live_lookup",
                "response_summary": {"found": False, "message": "Indicator not present in VirusTotal dataset."},
                "indicators": [],
            }
            _set_cached(cache_key, result)
            return result
        if resp.status_code >= 400:
            return {
                "provider": "VirusTotal",
                "status": "error",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": resp.status_code},
                "indicators": [],
            }

        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))

        indicators: List[Dict[str, Any]] = []
        if malicious > 0 or suspicious >= 2:
            indicators.append({
                "rule_id": "intel_virustotal_detections",
                "indicator_type": "virustotal_malicious_consensus",
                "indicator_value": f"{malicious} malicious, {suspicious} suspicious engines",
                "why_it_matters": "Independent security vendors tracked by VirusTotal flagged this indicator as malicious or suspicious.",
                "detection_method": "virustotal_v3_lookup",
                "evidence_quality": "verified_intelligence",
                "confidence": "high" if malicious >= 3 else "medium",
                "recommended_action": "Block indicator at perimeter controls and inspect any local hosts that interacted with it.",
            })

        summary: Dict[str, Any] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "reputation": attrs.get("reputation"),
        }
        if target_type == "ip":
            summary["country"] = attrs.get("country")
            summary["asn"] = attrs.get("asn")
            summary["as_owner"] = attrs.get("as_owner")

        result = {
            "provider": "VirusTotal",
            "status": "queried",
            "lookup_timestamp": ts,
            "verification_status": "verified",
            "evidence_freshness": "live_lookup",
            "response_summary": summary,
            "indicators": indicators,
        }
        _set_cached(cache_key, result)
        return result
    except Exception as exc:
        logger.warning("VirusTotal lookup error: %s", type(exc).__name__)
        return {
            "provider": "VirusTotal",
            "status": "error",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "External VirusTotal request failed; continuing with local analysis."},
            "indicators": [],
        }


async def query_abuseipdb(ip_address: str, *, skip_reason: str = "") -> Dict[str, Any]:
    """Query AbuseIPDB v2 check endpoint for a public IPv4/IPv6 address."""
    ts = _utc_now_iso()
    if skip_reason:
        return {
            "provider": "AbuseIPDB",
            "status": skip_reason,
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "skipped",
            "response_summary": {"reason": skip_reason},
            "indicators": [],
        }

    settings = get_settings()
    api_key = settings.ABUSEIPDB_API_KEY.strip()
    if not api_key:
        return {
            "provider": "AbuseIPDB",
            "status": "unavailable_no_api_key",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "ABUSEIPDB_API_KEY not configured on backend; local analysis used."},
            "indicators": [],
        }

    cache_key = f"abuseipdb:{ip_address}"
    cached = _get_cached(cache_key)
    if cached:
        return cached

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip_address, "maxAgeInDays": "90"},
                headers={"Key": api_key, "Accept": "application/json"},
            )

        if resp.status_code == 429:
            return {
                "provider": "AbuseIPDB",
                "status": "rate_limited",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": 429, "message": "AbuseIPDB daily quota reached."},
                "indicators": [],
            }
        if resp.status_code >= 400:
            return {
                "provider": "AbuseIPDB",
                "status": "error",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": resp.status_code},
                "indicators": [],
            }

        data = resp.json().get("data", {})
        abuse_score = int(data.get("abuseConfidenceScore", 0))
        total_reports = int(data.get("totalReports", 0))

        indicators: List[Dict[str, Any]] = []
        if abuse_score >= 25 or total_reports >= 5:
            indicators.append({
                "rule_id": "intel_abuseipdb_reported",
                "indicator_type": "abuseipdb_reputation_hit",
                "indicator_value": f"Abuse confidence {abuse_score}% ({total_reports} reports)",
                "why_it_matters": "Community abuse telemetry in AbuseIPDB shows repeated suspicious or malicious activity from this IP.",
                "detection_method": "abuseipdb_v2_check",
                "evidence_quality": "verified_intelligence",
                "confidence": "high" if abuse_score >= 60 else "medium",
                "recommended_action": "Review firewall logs for inbound/outbound sessions with this IP and consider blocking.",
            })

        result = {
            "provider": "AbuseIPDB",
            "status": "queried",
            "lookup_timestamp": ts,
            "verification_status": "verified",
            "evidence_freshness": "live_lookup",
            "response_summary": {
                "abuse_confidence_score": abuse_score,
                "total_reports": total_reports,
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "usage_type": data.get("usageType"),
                "is_tor": data.get("isTor"),
            },
            "indicators": indicators,
        }
        _set_cached(cache_key, result)
        return result
    except Exception as exc:
        logger.warning("AbuseIPDB lookup error: %s", type(exc).__name__)
        return {
            "provider": "AbuseIPDB",
            "status": "error",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "External AbuseIPDB request failed; continuing with local analysis."},
            "indicators": [],
        }


async def query_urlhaus(target_type: str, target_value: str, *, skip_reason: str = "") -> Dict[str, Any]:
    """Query abuse.ch URLhaus API for URL or SHA-256 hash when API key is configured."""
    ts = _utc_now_iso()
    if skip_reason:
        return {
            "provider": "URLhaus",
            "status": skip_reason,
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "skipped",
            "response_summary": {"reason": skip_reason},
            "indicators": [],
        }

    settings = get_settings()
    api_key = settings.URLHAUS_API_KEY.strip()
    if not api_key:
        return {
            "provider": "URLhaus",
            "status": "unavailable_no_api_key",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "URLHAUS_API_KEY not configured on backend; local analysis used."},
            "indicators": [],
        }

    cache_key = f"urlhaus:{target_type}:{target_value}"
    cached = _get_cached(cache_key)
    if cached:
        return cached

    if target_type == "url":
        endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        form_data = {"url": target_value}
    elif target_type == "file":
        endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
        form_data = {"sha256_hash": target_value}
    else:
        return {
            "provider": "URLhaus",
            "status": "unsupported_target",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {},
            "indicators": [],
        }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                endpoint,
                data=form_data,
                headers={"Auth-Key": api_key},
            )

        if resp.status_code == 429:
            return {
                "provider": "URLhaus",
                "status": "rate_limited",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": 429},
                "indicators": [],
            }
        if resp.status_code >= 400:
            return {
                "provider": "URLhaus",
                "status": "error",
                "lookup_timestamp": ts,
                "verification_status": "unverified",
                "evidence_freshness": "unavailable",
                "response_summary": {"http_status": resp.status_code},
                "indicators": [],
            }

        data = resp.json()
        query_status = data.get("query_status", "unknown")
        indicators: List[Dict[str, Any]] = []
        if query_status == "ok":
            threat_label = data.get("threat") or data.get("signature") or "malware_distribution"
            indicators.append({
                "rule_id": "intel_urlhaus_listed",
                "indicator_type": "urlhaus_malware_listing",
                "indicator_value": f"Listed in URLhaus ({threat_label})",
                "why_it_matters": "URLhaus tracks active malware distribution URLs and payloads reported by security researchers.",
                "detection_method": "urlhaus_v1_lookup",
                "evidence_quality": "verified_intelligence",
                "confidence": "high",
                "recommended_action": "Block access immediately and investigate any endpoints that contacted this resource.",
            })

        result = {
            "provider": "URLhaus",
            "status": "queried" if query_status == "ok" else "queried_not_found",
            "lookup_timestamp": ts,
            "verification_status": "verified",
            "evidence_freshness": "live_lookup",
            "response_summary": {
                "query_status": query_status,
                "threat": data.get("threat"),
                "url_status": data.get("url_status"),
                "tags": data.get("tags"),
            },
            "indicators": indicators,
        }
        _set_cached(cache_key, result)
        return result
    except Exception as exc:
        logger.warning("URLhaus lookup error: %s", type(exc).__name__)
        return {
            "provider": "URLhaus",
            "status": "error",
            "lookup_timestamp": ts,
            "verification_status": "unverified",
            "evidence_freshness": "unavailable",
            "response_summary": {"message": "External URLhaus request failed; continuing with local analysis."},
            "indicators": [],
        }
