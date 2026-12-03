import ipaddress
from typing import Any, Dict, List


DOCUMENTATION_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]


def validate_and_analyze_ip(raw_ip: str) -> Dict[str, Any]:
    """
    Validate IPv4/IPv6 address and classify network scope without fabricating
    geolocation, ASN, or ownership data.
    """
    cleaned = raw_ip.strip()
    if not cleaned:
        raise ValueError("IP address cannot be empty.")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        raise ValueError("Invalid IPv4 or IPv6 address format.")

    version = f"IPv{ip_obj.version}"
    is_private = ip_obj.is_private
    is_loopback = ip_obj.is_loopback
    is_link_local = ip_obj.is_link_local
    is_multicast = ip_obj.is_multicast
    is_reserved = ip_obj.is_reserved
    is_unspecified = ip_obj.is_unspecified
    is_documentation = any(ip_obj in net for net in DOCUMENTATION_NETS)
    is_global = ip_obj.is_global and not is_documentation

    if is_loopback:
        scope = "loopback"
    elif is_private:
        scope = "private"
    elif is_link_local:
        scope = "link_local"
    elif is_documentation:
        scope = "documentation_rfc"
    elif is_multicast:
        scope = "multicast"
    elif is_reserved or is_unspecified:
        scope = "reserved"
    else:
        scope = "public"

    indicators: List[Dict[str, Any]] = []

    if scope != "public":
        indicators.append({
            "rule_id": "ip_non_public_scope",
            "indicator_type": "non_public_ip_address",
            "indicator_value": f"{ip_obj.compressed} ({scope})",
            "why_it_matters": (
                f"Address belongs to the {scope.replace('_', ' ')} range and is not globally routable on the public internet. "
                "External reputation lookups are skipped to avoid meaningless queries and SSRF/internal leakage."
            ),
            "detection_method": "iana_ip_range_classification",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Verify internal asset inventory or firewall rules if this address appeared in external traffic.",
        })
    else:
        indicators.append({
            "rule_id": "ip_public_routable_baseline",
            "indicator_type": "public_ip_observation",
            "indicator_value": ip_obj.compressed,
            "why_it_matters": "Address is globally routable; threat determination depends on external reputation telemetry or local log correlation.",
            "detection_method": "iana_ip_range_classification",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Review connected threat intelligence provider results and local firewall/proxy logs for this IP.",
        })

    return {
        "ip": ip_obj.compressed,
        "version": version,
        "scope": scope,
        "is_public": is_global,
        "reverse_pointer": ip_obj.reverse_pointer,
        "geolocation": {
            "country": None,
            "country_code": None,
            "asn": None,
            "isp": None,
            "availability": "Unavailable locally (populated only if returned by configured external IP intelligence provider).",
        },
        "indicators": indicators,
    }
