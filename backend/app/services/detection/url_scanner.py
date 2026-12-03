import ipaddress
import re
import socket
from urllib.parse import urlparse
from typing import Any, Dict, List

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "banking", "wallet", "password",
    "credential", "suspend", "unlock", "billing", "invoice", "auth",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc",
}

HIGH_RISK_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq",
    "click", "loan", "work", "surf", "rest", "fit", "cam", "buzz",
}

IMPERSONATED_BRANDS = {
    "paypal", "microsoft", "google", "apple", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "coinbase", "binance", "github", "dropbox", "adobe", "office365",
}


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _has_mixed_script_or_homograph(host: str) -> bool:
    # Detect punycode IDN domains or non-ASCII homograph characters
    if "xn--" in host.lower():
        return True
    return any(ord(ch) > 127 for ch in host)


def validate_and_analyze_url(raw_url: str) -> Dict[str, Any]:
    """
    Statically analyze a URL for phishing and structural risk indicators.
    NEVER fetches, browses, or executes the target URL.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length of 2048 characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https URL schemes are accepted for analysis.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must contain a valid hostname.")

    hostname = parsed.hostname.lower().strip(".")
    if not hostname or " " in hostname:
        raise ValueError("Invalid hostname format.")

    indicators: List[Dict[str, Any]] = []
    ssrf_blocked = False

    # 1. Check if hostname is an IP literal
    is_ip_host = False
    is_private_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_host = True
        is_private_ip = _is_private_or_reserved_ip(hostname)
    except ValueError:
        pass

    if is_ip_host:
        if is_private_ip:
            ssrf_blocked = True
            indicators.append({
                "rule_id": "url_private_ip_ssrf_guard",
                "indicator_type": "private_or_reserved_ip_host",
                "indicator_value": hostname,
                "why_it_matters": "URL targets a private, loopback, or metadata IP range; blocked from outbound enrichment to prevent SSRF.",
                "detection_method": "ip_classification_ssrf_guard",
                "evidence_quality": "structural_observation",
                "confidence": "high",
                "recommended_action": "Verify whether this internal target is authorized; do not expose internal endpoints externally.",
            })
        else:
            indicators.append({
                "rule_id": "url_ip_literal_host",
                "indicator_type": "ip_based_url",
                "indicator_value": hostname,
                "why_it_matters": "Legitimate web services rarely ask users to authenticate via raw IP literals; attackers use them to evade domain-based reputation filters.",
                "detection_method": "url_structure_parser",
                "evidence_quality": "heuristic",
                "confidence": "high",
                "recommended_action": "Avoid entering credentials and verify ownership of the IP address before trusting.",
            })

    # 2. HTTPS check
    if parsed.scheme.lower() == "http":
        indicators.append({
            "rule_id": "url_no_https",
            "indicator_type": "insecure_http_scheme",
            "indicator_value": "http://",
            "why_it_matters": "Unencrypted HTTP traffic can be intercepted or tampered with in transit and is common on disposable phishing pages.",
            "detection_method": "scheme_inspection",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Do not submit sensitive credentials or personal data over unencrypted HTTP.",
        })

    # 3. URL length check
    if len(cleaned) >= 120:
        indicators.append({
            "rule_id": "url_excessive_length",
            "indicator_type": "excessive_url_length",
            "indicator_value": f"{len(cleaned)} characters",
            "why_it_matters": "Very long URLs are frequently used to obscure the true destination domain or hide encoded tracking/redirect parameters.",
            "detection_method": "length_threshold_rule",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Inspect query parameters and decoded destination before navigating.",
        })
    elif len(cleaned) >= 75:
        indicators.append({
            "rule_id": "url_long_length",
            "indicator_type": "elevated_url_length",
            "indicator_value": f"{len(cleaned)} characters",
            "why_it_matters": "Longer-than-average URLs can conceal misleading path segments or redirect chains.",
            "detection_method": "length_threshold_rule",
            "evidence_quality": "heuristic",
            "confidence": "low",
            "recommended_action": "Review the full domain and path carefully.",
        })

    # 4. Suspicious symbols (@, double slash in path, excessive hyphens, encoded characters)
    if "@" in cleaned:
        indicators.append({
            "rule_id": "url_at_symbol",
            "indicator_type": "at_symbol_obfuscation",
            "indicator_value": "@ in URL",
            "why_it_matters": "The '@' character in URLs can trick users into reading the userinfo prefix as the domain while the browser navigates to the host after '@'.",
            "detection_method": "lexical_symbol_check",
            "evidence_quality": "heuristic",
            "confidence": "high",
            "recommended_action": "Treat this URL as deceptive and inspect the actual host after '@'.",
        })

    if "//" in (parsed.path or ""):
        indicators.append({
            "rule_id": "url_double_slash_path",
            "indicator_type": "double_slash_redirect_pattern",
            "indicator_value": parsed.path[:80],
            "why_it_matters": "Extra '//' sequences inside a URL path often indicate open-redirect or path-obfuscation behavior.",
            "detection_method": "lexical_symbol_check",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Check whether the path contains an embedded redirect URL.",
        })

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        indicators.append({
            "rule_id": "url_excessive_hyphens",
            "indicator_type": "excessive_domain_hyphens",
            "indicator_value": f"{hyphen_count} hyphens in {hostname}",
            "why_it_matters": "Phishing infrastructure often uses multiple hyphens to mimic legitimate hyphenated brand portals.",
            "detection_method": "domain_lexical_analysis",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Verify the exact registered domain against official vendor records.",
        })

    # 5. URL shortener check
    if hostname in URL_SHORTENERS or any(hostname.endswith("." + s) for s in URL_SHORTENERS):
        indicators.append({
            "rule_id": "url_shortener_detected",
            "indicator_type": "url_shortener",
            "indicator_value": hostname,
            "why_it_matters": "URL shorteners mask the final destination domain, making it impossible to verify safety from the link alone.",
            "detection_method": "shortener_registry_match",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Expand the shortened link safely using an isolated inspection tool before opening.",
        })

    # 6. Domain structure, subdomains, unusual TLDs, brand impersonation
    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if (not is_ip_host and len(labels) >= 2) else ""
    if not is_ip_host and len(labels) >= 4:
        indicators.append({
            "rule_id": "url_deep_subdomain",
            "indicator_type": "misleading_subdomain_depth",
            "indicator_value": f"{len(labels)} domain labels ({hostname})",
            "why_it_matters": "Deeply nested subdomains are frequently used to place trusted brand names on the left while registering a different domain on the right.",
            "detection_method": "domain_structure_analysis",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Focus on the registrable domain (the last two labels) rather than left-side subdomains.",
        })

    if tld in HIGH_RISK_TLDS:
        indicators.append({
            "rule_id": "url_unusual_tld",
            "indicator_type": "unusual_or_high_abuse_tld",
            "indicator_value": f".{tld}",
            "why_it_matters": f"The '.{tld}' TLD is statistically overrepresented in low-cost disposable phishing and malware campaigns.",
            "detection_method": "tld_reputation_heuristic",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Confirm the organization's official domain before trusting this TLD.",
        })

    # Brand impersonation in subdomains or non-exact registered domain
    registered_root = ".".join(labels[-2:]) if len(labels) >= 2 else hostname
    for brand in IMPERSONATED_BRANDS:
        if brand in hostname and not registered_root.startswith(f"{brand}."):
            indicators.append({
                "rule_id": "url_brand_impersonation",
                "indicator_type": "misleading_brand_reference",
                "indicator_value": f"'{brand}' inside '{hostname}'",
                "why_it_matters": f"The hostname references '{brand}' outside the expected official root domain '{brand}.com', a classic credential-phishing tactic.",
                "detection_method": "brand_impersonation_heuristic",
                "evidence_quality": "heuristic",
                "confidence": "high",
                "recommended_action": f"Navigate directly to the official {brand} portal via a trusted bookmark instead of this link.",
            })
            break

    # 7. Suspicious phishing keywords in host/path/query
    combined_text = f"{hostname}{parsed.path}?{parsed.query}".lower()
    matched_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"(?<![a-z]){re.escape(kw)}(?![a-z])", combined_text)})
    if len(matched_keywords) >= 2:
        indicators.append({
            "rule_id": "url_multiple_phishing_keywords",
            "indicator_type": "suspicious_keywords",
            "indicator_value": ", ".join(matched_keywords[:6]),
            "why_it_matters": "Multiple credential/urgency-related terms in the URL path or hostname are characteristic of credential-harvesting lures.",
            "detection_method": "keyword_pattern_analysis",
            "evidence_quality": "heuristic",
            "confidence": "medium",
            "recommended_action": "Verify the request through an independent channel before entering any credentials.",
        })
    elif len(matched_keywords) == 1:
        indicators.append({
            "rule_id": "url_single_phishing_keyword",
            "indicator_type": "auth_related_keyword",
            "indicator_value": matched_keywords[0],
            "why_it_matters": "Contains an authentication/account keyword; benign on official portals but risky when combined with other anomalies.",
            "detection_method": "keyword_pattern_analysis",
            "evidence_quality": "heuristic",
            "confidence": "low",
            "recommended_action": "Verify domain authenticity before signing in.",
        })

    # 8. IDN / Homograph detection
    if _has_mixed_script_or_homograph(hostname):
        indicators.append({
            "rule_id": "url_idn_homograph",
            "indicator_type": "idn_homograph_indicator",
            "indicator_value": hostname,
            "why_it_matters": "Internationalized Domain Names (xn-- punycode or non-ASCII glyphs) can visually spoof ASCII characters in homograph attacks.",
            "detection_method": "unicode_homograph_check",
            "evidence_quality": "heuristic",
            "confidence": "high",
            "recommended_action": "Inspect the punycode representation character-by-character before trusting.",
        })

    # Non-intrusive DNS check? We avoid active DNS resolution for SSRF/rebinding safety unless purely structural.
    return {
        "normalized_url": cleaned,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "port": parsed.port,
        "path": parsed.path or "/",
        "tld": tld or "n/a",
        "is_ip_host": is_ip_host,
        "ssrf_blocked": ssrf_blocked,
        "indicators": indicators,
    }
