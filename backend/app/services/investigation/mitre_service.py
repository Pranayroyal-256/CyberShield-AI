"""MITRE ATT&CK Reference Knowledge Base & Evidence-Gated Mapper."""
from typing import Any, Dict, List

MITRE_REFERENCE_METADATA = {
    "framework": "MITRE ATT&CK Enterprise",
    "reference_version": "v16.1",
    "reference_url": "https://attack.mitre.org/",
    "last_curated": "2026-11-01",
}

MITRE_TECHNIQUES: List[Dict[str, Any]] = [
    {
        "technique_id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries send deceptive URLs designed to lure users into visiting credential-harvesting or malware delivery sites.",
        "detection_logic": "Triggered only when multiple phishing indicators co-occur (e.g., brand impersonation, IDN homograph, or verified malicious URL intelligence).",
        "mitigations": [
            "Enforce phishing-resistant MFA (FIDO2/WebAuthn).",
            "Inspect and rewrite or block high-risk URLs at secure email/web gateways.",
            "Train users to verify registrable domains instead of subdomains.",
        ],
    },
    {
        "technique_id": "T1036",
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "description": "Adversaries manipulate file names, double extensions, or metadata to make executables appear as benign documents.",
        "detection_logic": "Triggered when magic-byte headers contradict the filename extension or double-extension executable masquerading is observed.",
        "mitigations": [
            "Display full file extensions to end users.",
            "Block executable attachments and mismatched MIME/magic files at email and web proxies.",
        ],
    },
    {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries abuse script interpreters such as PowerShell, cmd.exe, or JavaScript/VBScript to execute commands.",
        "detection_logic": "Triggered when static inspection detects encoded or dynamic execution primitives (e.g., powershell -enc, Invoke-Expression, WScript.Shell).",
        "mitigations": [
            "Enable PowerShell Constrained Language Mode and Script Block Logging.",
            "Restrict script execution via AppLocker or Windows Defender Application Control.",
        ],
    },
    {
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversaries encrypt, encode, or pack binaries and scripts to hinder static analysis.",
        "detection_logic": "Triggered when an executable/script exhibits abnormally high Shannon entropy alongside executable structure.",
        "mitigations": [
            "Inspect high-entropy binaries in isolated sandbox environments.",
            "Deploy behavioral EDR monitoring for process injection and unpacking.",
        ],
    },
    {
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries transfer tools or malicious payloads from external infrastructure into a compromised environment.",
        "detection_logic": "Triggered only when external threat intelligence verifies a payload hash or URL as active malware distribution (e.g., URLhaus listing).",
        "mitigations": [
            "Block egress connections to verified malware hosting infrastructure.",
            "Monitor anomalous outbound downloads from non-browser processes.",
        ],
    },
    {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries communicate over standard web/application protocols with external C2 or abuse-flagged infrastructure.",
        "detection_logic": "Triggered only when verified IP reputation telemetry (VirusTotal / AbuseIPDB) identifies high-confidence malicious/abuse consensus.",
        "mitigations": [
            "Inspect TLS/HTTP egress traffic through secure web gateways.",
            "Alert on repeated connections to externally verified abusive IP infrastructure.",
        ],
    },
]

TECHNIQUE_BY_ID = {t["technique_id"]: t for t in MITRE_TECHNIQUES}


def map_evidence_to_mitre(
    scan_type: str,
    etie_result: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Strictly evidence-gated MITRE ATT&CK mapper.
    Never maps a technique merely because a URL/IP was scanned.
    """
    indicators = etie_result.get("indicators", [])
    by_type = {ind["indicator_type"]: ind for ind in indicators}
    score = etie_result.get("risk_score", 0)
    mappings: List[Dict[str, Any]] = []

    if scan_type == "url":
        strong_phish_signals = [
            k for k in (
                "misleading_brand_reference",
                "idn_homograph_indicator",
                "at_symbol_obfuscation",
                "virustotal_malicious_consensus",
                "urlhaus_malware_listing",
            )
            if k in by_type
        ]
        if strong_phish_signals and score >= 35:
            tech = TECHNIQUE_BY_ID["T1566.002"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "high" if any(k in by_type for k in ("virustotal_malicious_consensus", "urlhaus_malware_listing")) else "medium",
                "evidence_description": (
                    f"Supported by {len(strong_phish_signals)} phishing-specific indicator(s): "
                    + ", ".join(strong_phish_signals)
                ),
                "related_indicators": strong_phish_signals,
            })

        if "urlhaus_malware_listing" in by_type:
            tech = TECHNIQUE_BY_ID["T1105"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "high",
                "evidence_description": "Verified URLhaus intelligence listing indicates active malware payload hosting.",
                "related_indicators": ["urlhaus_malware_listing"],
            })

    elif scan_type == "file":
        if "double_extension_masquerading" in by_type or "magic_byte_extension_mismatch" in by_type:
            rel = [k for k in ("double_extension_masquerading", "magic_byte_extension_mismatch") if k in by_type]
            tech = TECHNIQUE_BY_ID["T1036"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "high",
                "evidence_description": "File header magic bytes or double-extension naming indicates file-type masquerading.",
                "related_indicators": rel,
            })

        if "suspicious_execution_pattern" in by_type:
            tech = TECHNIQUE_BY_ID["T1059"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "medium",
                "evidence_description": f"Static inspection detected scripting/command primitives: {by_type['suspicious_execution_pattern']['indicator_value']}",
                "related_indicators": ["suspicious_execution_pattern"],
            })

        if "high_shannon_entropy" in by_type and "executable_or_script_payload" in by_type:
            tech = TECHNIQUE_BY_ID["T1027"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "medium",
                "evidence_description": "Executable binary exhibits elevated Shannon entropy consistent with packing or obfuscation.",
                "related_indicators": ["high_shannon_entropy", "executable_or_script_payload"],
            })

        if "urlhaus_malware_listing" in by_type or "virustotal_malicious_consensus" in by_type:
            rel = [k for k in ("urlhaus_malware_listing", "virustotal_malicious_consensus") if k in by_type]
            tech = TECHNIQUE_BY_ID["T1105"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "high",
                "evidence_description": "Verified external threat intelligence matches this file SHA-256 to known malware.",
                "related_indicators": rel,
            })

    elif scan_type == "ip":
        if "abuseipdb_reputation_hit" in by_type or "virustotal_malicious_consensus" in by_type:
            rel = [k for k in ("abuseipdb_reputation_hit", "virustotal_malicious_consensus") if k in by_type]
            tech = TECHNIQUE_BY_ID["T1071"]
            mappings.append({
                "technique_id": tech["technique_id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "confidence": "medium",
                "evidence_description": "Verified external IP reputation sources flagged this host for malicious/abusive network activity.",
                "related_indicators": rel,
            })

    return mappings
