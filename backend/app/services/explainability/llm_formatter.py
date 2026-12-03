from typing import Any, Dict
import httpx
from app.core.config import get_settings
from app.core.logging import logger


def deterministic_narrative(etie_result: Dict[str, Any], target_value: str, scan_type: str) -> str:
    """Produce a clear deterministic analyst narrative directly from ETIE findings."""
    exp = etie_result["structured_explanation"]
    top = exp["important_contributing_indicators"]
    top_str = (
        ", ".join(f"{t['indicator']} (+{t['contribution']})" for t in top[:3])
        if top
        else "none"
    )
    return (
        f"[Deterministic ETIE Summary | {etie_result['rule_version']}] "
        f"Target '{target_value}' ({scan_type.upper()}) received a heuristic risk score of "
        f"{etie_result['risk_score']}/100 ({etie_result['severity'].upper()}). "
        f"Key contributing indicators: {top_str}. "
        f"Note: This is a deterministic heuristic score, not a statistical probability of compromise."
    )


async def format_explanation_narrative(etie_result: Dict[str, Any], target_value: str, scan_type: str) -> Dict[str, str]:
    """
    Optionally polish ETIE's structured findings using a backend-configured LLM.
    Never modifies risk_score, severity, indicators, or verification status.
    """
    settings = get_settings()
    fallback = deterministic_narrative(etie_result, target_value, scan_type)

    if settings.LLM_PROVIDER == "none" or not settings.LLM_API_KEY.strip():
        return {"mode": "deterministic_fallback", "narrative": fallback}

    if settings.LLM_PROVIDER.lower() == "openai":
        base_url = settings.LLM_BASE_URL.strip() or "https://api.openai.com/v1"
        prompt = (
            "Summarize these verified deterministic cybersecurity scan findings in 3 concise sentences. "
            "Do NOT change the risk score, do NOT invent threat intelligence, and clearly distinguish "
            "heuristic indicators from verified intelligence.\n\n"
            f"Target: {target_value} ({scan_type})\n"
            f"Risk Score: {etie_result['risk_score']}/100 ({etie_result['severity']})\n"
            f"Structured Explanation: {etie_result['structured_explanation']}"
        )
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{base_url.rstrip('/')}/chat/completions",
                    headers={"Authorization": f"Bearer {settings.LLM_API_KEY.strip()}"},
                    json={
                        "model": settings.LLM_MODEL,
                        "temperature": 0.1,
                        "messages": [
                            {"role": "system", "content": "You are a factual cybersecurity summarization assistant."},
                            {"role": "user", "content": prompt},
                        ],
                    },
                )
            if resp.status_code == 200:
                text = resp.json()["choices"][0]["message"]["content"].strip()
                return {"mode": f"llm:{settings.LLM_MODEL}", "narrative": text}
        except Exception as exc:
            logger.warning("LLM explanation formatting fell back to deterministic: %s", type(exc).__name__)

    return {"mode": "deterministic_fallback", "narrative": fallback}
