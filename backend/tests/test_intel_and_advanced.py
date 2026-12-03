import pytest
from app.services.intelligence import providers
from tests.helpers import register_and_get_headers


@pytest.mark.asyncio
async def test_threat_intel_handles_rate_limit_and_missing_keys(monkeypatch):
    providers.clear_intel_cache()
    res_unconfigured = await providers.query_virustotal("ip", "8.8.8.8")
    assert res_unconfigured["status"] == "unavailable_no_api_key"
    assert res_unconfigured["verification_status"] == "unverified"

    class FakeResp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            return FakeResp(429)

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "dummy-key")
    from app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setattr(providers.httpx, "AsyncClient", FakeClient)

    rate_limited = await providers.query_virustotal("ip", "1.1.1.1")
    assert rate_limited["status"] == "rate_limited"
    assert rate_limited["verification_status"] == "unverified"

    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    get_settings.cache_clear()


def test_ml_anomaly_detection_and_insufficient_data(client):
    hdr = register_and_get_headers(client, "ml_user", "ml_user@example.com")

    # Insufficient data (< 10 records) handled gracefully
    too_small = client.post(
        "/api/anomaly/analyze",
        headers=hdr,
        json={
            "records": [
                {
                    "event_frequency_per_min": 10,
                    "failed_auth_attempts": 0,
                    "bytes_transferred_kb": 120,
                    "unique_dst_ports": 2,
                    "off_hours_indicator": 0,
                }
            ]
        },
    )
    assert too_small.status_code == 400

    # Benchmark analysis works cleanly
    ok = client.post("/api/anomaly/analyze", headers=hdr, json={})
    assert ok.status_code == 200
    body = ok.json()
    assert body["total_records"] == 90
    assert body["anomaly_count"] >= 5
    assert body["evaluation"]["metrics"]["f1_score"] >= 0.7


def test_mitre_gating_investigation_forensics_copilot_and_reports(client):
    hdr = register_and_get_headers(client, "adv_user", "adv_user@example.com")
    hdr_other = register_and_get_headers(client, "other_user", "other_user@example.com")

    # Benign URL should NOT be mapped to MITRE ATT&CK techniques
    benign = client.post("/api/scan/url", headers=hdr, json={"url": "https://example.org/about"})
    assert benign.status_code == 200
    assert benign.json()["mitre_mappings"] == []

    # High-risk phishing URL SHOULD map T1566.002 with evidence
    phish = client.post(
        "/api/scan/url",
        headers=hdr,
        json={"url": "http://microsoft.com.verify-login-security.xyz/auth"},
    )
    assert phish.status_code == 200
    phish_id = phish.json()["scan_id"]
    assert any(m["technique_id"] == "T1566.002" for m in phish.json()["mitre_mappings"])

    # Investigation graph
    inv = client.post(
        "/api/investigations",
        headers=hdr,
        json={"title": "Case Phish 01", "description": "Testing edges", "scan_ids": [phish_id]},
    )
    assert inv.status_code == 201
    inv_id = inv.json()["id"]
    graph = client.get(f"/api/investigations/{inv_id}/graph", headers=hdr)
    assert graph.status_code == 200
    assert graph.json()["graph"]["counts"]["edges"] >= 3

    # Forensics UTC timeline
    tl = client.get("/api/forensics/timeline", headers=hdr)
    assert tl.status_code == 200 and tl.json()["timezone_standard"] == "UTC"

    # Copilot advisory response preserves immutable score
    chat = client.post(
        "/api/assistant/chat",
        headers=hdr,
        json={"message": "Explain this scan", "scan_id": phish_id},
    )
    assert chat.status_code == 200
    assert "advisory" in chat.json()["reply"].lower()

    # PDF and CSV report generation + ownership check
    pdf_rep = client.post("/api/reports/generate", headers=hdr, json={"scan_id": phish_id, "format": "pdf"})
    csv_rep = client.post("/api/reports/generate", headers=hdr, json={"scan_id": phish_id, "format": "csv"})
    assert pdf_rep.status_code == 201
    assert csv_rep.status_code == 201

    pdf_dl = client.get(pdf_rep.json()["download_url"], headers=hdr)
    assert pdf_dl.status_code == 200 and pdf_dl.content.startswith(b"%PDF")

    csv_dl = client.get(csv_rep.json()["download_url"], headers=hdr)
    assert csv_dl.status_code == 200 and b"CyberShield AI" in csv_dl.content

    # Another user cannot download this report
    assert client.get(pdf_rep.json()["download_url"], headers=hdr_other).status_code == 404
