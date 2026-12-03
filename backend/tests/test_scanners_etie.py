import os
from app.services.explainability.etie_engine import evaluate_etie
from tests.helpers import register_and_get_headers


def test_url_validation_and_ssrf_guard(client):
    hdr = register_and_get_headers(client, "scanner_u1", "scanner_u1@example.com")

    # Unsafe scheme rejected
    bad = client.post("/api/scan/url", headers=hdr, json={"url": "javascript:alert(1)"})
    assert bad.status_code == 400

    # SSRF private/metadata IP flagged & blocked from external enrichment
    ssrf = client.post("/api/scan/url", headers=hdr, json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert ssrf.status_code == 200
    data = ssrf.json()
    assert data["detector_details"]["ssrf_blocked"] is True
    assert all(s["status"] == "skipped_ssrf_private_target" for s in data["intelligence_sources"])

    # Phishing URL produces high/critical score with ETIE explanation
    phish = client.post(
        "/api/scan/url",
        headers=hdr,
        json={"url": "http://paypal.com.verify-login-security.xyz/account/update?id=123"},
    )
    assert phish.status_code == 200
    pdata = phish.json()
    assert pdata["risk_score"] >= 70
    assert pdata["severity"] == "critical"
    assert pdata["etie"]["rule_version"].startswith("ETIE-")


def test_ip_validation_and_no_fabricated_geolocation(client):
    hdr = register_and_get_headers(client, "scanner_ip1", "scanner_ip1@example.com")

    invalid = client.post("/api/scan/ip", headers=hdr, json={"ip": "999.999.1.1"})
    assert invalid.status_code == 400

    priv = client.post("/api/scan/ip", headers=hdr, json={"ip": "10.0.0.5"})
    assert priv.status_code == 200
    assert priv.json()["detector_details"]["scope"] == "private"
    assert priv.json()["detector_details"]["is_public"] is False

    pub_v6 = client.post("/api/scan/ip", headers=hdr, json={"ip": "2001:4860:4860::8888"})
    assert pub_v6.status_code == 200
    assert pub_v6.json()["detector_details"]["version"] == "IPv6"
    # Without external keys, geolocation must stay None (never fabricated)
    assert pub_v6.json()["detector_details"]["geolocation"]["country"] is None


def test_file_validation_magic_mismatch_and_cleanup(client):
    hdr = register_and_get_headers(client, "scanner_f1", "scanner_f1@example.com")

    # Empty file rejected
    empty = client.post("/api/scan/file", headers=hdr, files={"file": ("empty.txt", b"", "text/plain")})
    assert empty.status_code == 400

    # Disallowed extension rejected
    bad_ext = client.post("/api/scan/file", headers=hdr, files={"file": ("payload.iso", b"1234", "application/octet-stream")})
    assert bad_ext.status_code == 400

    # PE executable disguised as .pdf.exe triggers double-extension & executable indicators
    res = client.post(
        "/api/scan/file",
        headers=hdr,
        files={"file": ("statement.pdf.exe", b"MZ\x90\x00testbinarycontent", "application/octet-stream")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["risk_score"] >= 50
    assert body["detector_details"]["executed"] is False
    assert body["detector_details"]["content_exposed"] is False
    assert len(body["detector_details"]["sha256"]) == 64
    # Temp upload directory must remain empty after scan
    assert os.listdir(os.environ["UPLOAD_DIR"]) == []


def test_etie_deduplicates_identical_indicators():
    dup_indicators = [
        {
            "rule_id": "url_no_https",
            "indicator_type": "insecure_http_scheme",
            "indicator_value": "http://",
            "why_it_matters": "Unencrypted HTTP.",
            "detection_method": "scheme_inspection",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Use HTTPS.",
        },
        {
            "rule_id": "url_no_https",
            "indicator_type": "insecure_http_scheme",
            "indicator_value": "http://",
            "why_it_matters": "Duplicate entry.",
            "detection_method": "scheme_inspection",
            "evidence_quality": "structural_observation",
            "confidence": "high",
            "recommended_action": "Use HTTPS.",
        },
    ]
    etie = evaluate_etie(
        scan_type="url",
        target_value="http://example.com",
        raw_indicators=dup_indicators,
        intelligence_sources=[],
    )
    assert etie["deduplicated_indicators_removed"] == 1
    assert len(etie["indicators"]) == 1
    assert etie["risk_score"] == 12
