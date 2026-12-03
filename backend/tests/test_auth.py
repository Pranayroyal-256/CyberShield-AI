from tests.helpers import register_and_get_headers


def test_register_login_and_me(client):
    res = client.post(
        "/api/auth/register",
        json={"username": "alice_sec", "email": "alice@example.com", "password": "Password1"},
    )
    assert res.status_code == 201
    body = res.json()
    assert "access_token" in body
    assert body["user"]["role"] == "analyst"

    # Duplicate email blocked
    dup = client.post(
        "/api/auth/register",
        json={"username": "alice2", "email": "alice@example.com", "password": "Password1"},
    )
    assert dup.status_code == 400

    # Weak password rejected
    weak = client.post(
        "/api/auth/register",
        json={"username": "weakuser", "email": "weak@example.com", "password": "passwordonly"},
    )
    assert weak.status_code == 422

    # Login succeeds & /me returns authenticated profile
    login = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "Password1"})
    assert login.status_code == 200
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
    me = client.get("/api/auth/me", headers=hdr)
    assert me.status_code == 200
    assert me.json()["username"] == "alice_sec"


def test_unauthorized_and_cross_user_isolation(client):
    assert client.get("/api/dashboard/stats").status_code == 401
    assert client.get("/api/history").status_code == 401

    hdr_a = register_and_get_headers(client, "user_a", "user_a@example.com")
    hdr_b = register_and_get_headers(client, "user_b", "user_b@example.com")

    scan_a = client.post("/api/scan/url", headers=hdr_a, json={"url": "https://example.org/docs"})
    assert scan_a.status_code == 200
    scan_id = scan_a.json()["scan_id"]

    # User B cannot read or delete User A's scan or explanation
    assert client.get(f"/api/scan/{scan_id}/explanation", headers=hdr_b).status_code == 404
    assert client.get(f"/api/history/{scan_id}", headers=hdr_b).status_code == 404
    assert client.delete(f"/api/history/{scan_id}", headers=hdr_b).status_code == 404
