from fastapi.testclient import TestClient


def register_and_get_headers(
    client: TestClient,
    username: str,
    email: str,
    password: str = "SecurePass1",
):
    resp = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    if resp.status_code == 400:
        resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code in (200, 201), resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
