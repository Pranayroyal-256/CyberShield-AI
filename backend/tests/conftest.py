import os
import tempfile
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure isolated test database & upload/report directories BEFORE importing app
_TEST_DIR = tempfile.mkdtemp(prefix="cybershield_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_TEST_DIR, 'test.db')}"
os.environ["UPLOAD_DIR"] = os.path.join(_TEST_DIR, "uploads")
os.environ["REPORTS_DIR"] = os.path.join(_TEST_DIR, "reports")
os.environ["JWT_SECRET_KEY"] = "test-suite-super-secret-jwt-key-minimum-32-chars"

from app.core.config import get_settings

get_settings.cache_clear()

from app.database.base import Base
from app.database.session import get_db
from app.main import app

engine = create_engine(os.environ["DATABASE_URL"], connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(scope="session", autouse=True)
def setup_database():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def register_and_get_headers(client: TestClient, username: str, email: str, password: str = "SecurePass1"):
    resp = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
    )
    if resp.status_code == 400:
        resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code in (200, 201), resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
