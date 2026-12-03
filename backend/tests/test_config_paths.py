from pathlib import Path

from sqlalchemy.engine import make_url

from app.core import config


def test_relative_runtime_paths_are_backend_relative(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./local.db")
    monkeypatch.setenv("UPLOAD_DIR", "./uploads")
    monkeypatch.setenv("REPORTS_DIR", "./reports")
    monkeypatch.setattr(config.os, "makedirs", lambda *args, **kwargs: None)
    config.get_settings.cache_clear()

    try:
        settings = config.get_settings()
    finally:
        config.get_settings.cache_clear()

    backend_root = Path(config.__file__).resolve().parents[2]
    assert Path(make_url(settings.DATABASE_URL).database) == backend_root / "local.db"
    assert Path(settings.UPLOAD_DIR) == backend_root / "uploads"
    assert Path(settings.REPORTS_DIR) == backend_root / "reports"
