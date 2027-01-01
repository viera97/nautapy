import pytest

from nautapy import cli, nauta_api


@pytest.fixture(autouse=True)
def isolated_paths(tmp_path, monkeypatch):
    """Aísla archivos de sesión y DB en un directorio temporal en TODOS los tests."""
    session_file = tmp_path / "nauta-session.json"
    cookie_file = tmp_path / "nauta-session.cookies"
    legacy_file = tmp_path / "nauta-session"
    db_file = tmp_path / "users.db"

    monkeypatch.setattr(nauta_api, "NAUTA_SESSION_FILE", str(session_file))
    monkeypatch.setattr(nauta_api, "NAUTA_COOKIE_FILE", str(cookie_file))
    monkeypatch.setattr(nauta_api, "LEGACY_SESSION_FILE", str(legacy_file))
    monkeypatch.setattr(cli, "USERS_DB", str(db_file))
    monkeypatch.delenv("NAUTA_PASSWORD", raising=False)

    return tmp_path
