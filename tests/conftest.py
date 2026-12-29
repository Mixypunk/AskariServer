"""Fixtures pytest : application FastAPI sur SQLite temporaire + TestClient HTTPS."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Configure l'environnement avant le premier import de l'application.
from support import (  # noqa: E402
    ADMIN_UNLOCK_CODE,
    ALL_TABLES,
    DB_PATH,
    clear_cookies,
    db,
    insert_user,
)


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient
    from app.main import app

    # Base HTTPS : cookies Secure/HSTS testés dans les mêmes conditions qu'en
    # production derrière un reverse proxy TLS.
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def clean_db(client):
    """Vide toutes les tables avant chaque test (ordre des fixtures garanti)."""
    conn = db()
    try:
        for table in ALL_TABLES:
            try:
                conn.execute(f"DELETE FROM {table}")
            except Exception:
                pass
        conn.commit()
    finally:
        conn.close()
    clear_cookies(client)
    yield


@pytest.fixture
def create_user(clean_db):
    def _create(username: str, password: str = "Password123!", **kwargs) -> dict:
        return insert_user(username, password, **kwargs)

    return _create


@pytest.fixture
def login(client):
    def _login(username: str, password: str = "Password123!") -> dict:
        response = client.post(
            "/auth/login", json={"username": username, "password": password}
        )
        assert response.status_code == 200, response.text
        data = response.json()
        return {
            "access": data["accesstoken"],
            "refresh": data["refreshtoken"],
            "user": data["user"],
            "headers": {"Authorization": f"Bearer {data['accesstoken']}"},
        }

    return _login


@pytest.fixture
def make_console(client, create_user):
    """Crée un admin, enrôle la MFA et renvoie un jeton de console admin."""

    def _make(username: str = "admin", password: str = "AdminPass123!") -> dict:
        user = create_user(username, password, role="admin")
        login_response = client.post(
            "/auth/login", json={"username": username, "password": password}
        )
        assert login_response.status_code == 200, login_response.text
        access = login_response.json()["accesstoken"]

        unlock = client.post(
            "/auth/admin/unlock",
            json={"code": ADMIN_UNLOCK_CODE},
            headers={"Authorization": f"Bearer {access}"},
        )
        assert unlock.status_code == 200, unlock.text
        unlock_data = unlock.json()
        secret = unlock_data["secret"]

        from app.admin_security import totp_now

        mfa = client.post(
            "/auth/admin/mfa",
            json={"challenge": unlock_data["challenge"], "code": totp_now(secret)},
        )
        assert mfa.status_code == 200, mfa.text
        console_token = mfa.cookies.get("askaria_admin_console")
        assert console_token
        clear_cookies(client)
        return {
            "user": user,
            "access": access,
            "console_token": console_token,
            "headers": {"X-Admin-Console": console_token},
            "secret": secret,
            "username": username,
            "password": password,
        }

    return _make
