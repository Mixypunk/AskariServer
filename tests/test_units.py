"""Validations unitaires : politique de mot de passe, emails, secrets, config."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from app.config import Settings, settings
from app.password_policy import PASSWORD_MAX_BYTES, validate_password
from app.validation import is_valid_email, normalize_email
from support import ROOT


def test_password_policy_boundaries():
    assert PASSWORD_MAX_BYTES == 72
    # 8 caractères minimum.
    with pytest.raises(ValueError):
        validate_password("short7!")
    assert validate_password("abcdefgh") == "abcdefgh"
    # Limite bcrypt en octets (pas en caractères) : 72 octets acceptés, 74 refusés.
    exact = "é" * 36  # 36 caractères, 72 octets
    assert validate_password(exact) == exact
    with pytest.raises(ValueError):
        validate_password("é" * 37)  # 74 octets
    with pytest.raises(ValueError):
        validate_password("a" * 73)
    # min_length personnalisé (invitations).
    with pytest.raises(ValueError):
        validate_password("a" * 10, min_length=12)
    assert validate_password("a" * 12, min_length=12) == "a" * 12


def test_email_validation_rules():
    assert normalize_email("  Alice@Example.COM ") == "alice@example.com"
    assert is_valid_email("alice@example.com")
    assert is_valid_email("a.b+tag@sub.example.co")
    for invalid in (
        "",
        "pas-un-email",
        "a@b",
        "a@@b.com",
        "a b@example.com",
        "@example.com",
        "a@.example.com",
        "a@example.com.",
        "a..b@example.com",
        ".a@example.com",
        "a." + "b" * 200 + "@example.com",
    ):
        assert is_valid_email(invalid) is False, invalid


def test_secret_key_default_detection_and_secure_defaults():
    for default in (
        "CHANGE_ME",
        "change-this-secret-key-in-production",
        "CHANGEZ-MOI-openssl-rand-hex-32",
    ):
        assert Settings(_env_file=None, SECRET_KEY=default).secret_key_is_default
    assert not Settings(_env_file=None, SECRET_KEY="vraie-cle-aleatoire").secret_key_is_default

    fields = Settings.model_fields
    assert fields["ALLOW_INSECURE_DEV"].default is False
    assert fields["ALLOW_INSECURE_HTTP"].default is False
    assert fields["TRUST_PROXY_HEADERS"].default is False
    assert fields["TRUSTED_PROXIES"].default == ""
    assert fields["ACCESS_TOKEN_EXPIRE_MINUTES"].default == 15
    assert fields["REFRESH_TOKEN_EXPIRE_DAYS"].default == 30
    assert fields["STREAM_TOKEN_EXPIRE_MINUTES"].default == 15
    assert fields["ADMIN_MFA_CHALLENGE_TTL_MINUTES"].default == 5
    assert fields["ADMIN_CONSOLE_TTL_MINUTES"].default == 480


def test_default_secret_key_refused_at_startup_without_dev_flag():
    env = os.environ.copy()
    env.update({
        "SECRET_KEY": "CHANGE_ME",
        "ALLOW_INSECURE_DEV": "false",
    })
    code = (
        "from fastapi.testclient import TestClient\n"
        "from app.main import app\n"
        "with TestClient(app):\n"
        "    pass\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "SECRET_KEY" in combined
    assert "ALLOW_INSECURE_DEV" in combined or "openssl rand" in combined


def test_totp_helpers_and_otpauth():
    from app.admin_security import (
        _hotp,
        derive_totp_secret,
        new_mfa_seed,
        otpauth_url,
        totp_now,
        verify_totp,
        verify_totp_counter,
    )

    seed = new_mfa_seed()
    assert len(seed) == 64
    secret = derive_totp_secret(1, seed)
    assert len(secret) == 32
    code = totp_now(secret)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp(secret, code) is True
    counter = verify_totp_counter(secret, code)
    assert counter is not None and _hotp(secret, counter) == code
    assert verify_totp(secret, "000000" if code != "000000" else "111111") is False
    url = otpauth_url(secret, "admin", "Askaria")
    assert url.startswith("otpauth://totp/")
    assert f"secret={secret}" in url
    assert "issuer=Askaria" in url
    assert "digits=6" in url and "period=30" in url
    # Le secret diffère pour deux comptes avec la même graine.
    assert derive_totp_secret(1, seed) != derive_totp_secret(2, seed)
