"""Réseau, en-têtes de sécurité, PWA/SW et fichiers statiques (SEC-06/07/10/11, PWA)."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import httpx
import pytest

from app.config import settings
from support import ROOT

STATIC_DIR = ROOT / "app" / "static"


def _async_request(
    method: str,
    path: str,
    *,
    scheme: str = "http",
    peer_host: str = "10.0.0.9",
    headers: dict | None = None,
) -> httpx.Response:
    """Requête ASGI avec pair TCP personnalisé (sans lifespan, routes sans DB)."""
    from app.main import app

    async def run() -> httpx.Response:
        transport = httpx.ASGITransport(app=app, client=(peer_host, 50000))
        async with httpx.AsyncClient(
            transport=transport, base_url=f"{scheme}://testserver"
        ) as client:
            return await client.request(method, path, headers=headers or {})

    return asyncio.run(run())


def test_security_headers_csp_hsts_and_root(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]

    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["permissions-policy"] == "geolocation=(), camera=(), microphone=()"

    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert "style-src 'self' 'unsafe-inline'" in csp
    assert "font-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    # Aucune source tierce dans la CSP.
    assert "http://" not in csp and "https://" not in csp

    # HTTPS (client de test) : HSTS présent.
    assert r.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"

    # Headers aussi présents sur les réponses API.
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["content-security-policy"] == csp


def test_service_worker_root_and_pwa_assets(client):
    sw_file = (STATIC_DIR / "sw.js").read_bytes()
    r = client.get("/sw.js")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/javascript")
    assert r.headers["service-worker-allowed"] == "/"
    cache_control = r.headers["cache-control"].lower()
    assert "no-cache" in cache_control and "no-store" in cache_control
    assert r.content == sw_file

    manifest = client.get("/static/manifest.json")
    assert manifest.status_code == 200
    data = manifest.json()
    assert data["id"] == "/" and data["scope"] == "/" and data["start_url"] == "/"
    assert data["display"] == "standalone"
    purposes = {icon.get("purpose", "any") for icon in data["icons"]}
    assert "maskable" in purposes and "any" in purposes
    assert data["screenshots"] and len(data["screenshots"]) >= 2

    for path in (
        "/static/fonts.css",
        "/static/qrcode.min.js",
        "/static/fonts/dmsans-latin.woff2",
        "/static/fonts/syne-latin.woff2",
        "/static/icon-maskable-192.png",
        "/static/icon-maskable-512.png",
        "/static/screenshot-wide.png",
        "/static/screenshot-mobile.png",
    ):
        rr = client.get(path)
        assert rr.status_code == 200, path
        assert len(rr.content) > 0, path


def test_admin_hidden_static_404_details_and_docs_disabled(client):
    # Le panneau admin n'est jamais servi en statique.
    r = client.get("/static/admin.html")
    assert r.status_code == 404
    assert r.json() == {"error": "Fichier non trouve"}
    r = client.get("/static/./admin.html")
    assert r.status_code == 404
    # /admin sans cookie de console : 404 générique indiscernable.
    r = client.get("/admin")
    assert r.status_code == 404
    assert r.json() == {"error": "Non trouve"}

    # Fichier statique absent vs route absente : messages distincts (ADM-09).
    r = client.get("/static/inexistant.png")
    assert r.status_code == 404
    assert r.json() == {"error": "Fichier non trouve"}
    r = client.get("/route-inconnue")
    assert r.status_code == 404
    assert r.json() == {"error": "Non trouve"}

    # Documentation interactive et OpenAPI désactivées.
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    # /index.html est un alias de /.
    assert client.get("/index.html").status_code == 200

    # /invite/{code} sert la page sans fuite du code côté serveur.
    r = client.get("/invite/ABCDEFGH")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]


def test_static_pages_are_utf8_valid_without_external_cdn():
    for name in ("index.html", "admin.html", "invite.html"):
        raw = (STATIC_DIR / name).read_bytes()
        text = raw.decode("utf-8")
        assert "\ufffd" not in text, f"{name}: caractère de remplacement UTF-8"
    index = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    admin = (STATIC_DIR / "admin.html").read_text(encoding="utf-8")
    invite = (STATIC_DIR / "invite.html").read_text(encoding="utf-8")

    # Tout est auto-hébergé (QR, polices) : aucune ressource tierce.
    for text in (index, admin, invite):
        for forbidden in (
            "fonts.googleapis.com",
            "fonts.gstatic.com",
            "cdn.jsdelivr.net",
            "cdnjs.cloudflare.com",
            "unpkg.com",
        ):
            assert forbidden not in text, forbidden
    # Index utilise bien les assets locaux.
    assert "fonts.css" in index
    assert "qrcode.min.js" in index


def test_http_non_loopback_blocked_without_flag(monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_INSECURE_HTTP", False)
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "")

    # HTTP hors loopback : refusé, sauf /health et /ping.
    r = _async_request("GET", "/", scheme="http", peer_host="10.0.0.9")
    assert r.status_code == 403
    assert "HTTPS requis" in r.json()["detail"]
    assert "strict-transport-security" not in r.headers

    r = _async_request("GET", "/sw.js", scheme="http", peer_host="10.0.0.9")
    assert r.status_code == 403

    for path in ("/health", "/ping"):
        r = _async_request("GET", path, scheme="http", peer_host="10.0.0.9")
        assert r.status_code == 200, path
        assert "strict-transport-security" not in r.headers

    # Spoof X-Forwarded-Proto sans confiance au proxy : ignoré.
    spoofed = _async_request(
        "GET", "/", scheme="http", peer_host="10.0.0.9",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert spoofed.status_code == 403

    # Loopback HTTP toujours accepté (dev local), sans HSTS.
    local = _async_request("GET", "/", scheme="http", peer_host="127.0.0.1")
    assert local.status_code == 200
    assert "strict-transport-security" not in local.headers

    # Drapeau LAN explicite : accepté, sans HSTS (HTTP).
    monkeypatch.setattr(settings, "ALLOW_INSECURE_HTTP", True)
    lan = _async_request("GET", "/", scheme="http", peer_host="10.0.0.9")
    assert lan.status_code == 200
    assert "strict-transport-security" not in lan.headers
    assert lan.headers["x-content-type-options"] == "nosniff"


def test_trusted_proxy_forwarded_proto_requires_explicit_proxy(monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_INSECURE_HTTP", False)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "10.0.0.0/24")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)

    # En-têtes de proxy ignorés tant que TRUST_PROXY_HEADERS est false.
    r = _async_request(
        "GET", "/", scheme="http", peer_host="10.0.0.9",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert r.status_code == 403

    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)

    # Proxy de confiance (10.0.0.9 dans 10.0.0.0/24) : HTTPS reconnu, HSTS posé.
    r = _async_request(
        "GET", "/", scheme="http", peer_host="10.0.0.9",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert r.status_code == 200
    assert r.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"

    # Proto non https : bloqué.
    r = _async_request(
        "GET", "/", scheme="http", peer_host="10.0.0.9",
        headers={"X-Forwarded-Proto": "http"},
    )
    assert r.status_code == 403

    # Pair hors TRUSTED_PROXIES : en-tête ignoré → bloqué.
    r = _async_request(
        "GET", "/", scheme="http", peer_host="192.168.1.50",
        headers={"X-Forwarded-Proto": "https"},
    )
    assert r.status_code == 403


def test_client_ip_forwarded_for_right_to_left(monkeypatch):
    from starlette.requests import Request
    from app.routers.auth import _get_client_ip

    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "10.0.0.0/24")

    def make_request(peer: str, forwarded: str) -> Request:
        return Request({
            "type": "http",
            "method": "GET",
            "path": "/",
            "client": (peer, 1234),
            "headers": [(b"x-forwarded-for", forwarded.encode())],
        })

    # La valeur la plus à droite ajoutée par notre proxy est celle du client ;
    # les valeurs forgées à gauche sont ignorées.
    req = make_request("10.0.0.9", "6.6.6.6, 1.2.3.4")
    assert _get_client_ip(req) == "1.2.3.4"

    # Les proxies de confiance sont sautés de droite à gauche.
    req = make_request("10.0.0.9", "6.6.6.6, 1.2.3.4, 10.0.0.5")
    assert _get_client_ip(req) == "1.2.3.4"

    # Pair non fiable : aucun en-tête n'est pris en compte.
    req = make_request("192.168.1.50", "1.2.3.4")
    assert _get_client_ip(req) == "192.168.1.50"


def test_cookie_secure_logic_https_loopback_and_lan(monkeypatch):
    from starlette.requests import Request
    from app.routers.auth import _cookie_secure, _is_https

    def make_request(scheme: str, peer: str, headers: list | None = None) -> Request:
        return Request({
            "type": "http",
            "method": "GET",
            "path": "/",
            "scheme": scheme,
            "server": ("testserver", 443 if scheme == "https" else 80),
            "client": (peer, 1234),
            "headers": headers or [],
        })

    monkeypatch.setattr(settings, "ALLOW_INSECURE_HTTP", False)
    # HTTPS → cookie Secure.
    https_req = make_request("https", "10.0.0.9")
    assert _is_https(https_req) is True
    assert _cookie_secure(https_req) is True
    # Loopback HTTP → cookie non Secure (dev local).
    assert _cookie_secure(make_request("http", "127.0.0.1")) is False
    assert _cookie_secure(make_request("http", "::1")) is False
    # HTTP LAN par défaut : Secure (et requête bloquée par le middleware).
    assert _cookie_secure(make_request("http", "10.0.0.9")) is True

    # Drapeau LAN explicite : cookie non Secure.
    monkeypatch.setattr(settings, "ALLOW_INSECURE_HTTP", True)
    assert _cookie_secure(make_request("http", "10.0.0.9")) is False
    # HTTPS reste Secure même avec le drapeau LAN.
    assert _cookie_secure(make_request("https", "10.0.0.9")) is True

    # Proxy de confiance : X-Forwarded-Proto https reconnu.
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "10.0.0.0/24")
    proxied = make_request(
        "http", "10.0.0.9", [(b"x-forwarded-proto", b"https")]
    )
    assert _is_https(proxied) is True
    assert _cookie_secure(proxied) is True
    untrusted = make_request(
        "http", "192.168.1.50", [(b"x-forwarded-proto", b"https")]
    )
    assert _is_https(untrusted) is False
