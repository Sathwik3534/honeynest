from __future__ import annotations

from app.deps import CSRF_COOKIE


async def test_security_headers(client):
    r = await client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["referrer-policy"] == "no-referrer"


async def test_csrf_required_for_cookie_auth(alice):
    c = alice.client
    token = c.cookies.get(CSRF_COOKIE)
    # Simulate a cross-site form post: cookies attached, no CSRF header.
    c.cookies.delete(CSRF_COOKIE)
    r = await c.post("/api/v1/sensors", json={"name": "x", "type": "ssh"})
    assert r.status_code == 403
    r = await c.post(
        "/api/v1/sensors", json={"name": "x", "type": "ssh"}, headers={"x-csrf-token": "guess"}
    )
    assert r.status_code == 403
    c.cookies.set(CSRF_COOKIE, token)
    r = await c.post("/api/v1/sensors", json={"name": "x", "type": "ssh"})
    assert r.status_code == 201


async def test_foreign_origin_blocked(alice):
    r = await alice.client.post(
        "/api/v1/sensors",
        json={"name": "x", "type": "ssh"},
        headers={"origin": "https://evil.example"},
    )
    assert r.status_code == 403
    r = await alice.client.post(
        "/api/v1/sensors",
        json={"name": "y", "type": "ssh"},
        headers={"origin": "http://localhost:3000"},
    )
    assert r.status_code == 201


async def test_cors_only_allows_app_origin(client):
    r = await client.options(
        "/api/v1/auth/me",
        headers={"origin": "https://evil.example", "access-control-request-method": "GET"},
    )
    assert "access-control-allow-origin" not in r.headers
    r = await client.options(
        "/api/v1/auth/me",
        headers={"origin": "http://localhost:3000", "access-control-request-method": "GET"},
    )
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000"


async def test_body_size_limit(client, settings):
    big = "x" * (settings.ingest_max_body_bytes + 10)
    r = await client.post(
        "/api/v1/auth/login", content=big, headers={"content-type": "application/json"}
    )
    assert r.status_code == 413
