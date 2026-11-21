from __future__ import annotations

import re

from app import mailer
from app.deps import ACCESS_COOKIE, CSRF_COOKIE, REFRESH_COOKIE
from tests.conftest import make_client, signup


async def test_signup_sets_secure_cookies(client):
    r = await client.post(
        "/api/v1/auth/signup",
        json={"email": "New@Example.com", "password": "a-very-long-password", "org_name": "Acme"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["email"] == "new@example.com"
    assert body["role"] == "owner"
    set_cookie = r.headers.get_list("set-cookie")
    access = next(c for c in set_cookie if c.startswith(ACCESS_COOKIE))
    refresh = next(c for c in set_cookie if c.startswith(REFRESH_COOKIE))
    csrf = next(c for c in set_cookie if c.startswith(CSRF_COOKIE))
    assert "HttpOnly" in access and "SameSite=strict" in access
    assert "HttpOnly" in refresh and "Path=/api/v1/auth" in refresh
    assert "HttpOnly" not in csrf  # must be readable by the SPA
    assert "password" not in r.text


async def test_signup_validation(client):
    weak = await client.post(
        "/api/v1/auth/signup", json={"email": "a@example.com", "password": "short", "org_name": "x"}
    )
    assert weak.status_code == 422
    evil = await client.post(
        "/api/v1/auth/signup",
        json={"email": "b@example.com", "password": "long-enough-pass", "org_name": "<script>"},
    )
    assert evil.status_code == 422
    extra = await client.post(
        "/api/v1/auth/signup",
        json={
            "email": "c@example.com",
            "password": "long-enough-pass",
            "org_name": "ok",
            "role": "owner",
        },
    )
    assert extra.status_code == 422


async def test_duplicate_signup_conflicts(app):
    a = await signup(app, email="dup@example.com")
    c = make_client(app)
    r = await c.post(
        "/api/v1/auth/signup",
        json={"email": "dup@example.com", "password": "x" * 14, "org_name": "Other"},
    )
    assert r.status_code == 409
    await a.client.aclose()
    await c.aclose()


async def test_login_and_me(app):
    acct = await signup(app)
    c = make_client(app)
    bad = await c.post("/api/v1/auth/login", json={"email": acct.email, "password": "wrong"})
    assert bad.status_code == 401
    unknown = await c.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": "wrong"}
    )
    assert unknown.status_code == 401
    assert unknown.json() == bad.json()  # no user enumeration
    ok = await c.post("/api/v1/auth/login", json={"email": acct.email, "password": acct.password})
    assert ok.status_code == 200
    me = await c.get("/api/v1/auth/me")
    assert me.status_code == 200 and me.json()["email"] == acct.email
    await c.aclose()
    await acct.client.aclose()


async def test_unauthenticated_and_tampered_tokens(client, alice):
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    token = alice.client.cookies.get(ACCESS_COOKIE)
    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    r = await client.get("/api/v1/auth/me", headers={"authorization": f"Bearer {tampered}"})
    assert r.status_code == 401
    # alg=none token must be rejected
    none_tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." + token.split(".")[1] + "."
    r = await client.get("/api/v1/auth/me", headers={"authorization": f"Bearer {none_tok}"})
    assert r.status_code == 401
    r = await client.get("/api/v1/auth/me", headers={"authorization": f"Bearer {token}"})
    assert r.status_code == 200


async def test_refresh_rotation_and_reuse_detection(alice):
    c = alice.client
    old_refresh = c.cookies.get(REFRESH_COOKIE)
    r1 = await c.post("/api/v1/auth/refresh")
    assert r1.status_code == 200
    new_refresh = c.cookies.get(REFRESH_COOKIE)
    assert new_refresh and new_refresh != old_refresh

    # Attacker replays the stolen, already-rotated token -> whole family revoked.
    from tests.conftest import Client

    thief = Client(transport=c._transport, base_url="http://testserver")
    thief.cookies.set(REFRESH_COOKIE, old_refresh, path="/api/v1/auth")
    thief.cookies.set(CSRF_COOKIE, "stolen-too")
    replay = await thief.post("/api/v1/auth/refresh")
    assert replay.status_code == 401
    assert "reuse" in replay.json()["detail"].lower()
    # The legitimate user's newest token is now dead too.
    r2 = await c.post("/api/v1/auth/refresh")
    assert r2.status_code == 401
    await thief.aclose()


async def test_logout_revokes_refresh(alice):
    c = alice.client
    refresh = c.cookies.get(REFRESH_COOKIE)
    r = await c.post("/api/v1/auth/logout")
    assert r.status_code == 204
    c.cookies.set(REFRESH_COOKIE, refresh, path="/api/v1/auth")
    c.cookies.set(CSRF_COOKIE, "x")
    r = await c.post("/api/v1/auth/refresh", headers={"x-csrf-token": "x"})
    assert r.status_code == 401


async def test_email_verification_flow(app):
    mailer.OUTBOX.clear()
    acct = await signup(app, email="verify@example.com")
    assert mailer.OUTBOX, "verification email should be queued"
    body = mailer.OUTBOX[-1].get_content()
    token = re.search(r"token=([\w-]+)", body).group(1)
    me = (await acct.client.get("/api/v1/auth/me")).json()
    assert me["email_verified"] is False
    r = await acct.client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 204
    assert (await acct.client.get("/api/v1/auth/me")).json()["email_verified"] is True
    again = await acct.client.post("/api/v1/auth/verify-email", json={"token": token})
    assert again.status_code == 400
    await acct.client.aclose()


async def test_auth_rate_limit(app, monkeypatch, settings):
    monkeypatch.setattr(settings, "auth_rate_per_minute", 4)
    c = make_client(app)
    codes = []
    for _ in range(6):
        r = await c.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "nope"})
        codes.append(r.status_code)
    assert 429 in codes
    await c.aclose()
