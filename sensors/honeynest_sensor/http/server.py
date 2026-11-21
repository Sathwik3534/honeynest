"""HTTP honeypot: fake admin panels and juicy-looking files on top of aiohttp.

Every request is logged (method, path, query, UA, selected headers, capped body). Login forms
capture submitted credentials and always fail. Nothing is executed or fetched.
"""

from __future__ import annotations

import html
import logging
import secrets

from aiohttp import web

from honeynest_sensor.config import SensorConfig
from honeynest_sensor.http.parser import (
    client_ip,
    detect_hints,
    extract_credentials,
    interesting_headers,
    parse_form_body,
)
from honeynest_sensor.reporter import Reporter, make_event

log = logging.getLogger("honeynest.http")

MAX_BODY = 64 * 1024
SERVER_HEADER = "Apache/2.4.52 (Ubuntu)"

PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:sans-serif;background:#f1f1f1}}form{{width:320px;margin:80px auto;
background:#fff;padding:24px;border:1px solid #ddd}}input{{width:100%;margin:6px 0;padding:6px}}
.err{{color:#b00}}</style></head><body><form method="post" action="{action}">
<h2>{title}</h2>{error}<label>Username<input name="{user_field}" autocomplete="off"></label>
<label>Password<input type="password" name="{pass_field}"></label>
<input type="submit" value="Log In"></form></body></html>"""

PANELS = {
    "/wp-login.php": ("Log In &lsaquo; Company Blog", "log", "pwd"),
    "/admin": ("Administration Console", "username", "password"),
    "/administrator": ("Control Panel Login", "username", "passwd"),
    "/phpmyadmin/": ("Database Manager", "pma_username", "pma_password"),
    "/login": ("Sign in", "username", "password"),
    "/manager/html": ("Application Manager", "username", "password"),
}

# Canary content: looks valuable, is fake. Any later use of these values elsewhere is a signal.
FAKE_ENV = """APP_ENV=production
APP_KEY=base64:{key}
DB_CONNECTION=mysql
DB_HOST=10.0.12.4
DB_DATABASE=app_prod
DB_USERNAME=app
DB_PASSWORD={pw}
AWS_ACCESS_KEY_ID=AKIA{aws}
AWS_SECRET_ACCESS_KEY={aws_secret}
"""

INDEX = """<!DOCTYPE html><html><head><title>It works!</title></head><body>
<h1>It works!</h1><p>This is the default web page for this server.</p></body></html>"""


def build_app(config: SensorConfig, reporter: Reporter) -> web.Application:
    canary = FAKE_ENV.format(
        key=secrets.token_urlsafe(24),
        pw=secrets.token_urlsafe(10),
        aws=secrets.token_hex(8).upper(),
        aws_secret=secrets.token_urlsafe(30),
    )

    async def handle(request: web.Request) -> web.StreamResponse:
        body = b""
        if request.can_read_body:
            body = await request.content.read(MAX_BODY)
        peer = request.transport.get_extra_info("peername") if request.transport else None
        ip = client_ip(
            peer[0] if peer else None, request.headers.get("x-forwarded-for"), config.trust_xff
        )
        path = request.path
        form = parse_form_body(body, request.headers.get("content-type", ""))
        user, pw = extract_credentials(form)
        body_text = body[:4096].decode("utf-8", "replace")
        hints = detect_hints(
            request.path_qs,
            body_text,
            request.headers.get("user-agent", ""),
            request.headers.get("cookie", ""),
        )
        event_type = "http.login_attempt" if (user or pw) else "http.request"
        reporter.emit(
            make_event(
                event_type,
                ip,
                src_port=peer[1] if peer else None,
                dst_port=config.public_ports.get("http"),
                http_method=request.method[:16],
                http_path=request.path_qs,
                user_agent=request.headers.get("user-agent"),
                username=user,
                password=pw,
                data={
                    "headers": interesting_headers(request.headers),
                    "body": body_text,
                    "body_bytes": len(body),
                    **({"hints": hints} if hints else {}),
                },
            )
        )
        return respond(path, request.method, bool(user or pw), canary)

    app = web.Application(client_max_size=MAX_BODY)
    app.router.add_route("*", "/{tail:.*}", handle)

    async def on_prepare(_: web.Request, resp: web.StreamResponse) -> None:
        resp.headers["Server"] = SERVER_HEADER

    app.on_response_prepare.append(on_prepare)
    return app


def respond(path: str, method: str, had_credentials: bool, canary: str) -> web.Response:
    if path in ("/", "/index.html"):
        return web.Response(text=INDEX, content_type="text/html")
    if path in ("/.env", "/.env.production", "/app/.env"):
        return web.Response(text=canary, content_type="text/plain")
    if path == "/robots.txt":
        return web.Response(text="User-agent: *\nDisallow: /admin\nDisallow: /backup/\n")
    panel = PANELS.get(path) or PANELS.get(path.rstrip("/")) or PANELS.get(path + "/")
    if panel:
        title, uf, pf = panel
        err = '<p class="err">Invalid username or password.</p>' if had_credentials else ""
        page = PAGE.format(
            title=title,
            action=html.escape(path, quote=True),
            error=err,
            user_field=uf,
            pass_field=pf,
        )
        return web.Response(
            text=page,
            content_type="text/html",
            status=200 if method in ("GET", "HEAD", "POST") else 405,
        )
    return web.Response(
        status=404,
        text="<html><body><h1>404 Not Found</h1></body></html>",
        content_type="text/html",
    )


async def run(config: SensorConfig, reporter: Reporter) -> web.AppRunner:
    runner = web.AppRunner(build_app(config, reporter), access_log=None, handler_cancellation=True)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", config.http_port, backlog=256)
    await site.start()
    log.info("HTTP honeypot listening on :%d", config.http_port)
    return runner
