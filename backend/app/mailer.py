"""Outbound email. Uses SMTP when configured (Mailpit in dev); otherwise logs the message."""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from email.message import EmailMessage

from app.config import get_settings

log = logging.getLogger("honeynest.mailer")

# Test hook: messages "sent" while HN_ENV=test are captured here instead of delivered.
OUTBOX: list[EmailMessage] = []


def _build(to: list[str], subject: str, body: str) -> EmailMessage:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = ", ".join(to)
    # Header injection guard: subjects can include attacker data (e.g. a username).
    msg["Subject"] = subject.replace("\r", " ").replace("\n", " ")[:200]
    msg.set_content(body)
    return msg


def _send_sync(msg: EmailMessage) -> None:
    s = get_settings()
    if not s.smtp_host:
        raise RuntimeError("SMTP not configured")
    with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
        if s.smtp_starttls:
            smtp.starttls(context=ssl.create_default_context())
        if s.smtp_user and s.smtp_password:
            smtp.login(s.smtp_user, s.smtp_password.get_secret_value())
        smtp.send_message(msg)


async def send_email(to: list[str], subject: str, body: str) -> bool:
    s = get_settings()
    msg = _build(to, subject, body)
    if s.env == "test":
        OUTBOX.append(msg)
        return True
    if not s.smtp_host:
        log.info("email (SMTP not configured) to=%s subject=%s\n%s", to, msg["Subject"], body)
        return False
    try:
        await asyncio.to_thread(_send_sync, msg)
        return True
    except (OSError, smtplib.SMTPException) as exc:
        log.warning("email delivery failed: %s", exc)
        return False
