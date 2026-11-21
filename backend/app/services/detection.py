"""Detection engine: tags events, classifies attackers, raises (deduplicated) alerts.

Rule kinds (see models.DetectionRule):
  * threshold   - N matching events from one IP within M minutes (brute force)
  * event_match - any event of the listed types (e.g. S7 CPU STOP)
  * pattern     - built-in vetted regex sets, or custom case-insensitive substrings.
User-supplied rules never contain regexes, so there is no ReDoS surface; built-in regexes avoid
nested quantifiers and run on inputs already capped at 4 KB.
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, Attacker, DetectionRule, Event, utcnow
from app.pipeline import publish

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

PATTERN_SETS: dict[str, list[re.Pattern[str]]] = {
    "malware_download": [
        re.compile(
            r"\b(?:wget|curl|tftp|ftpget|lwp-download)\b[^\n]{0,200}?(?:https?|ftp|tftp)://", re.I
        ),
        re.compile(r"\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:ba|z|da)?sh\b", re.I),
        re.compile(r"base64\s+(?:-d|--decode)[^|\n]{0,100}\|\s*(?:ba)?sh\b", re.I),
        re.compile(r"/bin/busybox\s+[A-Z]{4,}", re.I),
        re.compile(r"\b(?:mirai|gafgyt|mozi|tsunami)\b", re.I),
    ],
    "exploit": [
        re.compile(r"\$\{\s*jndi\s*:", re.I),  # Log4Shell
        re.compile(r"\(\)\s*\{\s*:\s*;\s*\}\s*;"),  # Shellshock
        re.compile(r"\bunion\b[^\n]{0,100}?\bselect\b", re.I),  # SQLi
        re.compile(r"'\s*or\s*'?1'?\s*=\s*'?1", re.I),
        re.compile(r"(?:\.\./){2,}|%2e%2e%2f|/etc/passwd", re.I),  # traversal
        re.compile(r"eval-stdin\.php|invokefunction|allow_url_include|php://input", re.I),
        re.compile(r"<script\b|onerror\s*=|javascript:", re.I),  # XSS probing
        re.compile(r"[;&|]\s*(?:wget|curl|nc|ncat)\s", re.I),  # command injection
    ],
    "persistence": [
        re.compile(r"authorized_keys", re.I),
        re.compile(r"\bchattr\s+[+-]i\b", re.I),
        re.compile(r"\bhistory\s+-c\b|HISTFILE=/dev/null|unset\s+HISTFILE", re.I),
        re.compile(r"\biptables\s+-F\b|\bufw\s+disable\b", re.I),
        re.compile(r"\b(?:useradd|adduser)\b|\bpasswd\s+root\b", re.I),
        re.compile(r"\bcrontab\b\s+(?:-r|-\s|/)|/etc/cron", re.I),
        re.compile(r"rm\s+-rf\s+/var/log", re.I),
    ],
    "miner": [
        re.compile(r"\b(?:xmrig|minerd|cpuminer|kdevtmpfsi|kinsing|nbminer|t-rex)\b", re.I),
        re.compile(r"stratum\+(?:tcp|ssl)://", re.I),
    ],
    "scanner": [
        re.compile(
            r"\b(?:zgrab|masscan|nmap|sqlmap|nikto|nuclei|censys|shodan|gobuster|wpscan|"
            r"dirbuster|ffuf|httpx|l9explore|expanse)\b",
            re.I,
        ),
    ],
}

# (key, name, description, kind, severity, tag, params)
BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "key": "ssh_bruteforce",
        "name": "SSH brute force",
        "kind": "threshold",
        "severity": "medium",
        "tag": "brute-force",
        "description": "Many failed SSH logins from one IP.",
        "params": {"event_types": ["ssh.login_failed"], "count": 10, "window_minutes": 5},
    },
    {
        "key": "web_bruteforce",
        "name": "Web login brute force",
        "kind": "threshold",
        "severity": "medium",
        "tag": "brute-force",
        "description": "Many admin-panel login attempts from one IP.",
        "params": {"event_types": ["http.login_attempt"], "count": 10, "window_minutes": 5},
    },
    {
        "key": "honeypot_login",
        "name": "Honeypot login accepted",
        "kind": "event_match",
        "severity": "low",
        "tag": "intrusion",
        "description": "An attacker got a shell on the SSH honeypot (weak credential accepted).",
        "params": {"event_types": ["ssh.login_success"]},
    },
    {
        "key": "malware_download",
        "name": "Malware download attempt",
        "kind": "pattern",
        "severity": "high",
        "tag": "malware-download",
        "description": "wget/curl/tftp fetching payloads, pipe-to-shell, known botnet names.",
        "params": {"patterns_key": "malware_download"},
    },
    {
        "key": "exploit_payload",
        "name": "Known exploit payload",
        "kind": "pattern",
        "severity": "high",
        "tag": "exploit",
        "description": "Log4Shell, Shellshock, SQLi, traversal, PHP RCE, XSS, command injection.",
        "params": {"patterns_key": "exploit"},
    },
    {
        "key": "persistence",
        "name": "Persistence / anti-forensics",
        "kind": "pattern",
        "severity": "medium",
        "tag": "persistence",
        "description": "SSH key implants, cron, history wiping, firewall flush, new users.",
        "params": {"patterns_key": "persistence"},
    },
    {
        "key": "cryptominer",
        "name": "Cryptominer",
        "kind": "pattern",
        "severity": "high",
        "tag": "miner",
        "description": "Mining software or stratum pool URLs.",
        "params": {"patterns_key": "miner"},
    },
    {
        "key": "scanner",
        "name": "Known scanner",
        "kind": "pattern",
        "severity": "low",
        "tag": "scanner",
        "description": "Mass-scanner user agents. Tags only (no alert) by default.",
        "params": {"patterns_key": "scanner", "alert": False},
    },
    {
        "key": "s7_cpu_stop",
        "name": "S7 CPU STOP",
        "kind": "event_match",
        "severity": "critical",
        "tag": "ics-tamper",
        "description": "A client sent a Siemens S7 PLC STOP command.",
        "params": {"event_types": ["s7.cpu_stop"]},
    },
    {
        "key": "s7_program_transfer",
        "name": "PLC program upload/download",
        "kind": "event_match",
        "severity": "critical",
        "tag": "ics-tamper",
        "description": "Block upload/download: reading or replacing PLC logic.",
        "params": {"event_types": ["s7.download", "s7.upload"]},
    },
    {
        "key": "ics_write",
        "name": "ICS write",
        "kind": "event_match",
        "severity": "high",
        "tag": "ics-tamper",
        "description": "Writes to PLC memory, coils or registers.",
        "params": {"event_types": ["s7.write", "modbus.write"]},
    },
    {
        "key": "ics_recon",
        "name": "ICS reconnaissance",
        "kind": "threshold",
        "severity": "medium",
        "tag": "ics-recon",
        "description": "Repeated S7/Modbus reads or identification from one IP.",
        "params": {
            "event_types": ["s7.read", "s7.szl_read", "modbus.read", "modbus.diagnostic"],
            "count": 20,
            "window_minutes": 10,
        },
    },
]

TAG_TO_CLASS = {
    "brute-force": "brute_forcer",
    "exploit": "exploit",
    "malware-download": "exploit",
    "persistence": "exploit",
    "miner": "exploit",
    "intrusion": "exploit",
    "ics-tamper": "ics_tamper",
    "ics-recon": "scanner",
    "scanner": "scanner",
}

AlertSink = Callable[[uuid.UUID], Awaitable[None]]
_alert_sink: AlertSink | None = None


def set_alert_sink(sink: AlertSink | None) -> None:
    """Where new alerts go for notification (Celery task in prod, a list in tests)."""
    global _alert_sink
    _alert_sink = sink


async def announce(redis: Redis, alerts: list[tuple[uuid.UUID, dict[str, Any], uuid.UUID]]) -> None:
    """Publish to the live feed and hand to the notifier. Call only after commit."""
    for org, payload, alert_id in alerts:
        await publish(redis, org, payload)
        if _alert_sink is not None:
            await _alert_sink(alert_id)


# ------------------------------------------------------------------------------------ rules


async def ensure_rules(session: AsyncSession, org_id: uuid.UUID) -> list[DetectionRule]:
    rules = list(
        (
            await session.execute(select(DetectionRule).where(DetectionRule.org_id == org_id))
        ).scalars()
    )
    have = {r.key for r in rules}
    for spec in BUILTIN_RULES:
        if spec["key"] not in have:
            r = DetectionRule(org_id=org_id, builtin=True, enabled=True, **spec)
            session.add(r)
            rules.append(r)
    if len(rules) != len(have):
        await session.flush()
    return rules


def _haystacks(e: Event) -> list[str]:
    hs = [e.command, e.http_path, e.user_agent, e.username]
    body = e.data.get("body") if isinstance(e.data, dict) else None
    if isinstance(body, str):
        hs.append(body)
    return [h for h in hs if h]


def matches_pattern(rule: DetectionRule, e: Event) -> bool:
    texts = _haystacks(e)
    if not texts:
        return False
    if rule.builtin:
        pats = PATTERN_SETS.get(str(rule.params.get("patterns_key")), [])
        return any(p.search(t) for p in pats for t in texts)
    needles = [str(n).lower() for n in rule.params.get("contains", []) if n]
    lowered = [t.lower() for t in texts]
    return any(n in t for n in needles for t in lowered)


def matches_types(rule: DetectionRule, e: Event) -> bool:
    return e.event_type in set(rule.params.get("event_types", []))


# ------------------------------------------------------------------------------- detection


@dataclass
class Hit:
    rule: DetectionRule
    src_ip: str
    sensor_id: uuid.UUID
    events: list[Event] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


def _title(rule: DetectionRule, hit: Hit) -> str:
    sample = hit.events[0]
    if rule.kind == "threshold":
        return (
            f"{rule.name}: {hit.extra.get('count')} events from {hit.src_ip} in "
            f"{rule.params.get('window_minutes')} min"
        )
    detail = sample.command or sample.http_path or sample.event_type
    return f"{rule.name} from {hit.src_ip}: {detail[:120]}"


async def detect(session: AsyncSession, redis: Redis, events: list[Event]) -> list[Alert]:
    if not events:
        return []
    by_org: dict[uuid.UUID, list[Event]] = defaultdict(list)
    for e in events:
        by_org[e.org_id].append(e)

    created: list[Alert] = []
    for org_id, org_events in by_org.items():
        rules = [r for r in await ensure_rules(session, org_id) if r.enabled]
        hits: dict[tuple[str, str], Hit] = {}

        for rule in rules:
            if rule.kind not in ("pattern", "event_match"):
                continue
            for e in org_events:
                ok = matches_pattern(rule, e) if rule.kind == "pattern" else matches_types(rule, e)
                if not ok:
                    continue
                if rule.tag not in (e.tags or []):
                    e.tags = [*(e.tags or []), rule.tag]
                if rule.params.get("alert", True):
                    hits.setdefault(
                        (rule.key, e.src_ip), Hit(rule, e.src_ip, e.sensor_id)
                    ).events.append(e)

        for rule in (r for r in rules if r.kind == "threshold"):
            relevant = [e for e in org_events if matches_types(rule, e)]
            if not relevant:
                continue
            window = timedelta(minutes=int(rule.params.get("window_minutes", 5)))
            # One grouped query per rule (not one COUNT per IP): batches from a scan can carry
            # hundreds of distinct source IPs.
            counts = dict(
                (
                    await session.execute(
                        select(Event.src_ip, func.count())
                        .where(
                            Event.org_id == org_id,
                            Event.src_ip.in_({e.src_ip for e in relevant}),
                            Event.event_type.in_(rule.params.get("event_types", [])),
                            Event.ts >= utcnow() - window,
                        )
                        .group_by(Event.src_ip)
                    )
                )
                .tuples()
                .all()
            )
            for ip, n in counts.items():
                if n >= int(rule.params.get("count", 10)):
                    ip_events = [e for e in relevant if e.src_ip == ip]
                    for e in ip_events:
                        if rule.tag not in (e.tags or []):
                            e.tags = [*(e.tags or []), rule.tag]
                    hits[(rule.key, ip)] = Hit(
                        rule, ip, ip_events[0].sensor_id, ip_events, {"count": int(n)}
                    )

        await _classify_attackers(session, org_id, org_events)
        for hit in hits.values():
            alert = await _raise(session, org_id, hit)
            if alert is not None:
                created.append(alert)

    await session.flush()
    if created:
        # Publish/notify only after the pipeline commits, so consumers can read the alert.
        feed = [(a.org_id, alert_to_feed(a), a.id) for a in created]

        async def after_commit() -> None:
            await announce(redis, feed)

        session.info.setdefault("after_commit", []).append(after_commit)
    return created


async def _classify_attackers(
    session: AsyncSession, org_id: uuid.UUID, events: list[Event]
) -> None:
    classes: dict[str, set[str]] = defaultdict(set)
    for e in events:
        for t in e.tags or []:
            if t in TAG_TO_CLASS:
                classes[e.src_ip].add(TAG_TO_CLASS[t])
    if not classes:
        return
    attackers = (
        await session.execute(
            select(Attacker).where(Attacker.org_id == org_id, Attacker.ip.in_(list(classes)))
        )
    ).scalars()
    for a in attackers:
        merged = sorted(set(a.classifications or []) | classes[a.ip])
        if merged != a.classifications:
            a.classifications = merged


async def _raise(session: AsyncSession, org_id: uuid.UUID, hit: Hit) -> Alert | None:
    """Create an alert, or fold the hit into an open one with the same dedup key."""
    rule = hit.rule
    dedup = f"{rule.key}:{hit.src_ip}"
    window = timedelta(minutes=int(rule.params.get("window_minutes", 60)))
    now = utcnow()
    existing = (
        await session.execute(
            select(Alert)
            .where(
                Alert.org_id == org_id,
                Alert.dedup_key == dedup,
                Alert.status != "resolved",
                Alert.last_seen_at >= now - window,
            )
            .order_by(Alert.last_seen_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    ids = [e.id for e in hit.events]
    if existing is not None:
        existing.count += len(ids)
        existing.last_seen_at = now
        existing.event_ids = (list(existing.event_ids or []) + ids)[-50:]
        if hit.extra:
            existing.details = {**existing.details, **hit.extra}
        return None
    alert = Alert(
        id=uuid.uuid4(),
        org_id=org_id,
        rule_id=rule.id,
        rule_key=rule.key,
        title=_title(rule, hit)[:300],
        severity=rule.severity,
        status="open",
        src_ip=hit.src_ip,
        sensor_id=hit.sensor_id,
        dedup_key=dedup,
        count=len(ids),
        event_ids=ids[-50:],
        details={"tag": rule.tag, **hit.extra},
        created_at=now,
        last_seen_at=now,
    )
    session.add(alert)
    return alert


def alert_to_feed(a: Alert) -> dict[str, Any]:
    return {
        "kind": "alert",
        "id": str(a.id),
        "title": a.title,
        "severity": a.severity,
        "rule": a.rule_key,
        "src_ip": a.src_ip,
        "created_at": a.created_at.isoformat(),
    }


async def detection_hook(session: AsyncSession, redis: Redis, events: list[Event]) -> None:
    await detect(session, redis, events)
