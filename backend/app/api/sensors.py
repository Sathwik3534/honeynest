"""Sensor management: CRUD, key rotation, deploy one-liners."""

from __future__ import annotations

import shlex
import uuid
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import AdminDep, AuthDep, SessionDep
from app.models import Sensor, SensorType, utcnow
from app.plans import sensor_limit
from app.schemas import SensorCreateIn, SensorCredentialsOut, SensorOut, SensorUpdateIn
from app.security import new_sensor_credentials
from app.tenancy import audit, get_owned_or_404, scoped

router = APIRouter(prefix="/sensors", tags=["sensors"])

# host port -> container port. Container ports are unprivileged; the sensor runs as uid 10001.
SENSOR_PORTS: dict[SensorType, list[tuple[int, int]]] = {
    SensorType.ssh: [(22, 2222)],
    SensorType.http: [(80, 8080)],
    SensorType.ics: [(102, 10102), (502, 5020)],
}


def sensor_status(sensor: Sensor) -> str:
    if sensor.last_seen_at is None:
        return "never_seen"
    age = utcnow() - sensor.last_seen_at
    return (
        "online"
        if age < timedelta(seconds=get_settings().sensor_offline_after_seconds)
        else "offline"
    )


def to_out(sensor: Sensor) -> SensorOut:
    return SensorOut(
        id=sensor.id,
        name=sensor.name,
        type=sensor.type,
        key_id=sensor.key_id,
        status=sensor_status(sensor),
        last_seen_at=sensor.last_seen_at,
        last_ip=sensor.last_ip,
        sensor_version=sensor.sensor_version,
        event_count=sensor.event_count,
        created_at=sensor.created_at,
    )


def deploy_commands(sensor: Sensor, api_key: str) -> tuple[str, str]:
    """Hardened `docker run` one-liner + equivalent compose snippet.

    Sandboxing: non-root user, read-only rootfs, all capabilities dropped, no-new-privileges,
    pid/memory/cpu limits. Egress filtering is a host concern (see docs/DEPLOY.md).
    """
    s = get_settings()
    container = f"honeynest-{sensor.type.value}-{str(sensor.id)[:8]}"
    ports = SENSOR_PORTS[sensor.type]
    args = [
        "docker",
        "run",
        "-d",
        "--name",
        container,
        "--restart",
        "unless-stopped",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108  # nosec B108 - container tmpfs
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--user",
        "10001:10001",
        "--pids-limit",
        "128",
        "--memory",
        "256m",
        "--cpus",
        "0.5",
        "--log-opt",
        "max-size=10m",
    ]
    for host, cont in ports:
        args += ["-p", f"{host}:{cont}"]
    args += [
        "-e",
        f"HN_API_URL={s.public_api_url}",
        "-e",
        f"HN_SENSOR_KEY={api_key}",
        s.sensor_image,
        sensor.type.value,
    ]
    docker = " ".join(shlex.quote(a) for a in args)

    port_lines = "\n".join(f'      - "{h}:{c}"' for h, c in ports)
    hardening = """    user: "10001:10001"
    read_only: true
    tmpfs: ["/tmp:rw,noexec,nosuid,size=16m"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 128
    mem_limit: 256m
    cpus: 0.5"""
    # A dedicated bridge with a fixed subnet so the host firewall can pin its egress to the API
    # (docs/DEPLOY.md, "Lock down sensor egress"). Docker "internal" networks would block egress
    # by themselves but also make published ports unreachable, which a honeypot can't afford.
    compose = f"""services:
  {container}:
    image: {s.sensor_image}
    command: ["{sensor.type.value}"]
    restart: unless-stopped
{hardening}
    ports:
{port_lines}
    environment:
      HN_API_URL: "{s.public_api_url}"
      HN_SENSOR_KEY: "{api_key}"
    networks: [honeypot]

networks:
  honeypot:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: hn-sensor0
    ipam:
      config:
        - subnet: 172.31.250.0/24
"""
    return docker, compose


def _credentials(sensor: Sensor, api_key: str) -> SensorCredentialsOut:
    docker, compose = deploy_commands(sensor, api_key)
    return SensorCredentialsOut(
        sensor=to_out(sensor), api_key=api_key, docker_command=docker, compose_snippet=compose
    )


@router.get("", response_model=list[SensorOut])
async def list_sensors(ctx: AuthDep, session: SessionDep) -> list[SensorOut]:
    rows = (await session.execute(scoped(Sensor, ctx).order_by(Sensor.created_at))).scalars()
    return [to_out(s) for s in rows]


@router.post("", response_model=SensorCredentialsOut, status_code=status.HTTP_201_CREATED)
async def create_sensor(
    body: SensorCreateIn, ctx: AdminDep, session: SessionDep, request: Request
) -> SensorCredentialsOut:
    count = (
        await session.execute(
            select(func.count()).select_from(Sensor).where(Sensor.org_id == ctx.org_id)
        )
    ).scalar_one()
    limit = sensor_limit(ctx.org.plan)
    if count >= limit:
        raise HTTPException(
            status.HTTP_402_PAYMENT_REQUIRED,
            f"Plan '{ctx.org.plan}' allows {limit} sensors. Upgrade to add more.",
        )
    key_id, api_key = new_sensor_credentials()
    sensor = Sensor(org_id=ctx.org_id, name=body.name, type=body.type, key_id=key_id)
    session.add(sensor)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A sensor with that name exists") from None
    audit(
        session,
        ctx,
        "sensor.create",
        target_type="sensor",
        target_id=sensor.id,
        details={"name": sensor.name, "type": sensor.type.value},
        request=request,
    )
    await session.commit()
    return _credentials(sensor, api_key)


@router.get("/{sensor_id}", response_model=SensorOut)
async def get_sensor(sensor_id: uuid.UUID, ctx: AuthDep, session: SessionDep) -> SensorOut:
    return to_out(await get_owned_or_404(session, Sensor, sensor_id, ctx))


@router.patch("/{sensor_id}", response_model=SensorOut)
async def update_sensor(
    sensor_id: uuid.UUID,
    body: SensorUpdateIn,
    ctx: AdminDep,
    session: SessionDep,
    request: Request,
) -> SensorOut:
    sensor = await get_owned_or_404(session, Sensor, sensor_id, ctx)
    old = sensor.name
    sensor.name = body.name
    audit(
        session,
        ctx,
        "sensor.rename",
        target_type="sensor",
        target_id=sensor.id,
        details={"from": old, "to": body.name},
        request=request,
    )
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A sensor with that name exists") from None
    return to_out(sensor)


@router.post("/{sensor_id}/rotate-key", response_model=SensorCredentialsOut)
async def rotate_key(
    sensor_id: uuid.UUID, ctx: AdminDep, session: SessionDep, request: Request
) -> SensorCredentialsOut:
    sensor = await get_owned_or_404(session, Sensor, sensor_id, ctx)
    key_id, api_key = new_sensor_credentials()
    old_key_id = sensor.key_id
    sensor.key_id = key_id  # old key stops working immediately
    sensor.key_rotated_at = utcnow()
    audit(
        session,
        ctx,
        "sensor.rotate_key",
        target_type="sensor",
        target_id=sensor.id,
        details={"old_key_id": old_key_id, "new_key_id": key_id},
        request=request,
    )
    await session.commit()
    return _credentials(sensor, api_key)


@router.delete("/{sensor_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_sensor(
    sensor_id: uuid.UUID, ctx: AdminDep, session: SessionDep, request: Request
) -> Response:
    sensor = await get_owned_or_404(session, Sensor, sensor_id, ctx)
    audit(
        session,
        ctx,
        "sensor.delete",
        target_type="sensor",
        target_id=sensor.id,
        details={"name": sensor.name},
        request=request,
    )
    await session.delete(sensor)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
