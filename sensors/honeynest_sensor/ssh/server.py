"""Low-interaction SSH honeypot built on asyncssh.

Logs client banners, every password / public-key attempt, and every command typed in the fake
shell (or sent as an exec request). Nothing is ever executed on the host.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from typing import Any

import asyncssh

from honeynest_sensor.config import SensorConfig
from honeynest_sensor.reporter import Reporter, make_event
from honeynest_sensor.ssh.shell import FakeShell, extract_urls

log = logging.getLogger("honeynest.ssh")

SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
SESSION_TIMEOUT = 600
MAX_COMMANDS = 200
MAX_AUTH_ATTEMPTS = 6

DEFAULT_ACCEPT = {
    ("root", "123456"),
    ("root", "password"),
    ("root", "root"),
    ("root", "admin"),
    ("root", "toor"),
    ("root", "12345678"),
    ("admin", "admin"),
    ("admin", "password"),
    ("ubuntu", "ubuntu"),
    ("pi", "raspberry"),
    ("user", "user"),
    ("test", "test"),
    ("oracle", "oracle"),
    ("support", "support"),
}

MOTD = (
    "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n\r\n"
    "Last login: Tue Apr 30 09:14:52 2024 from 10.0.12.1\r\n"
)


def accepted_credentials() -> set[tuple[str, str]]:
    extra = os.environ.get("HN_SSH_ACCEPT", "")
    creds = set(DEFAULT_ACCEPT)
    for pair in extra.split(","):
        if ":" in pair:
            u, p = pair.split(":", 1)
            creds.add((u.strip(), p.strip()))
    return creds


class HoneypotSSHServer(asyncssh.SSHServer):
    def __init__(self, reporter: Reporter, config: SensorConfig, accept: set[tuple[str, str]]):
        self.reporter = reporter
        self.config = config
        self.accept = accept
        self.session_id = secrets.token_hex(8)
        self.src_ip = "0.0.0.0"
        self.src_port: int | None = None
        self.started = time.monotonic()
        self.auth_attempts = 0
        self.username: str | None = None
        self.commands = 0
        self.conn: asyncssh.SSHServerConnection | None = None

    def _emit(self, event_type: str, **fields: Any) -> None:
        self.reporter.emit(
            make_event(
                event_type,
                self.src_ip,
                src_port=self.src_port,
                dst_port=self.config.public_ports.get("ssh"),
                session_id=self.session_id,
                **fields,
            )
        )

    # ------------------------------------------------------------------ connection
    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("0.0.0.0", None)
        self.src_ip, self.src_port = str(peer[0]), peer[1]
        self._emit("conn.open", data={"protocol": "ssh"})

    def connection_lost(self, exc: Exception | None) -> None:
        self._emit(
            "ssh.session_end",
            username=self.username,
            data={
                "duration_s": round(time.monotonic() - self.started, 2),
                "commands": self.commands,
                "client_version": self._client_version(),
            },
        )

    def _client_version(self) -> str | None:
        if self.conn is None:
            return None
        v = self.conn.get_extra_info("client_version")
        return str(v)[:200] if v else None

    # ------------------------------------------------------------------ auth
    def begin_auth(self, username: str) -> bool:
        cv = self._client_version()
        if cv and self.auth_attempts == 0:
            self._emit("ssh.client_version", data={"client_version": cv})
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.auth_attempts += 1
        ok = (username, password) in self.accept and self.auth_attempts <= MAX_AUTH_ATTEMPTS
        self._emit(
            "ssh.login_success" if ok else "ssh.login_failed",
            username=username,
            password=password,
            data={"method": "password"},
        )
        if ok:
            self.username = username
        elif self.auth_attempts >= MAX_AUTH_ATTEMPTS and self.conn is not None:
            self.conn.close()
        return ok

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.auth_attempts += 1
        self._emit(
            "ssh.login_failed",
            username=username,
            data={
                "method": "publickey",
                "key_type": key.get_algorithm(),
                "fingerprint": key.get_fingerprint("sha256"),
            },
        )
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    # ------------------------------------------------------------------ session
    async def handle_process(self, process: asyncssh.SSHServerProcess[str]) -> None:
        shell = FakeShell(hostname=self.config.hostname, username=self.username or "root")
        self._emit(
            "ssh.session_start",
            username=self.username,
            data={"exec": process.command is not None, "term": process.get_terminal_type()},
        )
        try:
            if process.command is not None:
                self._record(process.command, shell)
                process.stdout.write(shell.handle(process.command).replace("\n", "\r\n"))
                process.exit(0)
                return
            process.stdout.write(MOTD + shell.prompt)
            deadline = time.monotonic() + SESSION_TIMEOUT
            while not shell.exited and self.commands < MAX_COMMANDS:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    line = await asyncio.wait_for(process.stdin.readline(), timeout=remaining)
                except (
                    asyncssh.BreakReceived,
                    asyncssh.SignalReceived,
                    asyncssh.TerminalSizeChanged,
                ):
                    continue
                if not line:  # EOF
                    break
                line = line.rstrip("\r\n")
                self._record(line, shell)
                out = shell.handle(line)
                process.stdout.write(out.replace("\n", "\r\n"))
                if not shell.exited:
                    process.stdout.write(shell.prompt)
        except (TimeoutError, asyncssh.Error, ConnectionError):
            pass
        finally:
            process.exit(0)

    def _record(self, line: str, shell: FakeShell) -> None:
        if not line.strip():
            return
        self.commands += 1
        urls = extract_urls(line)
        self._emit(
            "ssh.command",
            username=self.username,
            command=line,
            data={"cwd": shell.cwd, **({"urls": urls} if urls else {})},
        )


def _host_keys() -> list[asyncssh.SSHKey]:
    pem = os.environ.get("HN_SSH_HOST_KEY")
    if pem:
        return [asyncssh.import_private_key(pem)]
    # Generated in memory: the container filesystem is read-only. Set HN_SSH_HOST_KEY to keep
    # a stable fingerprint across restarts (a changing key is a honeypot tell).
    return [
        asyncssh.generate_private_key("ssh-ed25519"),
        asyncssh.generate_private_key("ssh-rsa", key_size=2048),
    ]


async def run(config: SensorConfig, reporter: Reporter) -> asyncssh.SSHAcceptor:
    accept = accepted_credentials()

    def factory() -> HoneypotSSHServer:
        return HoneypotSSHServer(reporter, config, accept)

    async def process_factory(process: asyncssh.SSHServerProcess[str]) -> None:
        server = process.get_extra_info("connection").get_owner()
        await server.handle_process(process)

    acceptor = await asyncssh.create_server(
        factory,
        "",
        config.ssh_port,
        server_host_keys=_host_keys(),
        server_version=SERVER_VERSION,
        process_factory=process_factory,
        login_timeout=30,
        keepalive_interval=30,
        keepalive_count_max=3,
        allow_scp=False,
        agent_forwarding=False,
        x11_forwarding=False,
        allow_pty=True,
        line_editor=True,
        encoding="utf-8",
        errors="replace",
    )
    log.info("SSH honeypot listening on :%d", config.ssh_port)
    return acceptor
