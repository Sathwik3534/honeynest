"""Entry point: ``honeynest-sensor <ssh|http|ics>``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
import sys

from honeynest_sensor import __version__
from honeynest_sensor.config import ConfigError, SensorConfig
from honeynest_sensor.reporter import Reporter

SENSOR_TYPES = ("ssh", "http", "ics")
log = logging.getLogger("honeynest")


async def _serve(kind: str, config: SensorConfig) -> None:
    reporter = Reporter(config)
    await reporter.start()
    closers: list[object] = []
    if kind == "ssh":
        from honeynest_sensor.ssh import server as ssh_server

        closers.append(await ssh_server.run(config, reporter))
    elif kind == "http":
        from honeynest_sensor.http import server as http_server

        closers.append(await http_server.run(config, reporter))
    else:
        from honeynest_sensor.ics import server as ics_server

        closers.extend(await ics_server.run(config, reporter))

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):  # Windows dev
            loop.add_signal_handler(sig, stop.set)
    log.info("honeynest-sensor %s (%s) running; reporting to %s", __version__, kind, config.api_url)
    try:
        await stop.wait()
    finally:
        for c in closers:
            close = getattr(c, "close", None) or getattr(c, "cleanup", None)
            if close:
                res = close()
                if asyncio.iscoroutine(res):
                    await res
        await reporter.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeynest-sensor")
    parser.add_argument("type", choices=SENSOR_TYPES)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stdout,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    try:
        config = SensorConfig.from_env()
    except ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_serve(args.type, config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
