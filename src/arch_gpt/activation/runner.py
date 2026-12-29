"""Single-worker loopback ASGI runner for the P1-06A Primary canary."""
from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from .app import build_runtime


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args(argv)
    runtime = build_runtime(args.root)
    config = uvicorn.Config(
        runtime.application,
        host=runtime.profile.backend_bind,
        port=runtime.profile.service_port,
        workers=1,
        loop="asyncio",
        http="h11",
        lifespan="off",
        access_log=False,
        log_level="info",
        proxy_headers=False,
        server_header=False,
        date_header=False,
        timeout_keep_alive=5,
        limit_concurrency=128,
    )
    server = uvicorn.Server(config)
    try:
        result = server.run()
        return 0 if result is None and server.started else 1
    finally:
        runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
