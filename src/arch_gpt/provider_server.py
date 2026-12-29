"""One app-owned listener. Shutdown drains transport only, never native work."""
import asyncio
import os
import uvicorn
from arch_gpt.chatgpt_carrier import CONFIG_ENV
from arch_gpt.connection_observation import BackgroundObservation, observation_paths
from arch_gpt.connection_process import BRIDGE_UNAVAILABLE


async def serve_provider(runtime, tls):
    listener = runtime.config['connection']['listen']
    config = uvicorn.Config(runtime.application, host=listener['host'], port=listener['port'],
        workers=1, loop='asyncio', http='h11', lifespan='off', access_log=False,
        log_level='error', proxy_headers=False, server_header=False, date_header=False,
        timeout_keep_alive=5, limit_concurrency=128,
        timeout_graceful_shutdown=runtime.projection['instance']['lifecycle']['drain_timeout_ms']/1000,
        **tls)
    server = uvicorn.Server(config)
    observation = BackgroundObservation(observation_paths(runtime.config,
        os.environ.get(CONFIG_ENV), runtime.projection, runtime.deployment))
    serving = pidfd = None
    loop = asyncio.get_running_loop()
    lost = loop.create_future()
    def unavailable():
        loop.remove_reader(pidfd)
        if not server.should_exit and not lost.done():
            runtime.admitted = False
            runtime.closed = True
            server.should_exit = True
            lost.set_result(None)
    try:
        # Watch the exact child, including while the HTTP endpoint is idle.
        # Only the outer guardian can prove that the whole generation drained.
        pidfd = os.pidfd_open(runtime.bridge.process.pid)
        loop.add_reader(pidfd, unavailable)
        # Watches precede the initial full authenticated configuration/adoption.
        # A concurrent commit survives as dirty work after this fresh read.
        observation.begin()
        await runtime.lock.run(4, runtime.refresh)
        observation.complete(runtime._validated_observation, failed=runtime.last_error == 'native_unavailable')
        if runtime.last_error in {'connection_disabled', 'config_connection_denied', 'authentication'}:
            return 1
        if lost.done() or runtime.bridge.process.poll() is not None:
            return BRIDGE_UNAVAILABLE
        serving = asyncio.create_task(server.serve())
        while not serving.done():
            if not await observation.wait(serving, lost):
                break
            observation.begin()
            await runtime.lock.run(4, runtime.refresh_background_continuity)
            observation.complete(runtime.observation.row, failed=runtime.last_error == 'native_unavailable')
            if runtime.last_error in {'connection_disabled', 'config_connection_denied', 'authentication'}:
                server.should_exit = True
            # Failure is per-instance. Hints never enable a weaker route or
            # renew a session; foreground requests retain full fresh admission.
        await serving
        if lost.done():
            return BRIDGE_UNAVAILABLE
        return 0 if server.started else 1
    finally:
        if pidfd is not None:
            loop.remove_reader(pidfd)
            os.close(pidfd)
        observation.close()
        server.should_exit = True
        if serving is not None:
            await serving
