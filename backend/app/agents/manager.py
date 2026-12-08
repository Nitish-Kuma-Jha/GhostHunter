"""Starts/stops the agent threads and registers CDC listeners."""

import threading

from . import backend_agent, control, db_agent, pipeline, unified_agent

_stop = threading.Event()
_threads: list[threading.Thread] = []


def start() -> None:
    _stop.clear()
    control.load()
    db_agent.reset()
    db_agent.register_listeners()
    pipeline.start()
    backend_agent.startup()
    db_agent.initialize()
    unified_agent.correlate()
    _threads[:] = [
        threading.Thread(target=f, args=(_stop,), name=n, daemon=True)
        for n, f in (("db-agent", db_agent.loop), ("backend-agent", backend_agent.loop), ("unified-agent", unified_agent.loop))
    ]
    for t in _threads:
        t.start()


def stop() -> None:
    backend_agent.shutdown()
    _stop.set()
    for t in _threads:
        t.join(timeout=3)
    _threads.clear()
    pipeline.stop()
