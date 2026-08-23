"""Message bus.

Default is an in-process asyncio bus so the whole mesh runs on one host with no
broker. Redis Streams is used instead when ``NETRA_BUS=redis`` and the ``redis``
package is installed -- the interface is identical either way.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, AsyncIterator, Callable, Optional

log = logging.getLogger("netra.bus")


class Topics:
    ENDPOINT_REPORT = "endpoint.report"
    FLOW = "tap.flow"
    CORRELATED = "correlation.identity"
    SCORED = "anomaly.scored"
    TRIAGE_REQUEST = "triage.request"
    TRIAGE_VERDICT = "triage.verdict"
    RESPONSE_REQUEST = "response.request"
    RESPONSE_RESULT = "response.result"
    TAMPER = "tamper.signal"
    INCIDENT_UPDATE = "incident.update"


class MessageBus:
    """In-process pub/sub. One unbounded queue per subscriber."""

    def __init__(self) -> None:
        self._subs: dict[str, list[asyncio.Queue]] = {}
        self._taps: list[Callable[[str, dict], None]] = []
        self.published = 0

    def subscribe(self, topic: str, maxsize: int = 0) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=maxsize)
        self._subs.setdefault(topic, []).append(q)
        return q

    def unsubscribe(self, topic: str, q: asyncio.Queue) -> None:
        if topic in self._subs and q in self._subs[topic]:
            self._subs[topic].remove(q)

    def tap(self, fn: Callable[[str, dict], None]) -> None:
        """Register an observer that sees every message (used by the dashboard)."""
        self._taps.append(fn)

    async def publish(self, topic: str, message: dict[str, Any]) -> None:
        self.published += 1
        for fn in self._taps:
            try:
                fn(topic, message)
            except Exception:  # a broken observer must never stall the bus
                log.exception("bus tap failed for %s", topic)
        for q in list(self._subs.get(topic, [])):
            await q.put(message)

    async def stream(self, topic: str) -> AsyncIterator[dict[str, Any]]:
        q = self.subscribe(topic)
        try:
            while True:
                yield await q.get()
        finally:
            self.unsubscribe(topic, q)


class RedisBus(MessageBus):
    """Redis Streams bus. Same interface; used when NETRA_BUS=redis."""

    def __init__(self, url: str) -> None:
        super().__init__()
        import redis.asyncio as redis  # imported lazily: optional dependency

        self._redis = redis.from_url(url, decode_responses=True)
        self._tasks: list[asyncio.Task] = []

    async def publish(self, topic: str, message: dict[str, Any]) -> None:
        await self._redis.xadd(topic, {"payload": json.dumps(message, default=str)})
        await super().publish(topic, message)

    def subscribe(self, topic: str, maxsize: int = 0) -> asyncio.Queue:
        q = super().subscribe(topic, maxsize)
        self._tasks.append(asyncio.create_task(self._pump(topic, q)))
        return q

    async def _pump(self, topic: str, q: asyncio.Queue) -> None:
        last = "$"
        while True:
            try:
                resp = await self._redis.xread({topic: last}, count=64, block=1000)
            except Exception:
                log.exception("redis xread failed on %s", topic)
                await asyncio.sleep(1)
                continue
            for _stream, entries in resp or []:
                for entry_id, fields in entries:
                    last = entry_id
                    await q.put(json.loads(fields["payload"]))

    async def close(self) -> None:
        for t in self._tasks:
            t.cancel()
        await self._redis.aclose()


def build_bus(kind: str = "memory", url: Optional[str] = None) -> MessageBus:
    if kind == "redis":
        try:
            return RedisBus(url or "redis://localhost:6379")
        except Exception:
            log.warning("redis bus unavailable, falling back to in-process bus")
    return MessageBus()
