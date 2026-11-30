"""워커 생존 신호. DB 예약 작업이 이 기록으로 워커 중단을 감지해 알림을 보낸다."""

import os
import socket
import time

import psycopg

INTERVAL_SECONDS = 60


def worker_id() -> str:
    """Fly 머신 ID(있으면) 또는 호스트 이름. 여러 대로 늘려도 각각 기록된다."""
    return os.environ.get("FLY_MACHINE_ID") or socket.gethostname()


def beat(conn: psycopg.Connection, identity: str, version: str | None = None) -> None:
    conn.execute(
        "insert into private.worker_heartbeats (worker_id, last_seen, version) "
        "values (%s, now(), %s) "
        "on conflict (worker_id) do update set last_seen = excluded.last_seen, "
        "version = excluded.version",
        (identity, version),
    )


class Heartbeat:
    """주기마다 한 번만 기록한다(대기열 반복마다 DB 를 두드리지 않도록)."""

    def __init__(self, conn: psycopg.Connection, interval: float = INTERVAL_SECONDS) -> None:
        self._conn = conn
        self._interval = interval
        self._identity = worker_id()
        self._version = os.environ.get("FLY_IMAGE_REF")
        self._last = float("-inf")

    def tick(self) -> bool:
        now = time.monotonic()
        if now - self._last < self._interval:
            return False
        beat(self._conn, self._identity, self._version)
        self._last = now
        return True
