"""워커 생존 신호 주기."""

import os
import time
from unittest.mock import patch

import psycopg

from modules.worker import heartbeat


def test_tick_records_once_per_interval() -> None:
    calls: list[str] = []
    fake = object.__new__(psycopg.Connection)
    with (
        patch.object(
            heartbeat, "beat", lambda conn, identity, version=None: calls.append(identity)
        ),
        patch.object(time, "monotonic", side_effect=[100.0, 130.0, 161.0]),
        patch.dict(os.environ, {"FLY_MACHINE_ID": "m-1"}),
    ):
        beat = heartbeat.Heartbeat(fake, interval=60)
        assert [beat.tick(), beat.tick(), beat.tick()] == [True, False, True]
    assert calls == ["m-1", "m-1"]
