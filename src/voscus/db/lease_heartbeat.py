"""Background lease renewal for synchronous, potentially long connector calls."""

from __future__ import annotations

import sqlite3
import threading
from typing import Callable

from voscus.db.store import connect_db

ConnectionFactory = Callable[[], sqlite3.Connection]
Heartbeat = Callable[[sqlite3.Connection], None]


def connection_factory_for(conn: sqlite3.Connection) -> ConnectionFactory | None:
    """Return a thread-safe factory for a file database; never clone ``:memory:``."""
    rows = conn.execute("PRAGMA database_list").fetchall()
    path = next((str(row[2]) for row in rows if row[1] == "main"), "")
    if not path or path == ":memory:":
        return None
    return lambda: connect_db(path)


class LeaseHeartbeat:
    """Run one renewal callback periodically on a thread-owned connection."""

    def __init__(
        self, connection_factory: ConnectionFactory, heartbeat: Heartbeat, *,
        interval_seconds: float,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("heartbeat interval must be positive")
        self._connection_factory = connection_factory
        self._heartbeat = heartbeat
        self._interval = interval_seconds
        self._stop = threading.Event()
        self._failure: BaseException | None = None
        self._thread = threading.Thread(
            target=self._run, name="voscus-lease-heartbeat", daemon=True,
        )

    @property
    def failure(self) -> BaseException | None:
        """The first renewal failure, if ownership or persistence was lost."""
        return self._failure

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """Stop and join before the caller attempts a terminal transition."""
        self._stop.set()
        self._thread.join()

    def _run(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            conn = self._connection_factory()
            while not self._stop.wait(self._interval):
                self._heartbeat(conn)
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            # Preserve the exact fencing/storage cause, including thread interruption.
            self._failure = exc
            self._stop.set()
        finally:
            if conn is not None:
                conn.close()
