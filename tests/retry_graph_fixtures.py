"""Synthetic retry graphs for exercising ``scripts/retry_call_graph.py``.

Every case is a complete, minimal retry loop written as source text and compiled
into a temporary module at test time. Keeping them here rather than as committed
stub packages means the repository never carries a module that dispatches from a
retry graph — the thing the verifier exists to prevent — while still driving the
real verifier over real ASTs and the real canonical sink table.

Each source must contain a discoverable loop: the busy markers, an
``except sqlite3.OperationalError``, and a ``with owned_transaction(conn)`` whose
body makes exactly one call. ``ACCEPTED``/``REJECTED`` say what the verifier must
conclude, and every rejection names the substring its message must contain, so a
case cannot pass by failing for the wrong reason.
"""

from __future__ import annotations

_PRELUDE = '''\
import sqlite3

from voscus.db.txn import owned_transaction, unit_of_work
'''

_LOOP = '''\

def loop(conn: sqlite3.Connection, request) -> object:
    if type(conn) is not sqlite3.Connection:
        raise TypeError("not a connection")
    for _attempt in range(2):
        try:
            with owned_transaction(conn):
                result = attempt(conn, request)
        except sqlite3.OperationalError as exc:
            if "database is locked" not in str(exc):
                raise
            if "database table is locked" in str(exc):
                raise
        else:
            return result
    raise RuntimeError("exhausted")
'''


def _case(body: str) -> str:
    return _PRELUDE + body + _LOOP


# --------------------------------------------------------------------------
# Accepted
# --------------------------------------------------------------------------

ACCEPTED: dict[str, str] = {
    "safe_db_helper": _case('''
def _write(conn: sqlite3.Connection, request) -> object:
    return conn.execute("INSERT INTO t VALUES (?)", (request,)).fetchone()


def attempt(conn: sqlite3.Connection, request) -> object:
    return _write(conn, request)
'''),
    "recursive_safe_helpers": _case('''
def _descend(conn: sqlite3.Connection, depth: int) -> object:
    if depth <= 0:
        return conn.execute("SELECT 1").fetchone()
    return _descend(conn, depth - 1)


def attempt(conn: sqlite3.Connection, request) -> object:
    return _descend(conn, 3)
'''),
    "transaction_helper_then_persistence": _case('''
from voscus.db.store import append_audit_event


def attempt(conn: sqlite3.Connection, request) -> object:
    with unit_of_work(conn):
        return append_audit_event(
            conn, event_type="execution_recorded", actor_type="system",
            actor_id="fixture",
        )
'''),
    "audit_hashing_is_database_local": _case('''
from voscus.db.audit_hash import compute_entry_hash


def attempt(conn: sqlite3.Connection, request) -> object:
    row = conn.execute("SELECT * FROM audit_log LIMIT 1").fetchone()
    return compute_entry_hash(row, None)
'''),
    "real_connection_execute_resolves": _case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    cursor = conn.execute("SELECT 1")
    return cursor.fetchall()
'''),
    "constructor_and_stored_attribute_resolve": _case('''
from voscus.db.execution_service import ExecutionService


def attempt(conn: sqlite3.Connection, request) -> object:
    service = ExecutionService(conn)
    return service.get_execution(request)
'''),
    "unit_of_work_on_the_proven_connection": _case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    with unit_of_work(conn):
        return conn.execute("UPDATE t SET a = 1").fetchone()
'''),
}


# --------------------------------------------------------------------------
# Rejected — each maps to the substring its failure must contain
# --------------------------------------------------------------------------

REJECTED: dict[str, tuple[str, str]] = {
    "wrapper_to_http": (_case('''
from voscus.transport.httpx_transport import HttpxTransport


def _wrapper(transport: HttpxTransport, request) -> object:
    return transport.send(request)


def attempt(conn: sqlite3.Connection, request) -> object:
    return _wrapper(request, request)
'''), "FORBIDDEN external side effect"),

    "imported_alias_to_git_executor": (_case('''
from voscus.guarded_git.executor import GitExecutor as _Runner


def attempt(conn: sqlite3.Connection, request) -> object:
    runner = _Runner(request, request, request)
    return runner.execute(request, request, actor=request, conn=conn)
'''), "FORBIDDEN external side effect"),

    "method_to_filesystem_mutation": (_case('''
from voscus.guarded_files.executor import FilesystemExecutor


def attempt(conn: sqlite3.Connection, request) -> object:
    executor = FilesystemExecutor(request, request, request)
    return executor.execute(request, request, conn=conn)
'''), "FORBIDDEN external side effect"),

    "callback_parameter": (_case('''
def _apply(conn: sqlite3.Connection, hook) -> object:
    return hook(conn)


def attempt(conn: sqlite3.Connection, request) -> object:
    return _apply(conn, request)
'''), "call on parameter"),

    "getattr_dynamic_dispatch": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    method = getattr(request, "execute")
    return method(conn)
'''), "reflective call"),

    "recursive_path_reaching_a_sink": (_case('''
from voscus.guarded_shell.process_control import ProcessController


def _descend(conn: sqlite3.Connection, depth: int, controller: ProcessController):
    if depth <= 0:
        return controller.run(conn)
    return _descend(conn, depth - 1, controller)


def attempt(conn: sqlite3.Connection, request) -> object:
    return _descend(conn, 3, request)
'''), "FORBIDDEN external side effect"),

    "unlisted_module": (_case('''
from voscus.engine.policy_engine import load_policy_file


def attempt(conn: sqlite3.Connection, request) -> object:
    return load_policy_file(request)
'''), "not on the retry-safe allowlist"),

    "function_local_import": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    from voscus.db.store import append_audit_event

    return append_audit_event(
        conn, event_type="execution_recorded", actor_type="system",
        actor_id="fixture",
    )
'''), "function-local import"),

    "unrelated_local_named_conn": (_case('''
class _Fake:
    def execute(self, statement: str) -> object:
        return statement


def attempt(conn: sqlite3.Connection, request) -> object:
    other = _Fake()
    return other.execute("SELECT 1").fetchone()
'''), "unresolved"),

    "reassigned_connection_is_not_proven": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    conn = request
    with unit_of_work(conn):
        return None
'''), "not the proven one"),

    "second_connection_in_unit_of_work": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    other = sqlite3.connect(":memory:")
    with unit_of_work(other):
        return None
'''), "not the proven one"),

    "cast_cannot_manufacture_a_connection": (_case('''
import typing


def attempt(conn: sqlite3.Connection, request) -> object:
    forged = typing.cast(sqlite3.Connection, request)
    with unit_of_work(forged):
        return None
'''), "not the proven one"),

    "attempt_manages_its_own_transaction": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    with owned_transaction(conn):
        return conn.execute("SELECT 1").fetchone()
'''), "must not manage its own transaction"),

    "attempt_commits": (_case('''
def attempt(conn: sqlite3.Connection, request) -> object:
    conn.execute("UPDATE t SET a = 1")
    conn.commit()
    return None
'''), "must not commit or roll back"),

    "loop_support_helper_reaches_a_sink": (_PRELUDE + '''
from voscus.transport.httpx_transport import HttpxTransport


def attempt(conn: sqlite3.Connection, request) -> object:
    return conn.execute("SELECT 1").fetchone()


def _report(transport: HttpxTransport, exc) -> None:
    transport.send(exc)


def loop(conn: sqlite3.Connection, request) -> object:
    if type(conn) is not sqlite3.Connection:
        raise TypeError("not a connection")
    for _attempt in range(2):
        try:
            with owned_transaction(conn):
                result = attempt(conn, request)
        except sqlite3.OperationalError as exc:
            if "database is locked" not in str(exc):
                raise
            if "database table is locked" in str(exc):
                raise
            _report(request, exc)
        else:
            return result
    raise RuntimeError("exhausted")
''', "FORBIDDEN external side effect"),
}
