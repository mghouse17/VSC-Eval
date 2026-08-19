"""Prove, transitively and fail-closed, that busy retry can only touch the database.

Audit Gate 2.6. Retrying a contended SQLite write is sound only when the retried
work is short, database-only and idempotent. That used to be asserted by a
docstring plus a shallow check which inspected one function body, matched
dispatch by *verb name*, and could be bypassed by passing the callable as a
keyword argument. This module replaces it with a transitive analysis.

What it proves
==============

**Loops cannot hide.** Retry loops are discovered by three independent signals
rather than by importing a registry: the busy-marker string literals, ``except
sqlite3.OperationalError``, and broad handlers nested inside a loop. All three
are confined to the canonical loop module, so a hand-written retry anywhere else
fails the check.

**Two graphs, because two things run repeatedly.** The *operation* graph is
rooted at the loop and covers the loop's own helpers — the busy predicate, the
backoff and the sleep all run on every retry, so a sink in one of them would be
exactly as repeatable as a sink in the transaction. The *attempt* graph is rooted
at the transaction body and additionally forbids transaction management and
connection creation, which is what makes "a committed attempt is never replayed"
a structural property instead of a test convention.

**Receivers are resolved, never guessed.** The previous check accepted any call
whose receiver was *spelled* ``conn``. Here the connection is proven once by an
exact runtime type guard and propagated by argument position — into callees, into
constructors, and into the attributes those constructors assign. An annotation is
never taken as proof, and anything unresolved is rejected.

Run standalone: ``python scripts/retry_call_graph.py``
"""

from __future__ import annotations

import argparse
import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOTS = ("src", "scripts")
LOOP_MODULE = "voscus.retry_safe._loop"

BUSY_MARKERS = ("database is locked", "database table is locked")

# Modules whose functions a retry graph may traverse. Deliberately per-module,
# never a package prefix: voscus.db.lease_heartbeat spawns threads and
# voscus.db.migration_runner mutates the filesystem, so "all of voscus.db" would
# be false. Every addition here widens the retry blast radius.
RETRY_SAFE_MODULES = frozenset({
    "voscus.retry_safe._loop",
    "voscus.retry_safe.claims",
    "voscus.retry_safe.models",
    "voscus.retry_safe.errors",
    "voscus.approvals.authorization",
    "voscus.db.audit_hash",
    "voscus.db.audit_linkage",
    "voscus.db.domain_store",
    "voscus.db.errors",
    "voscus.db.execution_authorization",
    "voscus.db.execution_service",
    "voscus.db.serialization",
    "voscus.db.store",
    "voscus.db.txn",
    "voscus.domain_model.action",
    "voscus.domain_model.approval",
    "voscus.domain_model.common",
    "voscus.domain_model.decision",
    "voscus.domain_model.enums",
    "voscus.domain_model.execution",
    "voscus.domain_model.execution_transitions",
    "voscus.domain_model.project",
    "voscus.domain_model.relationships",
    "voscus.domain_model.run",
    "voscus.domain_model.session",
})

# Canonical (module, qualname) pairs, so renaming a local or aliasing an import
# cannot evade the check. Verb names are never used.
FORBIDDEN_SINKS = frozenset({
    ("voscus.transport.protocol", "HttpTransport.send"),
    ("voscus.transport.httpx_transport", "HttpxTransport.send"),
    ("voscus.github_gateway.client", "GitHubClient._send"),
    ("voscus.github_gateway.executor", "GitHubExecutor.execute"),
    ("voscus.github_gateway.executor", "_forward"),
    ("voscus.github_gateway.recovery", "GitHubEvidenceVerifier.inspect"),
    ("voscus.github_gateway.service", "GitHubGateway.execute"),
    ("voscus.github_gateway.preflight", "assess"),
    ("voscus.github_gateway.observations", "observe"),
    ("voscus.agent_runtime.connectors", "RuntimeConnector.execute"),
    ("voscus.agent_runtime.runtime", "AgentRuntime.execute"),
    ("voscus.guarded_files.executor", "FilesystemExecutor.execute"),
    ("voscus.guarded_shell.executor", "ShellExecutor.execute"),
    ("voscus.guarded_shell.process_control", "ProcessController.run"),
    ("voscus.guarded_git.executor", "GitExecutor.execute"),
    ("voscus.guarded_git.repository", "make_git_runner"),
    ("voscus.guarded_files.git_inspector", "default_git_runner"),
    ("voscus.db.lease_heartbeat", "LeaseHeartbeat.start"),
    ("voscus.db.migration_runner", "apply_migrations"),
    ("voscus.db.store", "connect_db"),
    ("voscus.db.store", "initialize_db"),
    ("voscus.github_gateway.auth", "GitHubCredential.authorization_header"),
    ("voscus.config", "_secret_from_env"),
    ("voscus.guarded_git.transport_security", "safe_git_environment"),
})

# Non-repository callables permitted in a retry graph. Anything absent is
# unresolved and therefore rejected — which is why subprocess, sockets,
# threading, shutil and every other route to time.sleep need no separate
# blocklist: they simply are not on this list.
SAFE_STDLIB = frozenset({
    "json.dumps", "json.loads",
    "hashlib.sha256", "hashlib.sha1", "hashlib.blake2b",
    "hmac.compare_digest", "hmac.new",
    "uuid.uuid4", "uuid.UUID",
    # The jitter source for the bounded backoff. Pure and side-effect free.
    "random.random",
    "sqlite3.Connection.execute", "sqlite3.Connection.executemany",
    "sqlite3.Connection.cursor",
    "sqlite3.Cursor.fetchone", "sqlite3.Cursor.fetchall",
    "sqlite3.Row.keys",
    "hashlib._Hash.hexdigest", "hashlib._Hash.digest", "hashlib._Hash.update",
    "uuid.UUID.__str__",
    "datetime.datetime.strftime", "datetime.datetime.replace",
    "re.Pattern.match", "re.Pattern.fullmatch", "re.Pattern.search",
    "bytes.decode", "bytes.hex",
    # The transaction-ownership ContextVar in voscus.db.txn.
    "contextvars.ContextVar.get", "contextvars.ContextVar.set",
    "contextvars.ContextVar.reset",
    # Pure text/format helpers used to build SQL fragments and messages.
    "str.join", "str.format", "str.strip", "str.lower", "str.upper",
    "str.startswith", "str.endswith", "str.split", "str.rsplit",
    "str.removeprefix", "str.encode", "str.isdigit", "str.isascii",
    "dict.get", "dict.items", "dict.keys", "dict.values", "dict.update",
    "dict.copy", "dict.pop", "dict.setdefault",
    "list.append", "list.extend", "list.sort",
    "set.add", "set.discard", "set.update",
    "frozenset.union",
    "datetime.datetime.now", "datetime.datetime.isoformat",
    "datetime.datetime.fromisoformat", "datetime.datetime.astimezone",
    "datetime.timedelta.total_seconds",
})

# This module must name the busy markers in order to detect them, and must
# reference the forbidden targets in order to forbid them. Exempting it by
# module name keeps the rules honest without exempting anything else.
_SELF_MODULES = frozenset({"scripts.retry_call_graph"})

# What a standard-library call yields, so a chained expression such as
# ``conn.execute(...).fetchone()`` resolves instead of being rejected as
# unknown. Only these produce a typed result; anything else stays unresolved.
_STDLIB_RETURNS: dict[str, tuple[str, str]] = {
    "sqlite3.Connection.execute": ("sqlite3", "Cursor"),
    "sqlite3.Connection.executemany": ("sqlite3", "Cursor"),
    "sqlite3.Connection.cursor": ("sqlite3", "Cursor"),
    "hashlib.sha256": ("hashlib", "_Hash"),
    "hashlib.sha1": ("hashlib", "_Hash"),
    "hashlib.blake2b": ("hashlib", "_Hash"),
    "hmac.new": ("hashlib", "_Hash"),
    "json.dumps": ("builtins", "str"),
    # Modelled as a mapping: every use in the retry graph indexes or .get()s it.
    "json.loads": ("builtins", "dict"),
    "datetime.datetime.now": ("datetime", "datetime"),
    "datetime.datetime.fromisoformat": ("datetime", "datetime"),
    "datetime.datetime.astimezone": ("datetime", "datetime"),
    "datetime.datetime.replace": ("datetime", "datetime"),
    "uuid.uuid4": ("uuid", "UUID"),
}

_BUILTIN_CONSTRUCTORS = frozenset({
    "str", "list", "dict", "set", "tuple", "frozenset", "int", "float", "bool",
    "bytes", "sorted",
})

# Typing aliases that behave as a builtin container at runtime.
_ANNOTATION_BUILTINS = {"Mapping": "dict", "Sequence": "list", "Iterable": "list"}

# Module-level ``NAME = <stdlib call>`` bindings worth typing.
_MODULE_LEVEL_RETURNS = {"re.compile": ("re", "Pattern")}

# Builtins and pure data shaping. Separate from SAFE_STDLIB purely for reading.
SAFE_BUILTINS = frozenset({
    "abs", "all", "any", "bool", "bytes", "dict", "enumerate", "float",
    "frozenset", "getattr", "hasattr", "int", "isinstance", "issubclass", "iter",
    "len", "list", "max", "min", "next", "range", "repr", "reversed", "round",
    # NOTE: getattr/setattr are deliberately absent — reflection is rejected.
    "set", "sorted", "str", "sum", "tuple", "type", "zip",
    "AssertionError", "KeyError", "LookupError", "NotImplementedError",
    "RuntimeError", "TypeError", "ValueError", "Exception",
})

# Accepted WITHOUT traversing the body, each for a stated reason. Kept to two.
AUDITED_LEAVES = {
    # Its standalone `with conn:` branch is unreachable while the loop owns the
    # connection, but a traversal would still see it and reject under the
    # attempt rules. Accepted only when called with the proven connection.
    ("voscus.db.txn", "unit_of_work"): "defers to the owning transaction",
    # The single permitted route to time.sleep anywhere in the retry path.
    ("voscus.retry_safe._loop", "_sleep"): "the audited bounded backoff",
}

# Broad handlers nested inside a loop, each classified as NOT a retry. A new one
# fails closed until a reviewer classifies it.
NON_RETRY_HANDLERS: dict[tuple[str, int], str] = {
    ("voscus.reconcile", 230): "per-row sweep error collector; moves to the next row",
    ("voscus.reconcile", 283): "per-row evidence error collector; no re-execution",
    ("voscus.reconcile", 323): "per-row execution error collector; no re-execution",
    # The outage probe iterates DISTINCT mutation surfaces, one attempt each,
    # and records the outcome of every one. The loop advances to the next case;
    # it never re-runs the case that just failed. Retries there are pinned off
    # entirely (max_retries=0), which is what makes the surrounding Docker proof
    # attributable per surface.
    ("scripts.control_plane_outage_probe", 224):
        "per-case outage outcome collector; moves to the next surface",
}

# Documents intent and catches removals. Discovery does not depend on it.
RETRY_OPERATIONS = (("voscus.retry_safe._loop", "claim_execution_with_approval"),)

_BROAD_HANDLERS = frozenset({
    "Exception", "BaseException", "Error", "OperationalError", "DatabaseError",
})

# Transaction management, forbidden inside the attempt graph only.
_TXN_FORBIDDEN = frozenset({
    ("voscus.db.txn", "owned_transaction"),
    ("voscus.db.store", "connect_db"),
})
_TXN_FORBIDDEN_METHODS = frozenset({"commit", "rollback"})


class VerificationError(RuntimeError):
    """The retry graph could not be verified."""


@dataclass(frozen=True)
class Ref:
    """A canonical call target: dotted module plus qualified name."""

    module: str
    qualname: str

    def __str__(self) -> str:
        return f"{self.module}.{self.qualname}"


# ---------------------------------------------------------------------------
# Module index
# ---------------------------------------------------------------------------


@dataclass
class Module:
    """One parsed module and the lookup tables the walk needs."""

    dotted: str
    path: Path
    tree: ast.Module
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    import_modules: dict[str, str] = field(default_factory=dict)
    import_symbols: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Module-level `NAME: SomeType = ...`, resolved through the import table.
    # This is how a module-scope ContextVar or similar gets a knowable type
    # without falling back to guessing from its spelling.
    variable_types: dict[str, str] = field(default_factory=dict)


def _dotted(path: Path, root: Path) -> str:
    parts = list(path.relative_to(root).parts)
    if parts[0] == "src":
        parts = parts[1:]
    parts[-1] = parts[-1].removesuffix(".py")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _index_module(path: Path, root: Path) -> Module:
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    module = Module(dotted=_dotted(path, root), path=path, tree=tree)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            module.functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            module.classes[node.name] = node
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    module.functions[f"{node.name}.{item.name}"] = item
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                module.import_modules[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                module.import_symbols[alias.asname or alias.name] = (
                    node.module, alias.name
                )
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            base = _annotation_base(node.annotation)
            if isinstance(base, ast.Name):
                origin = module.import_symbols.get(base.id)
                module.variable_types[node.target.id] = (
                    f"{origin[0]}.{origin[1]}" if origin else base.id
                )
        elif (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            dotted = ast.unparse(node.value.func)
            if dotted in _MODULE_LEVEL_RETURNS:
                owner = _MODULE_LEVEL_RETURNS[dotted]
                module.variable_types[node.targets[0].id] = f"{owner[0]}.{owner[1]}"
    return module


# Wrappers that carry no runtime type of their own; the real type is inside.
_TRANSPARENT_ANNOTATIONS = frozenset({"Final", "ClassVar", "Optional", "Annotated"})


def _annotation_base(annotation: ast.expr) -> ast.expr:
    """Peel wrappers so ``Final[dict[str, Rule]]`` and ``X | None`` resolve."""
    node = annotation
    while True:
        if isinstance(node, ast.Subscript):
            outer = node.value
            if isinstance(outer, ast.Name) and outer.id in _TRANSPARENT_ANNOTATIONS:
                node = node.slice
                if isinstance(node, ast.Tuple) and node.elts:
                    node = node.elts[0]
                continue
            node = outer
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            node = node.left  # `X | None` is X for call purposes
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:  # a string annotation, e.g. "Execution"
                node = ast.parse(node.value, mode="eval").body
                continue
            except SyntaxError:
                return node
        return node


def build_index(
    root: Path = ROOT, roots: Iterable[str] = SOURCE_ROOTS
) -> dict[str, Module]:
    """Parse every module under ``roots`` into a lookup index."""
    index: dict[str, Module] = {}
    for source_root in roots:
        base = root / source_root
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            module = _index_module(path, root)
            index[module.dotted] = module
    return index


# ---------------------------------------------------------------------------
# Loop discovery
# ---------------------------------------------------------------------------


def _handler_types(handler: ast.ExceptHandler) -> list[str]:
    node = handler.type
    if node is None:
        return ["<bare>"]
    items = node.elts if isinstance(node, ast.Tuple) else [node]
    return [ast.unparse(item) for item in items]


def _handlers_in_loops(tree: ast.AST) -> Iterator[ast.ExceptHandler]:
    def walk(node: ast.AST, in_loop: bool) -> Iterator[ast.ExceptHandler]:
        for child in ast.iter_child_nodes(node):
            loop = in_loop or isinstance(node, (ast.For, ast.While, ast.AsyncFor))
            if isinstance(child, ast.ExceptHandler) and loop:
                yield child
            yield from walk(child, loop)

    yield from walk(tree, False)


def find_loop_violations(
    index: dict[str, Module],
    loop_module: str = LOOP_MODULE,
    classified: dict[tuple[str, int], str] | None = None,
    exempt: frozenset[str] = frozenset(),
) -> list[str]:
    """No retry loop may exist outside the canonical module.

    ``exempt`` exists for the adversarial fixtures, which nominate a synthetic
    module as *the* loop; the production loop would otherwise read as a second,
    unreviewed one. Production verification passes an empty set.
    """
    known = NON_RETRY_HANDLERS if classified is None else classified
    offenders: list[str] = []
    for dotted, module in sorted(index.items()):
        if dotted == loop_module or dotted in _SELF_MODULES or dotted in exempt:
            continue
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Constant) and node.value in BUSY_MARKERS:
                offenders.append(
                    f"{dotted}:{node.lineno}: defines the busy marker "
                    f"{node.value!r}; a second busy predicate is an unreviewed "
                    f"retry loop"
                )
            if isinstance(node, ast.ExceptHandler) and any(
                "OperationalError" in item for item in _handler_types(node)
            ):
                offenders.append(
                    f"{dotted}:{node.lineno}: catches sqlite3.OperationalError "
                    f"outside {loop_module}; that is the busy channel"
                )
        for node in _handlers_in_loops(module.tree):
            caught = _handler_types(node)
            if not any(item.rsplit(".", 1)[-1] in _BROAD_HANDLERS for item in caught):
                continue
            if (dotted, node.lineno) in known:
                continue
            offenders.append(
                f"{dotted}:{node.lineno}: broad handler ({', '.join(caught)}) "
                f"inside a loop is unclassified; classify it in "
                f"NON_RETRY_HANDLERS or make it not a retry"
            )
    return offenders


def _callee_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _transaction_attempt(node: ast.AST) -> str | None:
    """The single call inside a ``with owned_transaction(...)`` body."""
    for inner in ast.walk(node):
        if not isinstance(inner, ast.With):
            continue
        if not any(
            isinstance(item.context_expr, ast.Call)
            and _callee_name(item.context_expr) == "owned_transaction"
            for item in inner.items
        ):
            continue
        # Only the BODY: the context expression is `owned_transaction(...)`
        # itself, which is not the attempt.
        calls = [
            child
            for statement in inner.body
            for child in ast.walk(statement)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
        ]
        if len(calls) != 1:
            return None
        return calls[0].func.id  # type: ignore[union-attr]
    return None


def discover_roots(
    index: dict[str, Module], loop_module: str = LOOP_MODULE
) -> list[tuple[Ref, Ref]]:
    """Return (operation root, attempt root) for every retry loop found."""
    module = index.get(loop_module)
    if module is None:
        raise VerificationError(f"canonical loop module {loop_module} not found")
    roots: list[tuple[Ref, Ref]] = []
    for name, node in sorted(module.functions.items()):
        attempt = _transaction_attempt(node)
        if attempt is None:
            continue
        target = module.import_symbols.get(attempt)
        attempt_ref = (
            Ref(target[0], target[1]) if target else Ref(loop_module, attempt)
        )
        roots.append((Ref(loop_module, name), attempt_ref))
    if not roots:
        raise VerificationError(
            f"no retry loop discovered in {loop_module}; the check would "
            f"silently pass"
        )
    return roots


# ---------------------------------------------------------------------------
# Transitive walk
# ---------------------------------------------------------------------------


def _proof_params(func: ast.AST) -> set[str]:
    """Parameters this function proves are exactly a sqlite3.Connection."""
    proven: set[str] = set()
    for node in ast.walk(func):
        if not isinstance(node, ast.Compare) or not node.ops:
            continue
        if not isinstance(node.ops[0], (ast.Is, ast.IsNot)):
            continue
        left, right = node.left, node.comparators[0]
        if not (isinstance(left, ast.Call) and _callee_name(left) == "type"):
            continue
        if ast.unparse(right) != "sqlite3.Connection":
            continue
        if left.args and isinstance(left.args[0], ast.Name):
            proven.add(left.args[0].id)
    return proven


def _param_names(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    spec = func.args
    return [
        arg.arg for arg in (*spec.posonlyargs, *spec.args, *spec.kwonlyargs)
    ]


class _Walker:  # pylint: disable=too-many-instance-attributes
    """One transitive traversal from a root, collecting offenders with paths."""

    def __init__(
        self,
        index: dict[str, Module],
        *,
        strict: bool,
        safe_modules: frozenset[str],
        sinks: frozenset[tuple[str, str]],
    ) -> None:
        self._index = index
        self._strict = strict
        self._safe = safe_modules
        self._sinks = sinks
        self.offenders: list[str] = []
        self._visited: set[tuple[Ref, frozenset[str], frozenset[tuple[str, Ref]]]] = set()
        # What each parameter of the frame currently being analysed is bound to,
        # for the callable-parameter case.
        self._bindings: dict[str, Ref] = {}
        # Locals holding an instance constructed with the proven connection, and
        # which of its ``self.<attr>`` that makes trustworthy.
        self._conn_attrs: dict[str, frozenset[str]] = {}
        # Closures defined in the frame being analysed.
        self._nested: set[str] = set()
        # Types an isinstance check proved a name may hold, in this frame.
        self._narrowed: dict[str, list[Ref]] = {}
        # Names bound by getattr: readable, but not callable analysably.
        self._reflective: set[str] = set()

    # -- reporting ---------------------------------------------------------
    def _fail(self, path: list[Ref], detail: str) -> None:
        trail = " -> ".join(str(ref) for ref in path)
        self.offenders.append(f"{trail}: {detail}")

    # -- entry -------------------------------------------------------------
    def walk(self, root: Ref, proven: frozenset[str]) -> None:
        self._visit(root, proven, [root], {})

    def _visit(
        self, ref: Ref, proven: frozenset[str], path: list[Ref],
        bindings: dict[str, Ref],
    ) -> None:
        key = (ref, proven, frozenset(bindings.items()))
        if key in self._visited:
            return  # cycle or repeat: already analysed under these exact facts
        self._visited.add(key)
        module = self._index.get(ref.module)
        if module is None:
            return
        func = module.functions.get(ref.qualname)
        if func is None:
            return
        # Every per-frame table is saved and restored: recursion would otherwise
        # leave a callee's facts in place for the rest of the caller's body.
        previous_bindings, self._bindings = self._bindings, bindings
        previous_attrs, self._conn_attrs = self._conn_attrs, {}
        previous_narrowed, self._narrowed = self._narrowed, {}
        previous_nested, self._nested = self._nested, set()
        previous_reflective, self._reflective = self._reflective, set()
        try:
            self._analyse(module, func, ref, proven, path)
        finally:
            self._bindings = previous_bindings
            self._conn_attrs = previous_attrs
            self._narrowed = previous_narrowed
            self._nested = previous_nested
            self._reflective = previous_reflective

    def _default_binding(
        self, module: Module,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        name: str,
    ) -> Ref | None:
        """Resolve a parameter's default value to a canonical target."""
        spec = func.args
        pairs = list(zip(spec.args[len(spec.args) - len(spec.defaults):], spec.defaults))
        pairs += [
            (arg, default)
            for arg, default in zip(spec.kwonlyargs, spec.kw_defaults)
            if default is not None
        ]
        for arg, default in pairs:
            if arg.arg == name and isinstance(default, ast.Name):
                return self._resolve_name(module, default.id)
        return None

    # -- one function ------------------------------------------------------
    def _analyse(  # pylint: disable=too-many-branches
        self,
        module: Module,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        ref: Ref,
        proven: frozenset[str],
        path: list[Ref],
    ) -> None:
        proven = frozenset(proven | _proof_params(func))
        # Call-site argument types first, so a parameter the callee declares as
        # `Any` is still typed; a real annotation then takes precedence.
        types: dict[str, Ref] = dict(self._bindings)
        types.update(self._annotated_params(module, func))
        conn_locals = set(proven)
        conn_attrs: dict[str, frozenset[str]] = {}
        narrowed: dict[str, list[Ref]] = {}
        if "." in ref.qualname:
            types.setdefault("self", Ref(ref.module, ref.qualname.split(".")[0]))
            types.setdefault("cls", Ref(ref.module, ref.qualname.split(".")[0]))

        for node in ast.walk(func):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._fail(
                    path,
                    f"function-local import at line {node.lineno}: it executes "
                    f"on every attempt",
                )
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                self._record_binding(module, node, types, conn_locals, conn_attrs)
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                base = _annotation_base(node.annotation)
                if isinstance(base, ast.Name):
                    resolved = self._resolve_annotation(module, base.id)
                    if resolved is not None:
                        types[node.target.id] = resolved
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self._record_narrowing(module, node, narrowed)
            if isinstance(node, ast.With) and self._strict:
                self._check_with(module, node, conn_locals, path)

        self._conn_attrs = conn_attrs
        self._narrowed = narrowed
        self._nested = {
            node.name
            for node in ast.walk(func)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node is not func
        }
        for node in ast.walk(func):
            if isinstance(node, ast.Call):
                self._check_call(module, node, ref, types, conn_locals, path)

    def _record_binding(  # pylint: disable=too-many-branches
        self, module: Module, node: ast.Assign, types: dict[str, Ref],
        conn_locals: set[str], conn_attrs: dict[str, frozenset[str]],
    ) -> None:
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            return
        value = node.value
        if isinstance(value, ast.Name) and value.id in conn_locals:
            conn_locals.add(target.id)
            return
        # Reassignment from anything else invalidates a proven binding: a name
        # that once held the connection is not the connection any more. The
        # previous type stays visible while the new value is inferred, so
        # `value = value.replace(...)` can still be typed from the old binding.
        conn_locals.discard(target.id)
        previous_type = types.pop(target.id, None)
        if previous_type is not None:
            types[target.id] = previous_type
        if isinstance(value, (ast.List, ast.ListComp)):
            types[target.id] = Ref("builtins", "list")
        elif isinstance(value, (ast.Dict, ast.DictComp)):
            types[target.id] = Ref("builtins", "dict")
        elif isinstance(value, (ast.Set, ast.SetComp)):
            types[target.id] = Ref("builtins", "set")
        elif isinstance(value, ast.JoinedStr):
            types[target.id] = Ref("builtins", "str")
        elif isinstance(value, ast.Constant) and isinstance(value.value, str):
            types[target.id] = Ref("builtins", "str")
        elif (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == "getattr"
        ):
            # Whatever this holds was chosen at runtime; calling it is not
            # analysable even though reading the attribute was.
            self._reflective.add(target.id)
        elif isinstance(value, ast.IfExp):
            # `x = f(...) if cond else None` — the conditional carries the type.
            for branch in (value.body, value.orelse):
                inferred = self._expr_type(module, branch, types, conn_locals)
                if inferred is not None:
                    types[target.id] = inferred
                    break
        elif isinstance(value, ast.Call):
            resolved = self._resolve_call_target(module, value)
            if resolved is not None and self._is_class(resolved):
                types[target.id] = resolved
                # A class constructed WITH the proven connection makes the
                # attributes its __init__ assigns from that parameter proven
                # too, which is how `self._conn` stays trusted inside the
                # service rather than being trusted for its spelling.
                attrs = self._constructor_conn_attrs(resolved, value, conn_locals)
                if attrs:
                    conn_attrs[target.id] = attrs
                return
            inferred = self._return_type(resolved) if resolved else None
            if inferred is None:
                inferred = self._expr_type(module, value, types, conn_locals)
            if inferred is not None:
                types[target.id] = inferred

    def _record_narrowing(
        self, module: Module, node: ast.Call, narrowed: dict[str, list[Ref]]
    ) -> None:
        """Record every type an ``isinstance`` check proves a name can hold.

        All candidates are kept, not just the first: a name guarded by several
        checks must be acceptable under each of them, or a sink reachable
        through one of the other branches would be missed.
        """
        if not (isinstance(node.func, ast.Name) and node.func.id == "isinstance"):
            return
        if len(node.args) != 2 or not isinstance(node.args[0], ast.Name):
            return
        name = node.args[0].id
        candidates = (
            node.args[1].elts if isinstance(node.args[1], ast.Tuple)
            else [node.args[1]]
        )
        for candidate in candidates:
            base = _annotation_base(candidate)
            if not isinstance(base, ast.Name):
                continue
            resolved = self._resolve_annotation(module, base.id)
            if resolved is not None:
                narrowed.setdefault(name, []).append(resolved)

    def _annotated_params(
        self, module: Module, func: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> dict[str, Ref]:
        """Types declared by parameter annotations — never for the connection.

        An annotation is a claim, not a proof, so it is deliberately NOT allowed
        to establish that something is the database connection: that fact comes
        only from the exact runtime guard at the boundary, propagated by origin.
        For every other type an annotation is the only signal available, and
        rejecting it outright would make the analysis unusable rather than
        stricter.
        """
        resolved: dict[str, Ref] = {}
        # Nested closures are analysed as part of this frame, so their
        # parameters must be typed here too or their bodies read as unresolved.
        for scope in (func, *(
            node for node in ast.walk(func)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node is not func
        )):
            spec = scope.args
            if spec.vararg is not None:
                resolved[spec.vararg.arg] = Ref("builtins", "tuple")
            if spec.kwarg is not None:
                resolved[spec.kwarg.arg] = Ref("builtins", "dict")
            for arg in (*spec.posonlyargs, *spec.args, *spec.kwonlyargs):
                if arg.annotation is None:
                    continue
                base = _annotation_base(arg.annotation)
                if not isinstance(base, ast.Name):
                    continue
                if ast.unparse(arg.annotation).endswith("sqlite3.Connection"):
                    continue
                target = self._resolve_annotation(module, base.id)
                if target is not None:
                    resolved[arg.arg] = target
        return resolved

    def _field_type(self, owner: Ref, attribute: str) -> Ref | None:
        """The declared type of a dataclass field, if the owner is known."""
        module = self._index.get(owner.module)
        if module is None:
            return None
        cls = module.classes.get(owner.qualname)
        if cls is None:
            return None
        for node in cls.body:
            if (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == attribute
            ):
                base = _annotation_base(node.annotation)
                if isinstance(base, ast.Name):
                    return self._resolve_annotation(module, base.id)
        return None

    def _resolve_annotation(self, module: Module, name: str) -> Ref | None:
        if name in _BUILTIN_CONSTRUCTORS or name in ("Mapping", "Sequence", "Iterable"):
            return Ref("builtins", _ANNOTATION_BUILTINS.get(name, name))
        if name in ("Connection", "Any", "object", "None"):
            # `Connection` is never trusted from an annotation; `Any` and
            # `object` assert nothing at all.
            return None
        resolved = self._resolve_name(module, name)
        if resolved is not None and self._is_class(resolved):
            return resolved
        if resolved is not None and resolved.module not in self._index:
            return resolved
        return None

    def _resolve_call_target(self, module: Module, call: ast.Call) -> Ref | None:
        if isinstance(call.func, ast.Name):
            return self._resolve_name(module, call.func.id)
        if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            base = call.func.value.id
            if base in module.import_modules:
                return Ref(module.import_modules[base], call.func.attr)
            symbol = module.import_symbols.get(base)
            if symbol is not None:
                # `from voscus.db import domain_store` binds a MODULE by name.
                as_module = f"{symbol[0]}.{symbol[1]}"
                if as_module in self._index:
                    return Ref(as_module, call.func.attr)
        return None

    def _return_type(self, ref: Ref) -> Ref | None:
        """The class a repository function declares it returns, if resolvable."""
        module = self._index.get(ref.module)
        if module is None:
            return None
        func = module.functions.get(ref.qualname)
        if func is None or func.returns is None:
            return None
        base = _annotation_base(func.returns)
        if not isinstance(base, ast.Name):
            return None
        return self._resolve_annotation(module, base.id)

    def _constructor_conn_attrs(
        self, cls: Ref, call: ast.Call, conn_locals: set[str]
    ) -> frozenset[str]:
        """Which ``self.<attr>`` this construction binds to the proven connection."""
        module = self._index.get(cls.module)
        if module is None:
            return frozenset()
        init = module.functions.get(f"{cls.qualname}.__init__")
        if init is None:
            return frozenset()
        names = _param_names(init)
        proven_params: set[str] = set()
        for position, arg in enumerate(call.args):
            index = position + 1  # skip self
            if index < len(names) and isinstance(arg, ast.Name) and arg.id in conn_locals:
                proven_params.add(names[index])
        for keyword in call.keywords:
            if (
                keyword.arg
                and isinstance(keyword.value, ast.Name)
                and keyword.value.id in conn_locals
            ):
                proven_params.add(keyword.arg)
        attrs: set[str] = set()
        for node in ast.walk(init):
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target, value = node.targets[0], node.value
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == "self"
                and isinstance(value, ast.Name)
                and value.id in proven_params
            ):
                attrs.add(f"self.{target.attr}")
        return frozenset(attrs)

    def _check_with(
        self, module: Module, node: ast.With, conn_locals: set[str],
        path: list[Ref],
    ) -> None:
        for item in node.items:
            expr = item.context_expr
            if isinstance(expr, ast.Name) and expr.id in conn_locals:
                self._fail(
                    path,
                    f"bare `with conn:` at line {node.lineno}: the attempt must "
                    f"not manage its own transaction",
                )
            if isinstance(expr, ast.Call):
                resolved = self._resolve_call(module, expr, {}, conn_locals)
                if resolved is not None and (
                    resolved.module, resolved.qualname
                ) in _TXN_FORBIDDEN:
                    self._fail(
                        path,
                        f"{resolved} at line {node.lineno}: the attempt must not "
                        f"manage its own transaction",
                    )

    # -- call handling -----------------------------------------------------
    def _check_call(  # pylint: disable=too-many-return-statements,too-many-branches
        self,
        module: Module,
        node: ast.Call,
        ref: Ref,
        types: dict[str, Ref],
        conn_locals: set[str],
        path: list[Ref],
    ) -> None:
        func = node.func
        if (
            isinstance(func, ast.Call)
            and isinstance(func.func, ast.Name)
            and func.func.id == "getattr"
        ):
            self._fail(
                path,
                f"reflective call getattr(...)() at line {node.lineno}: the "
                f"target cannot be proven",
            )
            return
        # A call on a parameter or any non-name/attribute expression.
        if not isinstance(func, (ast.Name, ast.Attribute)):
            self._fail(path, f"dynamic call at line {node.lineno}: target unknown")
            return
        if isinstance(func, ast.Name):
            if func.id in ("setattr", "eval", "exec", "__import__"):
                self._fail(
                    path,
                    f"reflective call {func.id}() at line {node.lineno}: the "
                    f"target cannot be proven",
                )
                return
            if func.id == "getattr":
                # Reading an attribute cannot dispatch, whatever the name; the
                # hazard is *invoking* what was read, which is caught where the
                # bound name is called (and immediately below for
                # `getattr(...)(...)`).
                return
            if func.id in self._reflective:
                self._fail(
                    path,
                    f"reflective call {func.id}() at line {node.lineno}: bound "
                    f"by getattr, so the target cannot be proven",
                )
                return
            if func.id in SAFE_BUILTINS:
                return
            if func.id in ("cls", "self") and func.id in types:
                return  # constructing the enclosing class; nothing to traverse
            if func.id in self._nested:
                # A closure defined in this frame. ast.walk already covered its
                # body as part of this function, so it is analysed, not skipped.
                return
            resolved = self._resolve_name(module, func.id)
            if resolved is None:
                owner = self._index[ref.module].functions[ref.qualname]
                if func.id in _param_names(owner):
                    # A call on a parameter is only acceptable if the value
                    # bound to it is statically known — resolved from this
                    # frame's bindings or from the parameter's own default.
                    bound = self._bindings.get(func.id) or self._default_binding(
                        module, owner, func.id
                    )
                    if bound is None:
                        self._fail(
                            path,
                            f"call on parameter {func.id!r} at line "
                            f"{node.lineno}: the bound callable is unknown and "
                            f"could hide any side effect",
                        )
                        return
                    self._descend(bound, node, module, types, conn_locals, path)
                    return
                self._fail(
                    path, f"unresolved call {func.id!r} at line {node.lineno}"
                )
                return
            self._descend(resolved, node, module, types, conn_locals, path)
            return

        # Attribute call.
        if func.attr in ("getattr", "__getattribute__"):
            self._fail(path, f"reflective call at line {node.lineno}")
            return
        receiver = func.value
        if isinstance(receiver, ast.Name):
            if receiver.id in conn_locals:
                self._check_stdlib(
                    f"sqlite3.Connection.{func.attr}", node, path,
                    strict_txn=func.attr in _TXN_FORBIDDEN_METHODS,
                )
                return
            if receiver.id in module.import_modules:
                dotted = module.import_modules[receiver.id]
                self._descend(
                    Ref(dotted, func.attr), node, module, types, conn_locals, path
                )
                return
            symbol = module.import_symbols.get(receiver.id)
            if symbol is not None:
                # `from voscus.db import domain_store` imports a MODULE; the
                # same syntax also imports a class. Distinguish by the index.
                as_module = f"{symbol[0]}.{symbol[1]}"
                target = (
                    Ref(as_module, func.attr)
                    if as_module in self._index
                    else Ref(symbol[0], f"{symbol[1]}.{func.attr}")
                )
                self._descend(target, node, module, types, conn_locals, path)
                return
            if receiver.id in ("self", "cls"):
                # Checked BEFORE the general type table, which also holds an
                # entry for `self`: whatever `self.<attr>` this frame proved is
                # still proven in a method called on the same instance, and
                # falling through to the generic branch would silently drop it.
                self._descend(
                    Ref(ref.module, f"{ref.qualname.split('.')[0]}.{func.attr}"),
                    node, module, types, conn_locals, path,
                    conn_attrs=frozenset(
                        name for name in conn_locals if name.startswith("self.")
                    ),
                )
                return
            if receiver.id in types:
                owner = types[receiver.id]
                if owner.module == "builtins":
                    self._check_stdlib(
                        f"{owner.qualname}.{func.attr}", node, path, strict_txn=False
                    )
                    return
                self._descend(
                    Ref(owner.module, f"{owner.qualname}.{func.attr}"),
                    node, module, types, conn_locals, path,
                    conn_attrs=self._conn_attrs.get(receiver.id, frozenset()),
                )
                return
            if receiver.id in self._narrowed:
                # Every type the name was proved to hold must be acceptable.
                for candidate in self._narrowed[receiver.id]:
                    if candidate.module in self._index:
                        self._descend(
                            Ref(candidate.module, f"{candidate.qualname}.{func.attr}"),
                            node, module, types, conn_locals, path,
                        )
                    else:
                        self._check_stdlib(
                            f"{candidate.qualname}.{func.attr}"
                            if candidate.module == "builtins"
                            else f"{candidate.module}.{candidate.qualname}.{func.attr}",
                            node, path, strict_txn=False,
                        )
                return
            if receiver.id in module.variable_types:
                dotted = f"{module.variable_types[receiver.id]}.{func.attr}"
                if dotted in SAFE_STDLIB:
                    return
                self._fail(
                    path,
                    f"unresolved call {dotted}() at line {node.lineno}",
                )
                return
            self._fail(
                path,
                f"unresolved receiver {receiver.id!r}.{func.attr}() at line "
                f"{node.lineno}: its type is not statically known",
            )
            return
        if isinstance(receiver, ast.Attribute) and ast.unparse(receiver) in conn_locals:
            self._check_stdlib(
                f"sqlite3.Connection.{func.attr}", node, path,
                strict_txn=func.attr in _TXN_FORBIDDEN_METHODS,
            )
            return
        # A chained expression such as conn.execute(...).fetchone().
        owner = self._expr_type(module, receiver, types, conn_locals)
        if owner is not None:
            if owner.module in self._index:
                self._descend(
                    Ref(owner.module, f"{owner.qualname}.{func.attr}"),
                    node, module, types, conn_locals, path,
                )
                return
            self._check_stdlib(
                f"{owner.module}.{owner.qualname}.{func.attr}"
                if owner.module != "builtins"
                else f"{owner.qualname}.{func.attr}",
                node, path, strict_txn=False,
            )
            return
        dotted = ast.unparse(func)
        if dotted in SAFE_STDLIB:
            return
        self._fail(path, f"unresolved call {dotted}() at line {node.lineno}")

    def _expr_type(
        self, module: Module, expr: ast.expr, types: dict[str, Ref],
        conn_locals: set[str],
    ) -> Ref | None:
        """The statically known type of an expression, or None.

        Deliberately narrow: a value is typed only when its origin is visible.
        Nothing here consults a parameter annotation, because an annotation is a
        claim rather than a proof.
        """
        if isinstance(expr, ast.Name):
            if expr.id in conn_locals:
                return Ref("sqlite3", "Connection")
            return types.get(expr.id)
        if isinstance(expr, ast.Attribute):
            if ast.unparse(expr) in conn_locals:
                return Ref("sqlite3", "Connection")
            # `self.<field>` on a dataclass, typed from its field annotation.
            if isinstance(expr.value, ast.Name) and expr.value.id in types:
                owner = types[expr.value.id]
                field_type = self._field_type(owner, expr.attr)
                if field_type is not None:
                    return field_type
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return Ref("builtins", "str")
        if isinstance(expr, ast.JoinedStr):
            return Ref("builtins", "str")
        if isinstance(expr, ast.BinOp):
            # Concatenation stays the type of its operands when both agree.
            left = self._expr_type(module, expr.left, types, conn_locals)
            right = self._expr_type(module, expr.right, types, conn_locals)
            return left if left is not None and left == right else None
        if not isinstance(expr, ast.Call):
            return None
        inner = expr.func
        if isinstance(inner, ast.Name):
            if inner.id in _BUILTIN_CONSTRUCTORS:
                return Ref("builtins", inner.id)
            resolved = self._resolve_name(module, inner.id)
            if resolved is None:
                return None
            return resolved if self._is_class(resolved) else self._return_type(resolved)
        if isinstance(inner, ast.Attribute):
            # A repository call reached through a module attribute, e.g.
            # `domain_store.load_approval(...)`.
            repository = self._resolve_call_target(module, expr)
            if repository is not None and repository.module in self._index:
                return (
                    repository if self._is_class(repository)
                    else self._return_type(repository)
                )
            base = self._expr_type(module, inner.value, types, conn_locals)
            dotted = None
            if base is not None:
                dotted = f"{base.module}.{base.qualname}.{inner.attr}"
            elif isinstance(inner.value, ast.Name):
                if inner.value.id in module.import_modules:
                    dotted = f"{module.import_modules[inner.value.id]}.{inner.attr}"
                else:
                    symbol = module.import_symbols.get(inner.value.id)
                    if symbol is not None:
                        dotted = f"{symbol[0]}.{symbol[1]}.{inner.attr}"
            if dotted and dotted in _STDLIB_RETURNS:
                return Ref(*_STDLIB_RETURNS[dotted])
        return None

    def _check_stdlib(
        self, dotted: str, node: ast.Call, path: list[Ref], *, strict_txn: bool
    ) -> None:
        if strict_txn and self._strict:
            self._fail(
                path,
                f"{dotted} at line {node.lineno}: the attempt must not commit or "
                f"roll back; the loop owns the transaction",
            )
            return
        if dotted not in SAFE_STDLIB:
            self._fail(path, f"unresolved call {dotted}() at line {node.lineno}")

    def _descend(  # pylint: disable=too-many-arguments
        self,
        target: Ref,
        node: ast.Call,
        module: Module,
        types: dict[str, Ref],
        conn_locals: set[str],
        path: list[Ref],
        conn_attrs: frozenset[str] = frozenset(),
    ) -> None:
        key = (target.module, target.qualname)
        if key in self._sinks:
            self._fail(path + [target], "FORBIDDEN external side effect")
            return
        if key in AUDITED_LEAVES:
            if key == ("voscus.db.txn", "unit_of_work") and not self._proven_arg(
                node, conn_locals
            ):
                self._fail(
                    path + [target],
                    "unit_of_work on a connection that is not the proven one: it "
                    "would open and commit an independent transaction",
                )
            return
        if target.module not in self._index:
            dotted = f"{target.module}.{target.qualname}"
            if dotted in SAFE_STDLIB or target.qualname in SAFE_BUILTINS:
                return
            self._fail(path + [target], "call outside the analysed source tree")
            return
        if target.module not in self._safe:
            self._fail(
                path + [target],
                f"module {target.module} is not on the retry-safe allowlist",
            )
            return
        callee = self._index[target.module].functions.get(target.qualname)
        if callee is None:
            # A class, dataclass attribute or re-export; nothing to traverse.
            return
        self._visit(
            target,
            self._propagate(node, callee, conn_locals) | conn_attrs,
            path + [target],
            self._bind_callables(module, node, callee, types, conn_locals),
        )

    def _bind_callables(  # pylint: disable=too-many-arguments
        self, module: Module, node: ast.Call,
        callee: ast.FunctionDef | ast.AsyncFunctionDef,
        types: dict[str, Ref], conn_locals: set[str],
    ) -> dict[str, Ref]:
        """Record the resolved type of each argument supplied at this site.

        Serves two purposes. It makes a call on a parameter analysable rather
        than an automatic rejection — the argument actually supplied is resolved
        and traversed, and an unresolvable one still fails. And it types a
        parameter the callee declares only as ``Any``, where the caller does know
        what it is passing.
        """
        names = _param_names(callee)
        offset = 1 if names and names[0] == "self" else 0
        bound: dict[str, Ref] = {}

        def resolve(expr: ast.expr) -> Ref | None:
            if isinstance(expr, ast.Name):
                direct = self._resolve_name(module, expr.id)
                if direct is not None:
                    return direct
            return self._expr_type(module, expr, types, conn_locals)

        for position, arg in enumerate(node.args):
            index = position + offset
            if index < len(names):
                resolved = resolve(arg)
                if resolved is not None:
                    bound[names[index]] = resolved
        for keyword in node.keywords:
            if keyword.arg:
                resolved = resolve(keyword.value)
                if resolved is not None:
                    bound[keyword.arg] = resolved
        return bound

    def _proven_arg(self, node: ast.Call, conn_locals: set[str]) -> bool:
        for arg in node.args:
            if isinstance(arg, ast.Name) and arg.id in conn_locals:
                return True
            if isinstance(arg, ast.Attribute) and ast.unparse(arg) in conn_locals:
                return True
        return False

    def _propagate(
        self, node: ast.Call, callee: ast.FunctionDef | ast.AsyncFunctionDef,
        conn_locals: set[str],
    ) -> frozenset[str]:
        """Carry connection provenance into the callee by argument position."""
        names = _param_names(callee)
        offset = 1 if names and names[0] == "self" else 0
        proven: set[str] = set()
        for position, arg in enumerate(node.args):
            index = position + offset
            if index >= len(names):
                break
            if isinstance(arg, ast.Name) and arg.id in conn_locals:
                proven.add(names[index])
            elif isinstance(arg, ast.Attribute) and ast.unparse(arg) in conn_locals:
                proven.add(names[index])
        for keyword in node.keywords:
            if keyword.arg is None:
                continue
            value = keyword.value
            if isinstance(value, (ast.Name, ast.Attribute)) and (
                ast.unparse(value) in conn_locals
            ):
                proven.add(keyword.arg)
        return frozenset(proven)

    # -- resolution --------------------------------------------------------
    def _resolve_name(self, module: Module, name: str) -> Ref | None:
        if name in module.import_symbols:
            target_module, target_name = module.import_symbols[name]
            return Ref(target_module, target_name)
        if name in module.functions or name in module.classes:
            return Ref(module.dotted, name)
        return None

    def _resolve_call(
        self, module: Module, node: ast.Call, types: dict[str, Ref],
        conn_locals: set[str],
    ) -> Ref | None:
        del types, conn_locals
        if isinstance(node.func, ast.Name):
            return self._resolve_name(module, node.func.id)
        return None

    def _is_class(self, ref: Ref) -> bool:
        module = self._index.get(ref.module)
        return bool(module and ref.qualname in module.classes)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def verify(
    index: dict[str, Module],
    *,
    loop_module: str = LOOP_MODULE,
    safe_modules: frozenset[str] = RETRY_SAFE_MODULES,
    sinks: frozenset[tuple[str, str]] = FORBIDDEN_SINKS,
    classified: dict[tuple[str, int], str] | None = None,
    operations: tuple[tuple[str, str], ...] | None = RETRY_OPERATIONS,
    exempt: frozenset[str] = frozenset(),
) -> list[str]:
    """Return every retry-safety violation; empty means verified."""
    offenders = find_loop_violations(index, loop_module, classified, exempt)
    roots = discover_roots(index, loop_module)

    if operations is not None:
        discovered = {(ref.module, ref.qualname) for ref, _ in roots}
        expected = set(operations)
        for missing in sorted(expected - discovered):
            offenders.append(
                f"registered retry operation {missing} no longer exists: the "
                f"registry and discovery disagree"
            )
        for extra in sorted(discovered - expected):
            offenders.append(
                f"undeclared retry operation {extra}: add it to RETRY_OPERATIONS "
                f"after review"
            )

    for operation_root, attempt_root in roots:
        module = index[operation_root.module]
        func = module.functions[operation_root.qualname]
        proven = frozenset(_proof_params(func)) | _inherited_proof(
            index, module, func
        )
        for strict, root in ((False, operation_root), (True, attempt_root)):
            walker = _Walker(
                index, strict=strict, safe_modules=safe_modules, sinks=sinks
            )
            walker.walk(root, proven)
            offenders.extend(walker.offenders)
    return offenders


def _inherited_proof(
    index: dict[str, Module],
    module: Module,
    func: ast.FunctionDef | ast.AsyncFunctionDef,
) -> frozenset[str]:
    """Parameters proven by a guard helper this function calls."""
    proven: set[str] = set()
    for node in ast.walk(func):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        target_module = module.dotted
        name = node.func.id
        if name in module.import_symbols:
            target_module, name = module.import_symbols[name]
        helper = index.get(target_module, module).functions.get(name)
        if helper is None:
            continue
        guarded = _proof_params(helper)
        if not guarded:
            continue
        names = _param_names(helper)
        for position, arg in enumerate(node.args):
            if position < len(names) and names[position] in guarded:
                if isinstance(arg, ast.Name):
                    proven.add(arg.id)
    return frozenset(proven)


def verify_repository(root: Path = ROOT) -> list[str]:
    """Verify the real source tree."""
    return verify(build_index(root))


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: verify the repository and report every offender."""
    parser = argparse.ArgumentParser(description="Verify retry-safety.")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    offenders = verify_repository(Path(args.root))
    for offender in offenders:
        print(offender, file=sys.stderr)
    if offenders:
        print(f"\n{len(offenders)} retry-safety violation(s)", file=sys.stderr)
        return 1
    print("retry graph is database-only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
