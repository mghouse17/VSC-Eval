"""Domain-level primitives shared across Voscus Core layers.

Modules here are intentionally independent of application models (Action,
ConnectorObservation), engine modules, connector implementations, and the
persistence layer. They operate on primitive values and have no side effects,
so every higher layer may depend on them without creating a cycle.
"""
