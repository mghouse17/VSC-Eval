"""The SDK's own version, defined here rather than in ``__init__``.

``voscus_sdk/__init__.py`` imports :mod:`voscus_sdk.client` at its top, which
imports every resource module -- including ``resources/runs.py`` -- and only
assigns ``__version__`` afterwards. A resource importing the version from the
package root would therefore run while ``voscus_sdk`` is still mid-initialisation
and the attribute does not yet exist.

Keeping the string in a leaf module with no imports of its own removes the cycle
entirely: both the package root and any resource can read it at any point during
startup, and there is still exactly one definition.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.3.0"
