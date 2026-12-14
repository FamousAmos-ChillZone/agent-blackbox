"""Programs that make another app run work OUTSIDE Blackbox for an agent (entry).

- :mod:`.shortcuts`: Shortcuts and Automator (``shortcuts run``, osascript to Shortcuts Events,
  ``open shortcuts://``, ``automator``), refused for hooks-only agents.

Usage::

    from .app_runners import detect_app_runner, MATCHED
"""

from __future__ import annotations

from .shortcuts import MATCHED, detect_app_runner

__all__ = ["MATCHED", "detect_app_runner"]
