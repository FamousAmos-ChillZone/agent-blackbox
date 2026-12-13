"""The macOS launcher's start-time add-ons: shell the launcher runs, after the profile text is made
and before the sandbox starts, that adjusts that one start (Facade over the modules below).

- :mod:`.env_sockets`: refuses the session sockets the environment names ($TMUX, $NVIM ...).
- :mod:`.smart_ports`: refuses the local services listening when the agent starts, keeping its own.

Usage::

    from .launch import env_sockets_script, smart_ports_script, smart_lines, LISTENING
"""

from __future__ import annotations

from .env_sockets import env_sockets_script
from .smart_ports import LISTENING, smart_lines, smart_ports_script

__all__ = ["LISTENING", "env_sockets_script", "smart_lines", "smart_ports_script"]
