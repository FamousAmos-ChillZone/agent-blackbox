"""This client's version, and how it names itself to the engine on every request.

Usage::

    from blackbox.version import VERSION, CLIENT_HEADERS
    headers = {**CLIENT_HEADERS, "Accept": "application/json"}

``Blackbox-Client`` (``python/<version>``) is what the engine reads and records (the audit of a conversation read
names the client that asked); ``User-Agent`` (``blackbox-python/<version>``) is the same for any HTTP tool between.
"""

from __future__ import annotations

#: The package's version (pyproject.toml's; a test keeps the two equal).
VERSION = "0.1.0"
CLIENT_HEADER = "Blackbox-Client"
#: Sent on every request, the connection proof's included.
CLIENT_HEADERS = {CLIENT_HEADER: f"python/{VERSION}", "User-Agent": f"blackbox-python/{VERSION}"}

__all__ = ["CLIENT_HEADER", "CLIENT_HEADERS", "VERSION"]
