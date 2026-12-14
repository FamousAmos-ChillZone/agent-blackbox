"""Credential-store refusals of the macOS agent sandbox (entry).

- :mod:`.keychain_settings`: the keychain search list and default keychain (DOM-007 N8.2), with
  :mod:`.keychain_creation`: no new keychain beside the person's.

Usage::

    from .credentials import keychain_settings_lines
"""

from __future__ import annotations

from .keychain_settings import KEYCHAIN_SETTINGS_FILE, keychain_settings_lines

__all__ = ["KEYCHAIN_SETTINGS_FILE", "keychain_settings_lines"]
