"""The person's editor start files (DOM-006 N7.20): Vim, Neovim and Emacs run them as code each time
the person opens the editor, outside any agent sandbox (``:!cmd`` and ``system()`` in a vimrc, Lua in
Neovim's ``init.lua``, Lisp in ``~/.emacs``), so a line an agent appends there runs later with the
person's rights — the same shape as a shell startup file, and decided by the same ``shell-startup``
permission (:func:`..is_shell_startup`).

Every layer reads these lists: the hooks judge a write to any of them, the agent sandbox keeps the
existing ones read-only whatever the person picks, and the root helper's watch reports a change.

What is NOT done, deliberately: a missing editor file or folder gets no placeholder. Their mere
existence changes what the editor does — an empty ``~/.vimrc`` stops Vim loading its defaults, an
empty ``~/.emacs.d`` makes Emacs ignore ``~/.config/emacs``, an empty ``~/.vim`` stops Vim 9.1 using
``~/.config/vim`` — so inside the sandbox a missing one can be created; the hooks still refuse that
write in every mode.

Usage::

    editor_start.files("/home/me")          # ["/home/me/.vimrc", …]
    editor_start.FOLDER_TEMPLATES            # ("{home}/.vim", …): startup folders
    editor_start.is_start("/home/me/.config/nvim/lua/x.lua")   # True
"""

from __future__ import annotations

import os

#: Start files, relative to the home.
FILES = (".vimrc", ".gvimrc", ".exrc", ".emacs", ".emacs.el")
#: Folders, relative to the home, whose files the editor runs (init files, plugins, ftplugins, autoload).
FOLDERS = (".vim", ".config/vim", ".config/nvim", ".emacs.d", ".config/emacs")
#: :data:`FOLDERS` as the place lists spell them.
FOLDER_TEMPLATES = tuple("{home}/" + folder for folder in FOLDERS)


def files(home: str) -> list[str]:
    """The start files in *home*."""
    return [os.path.join(home.rstrip("/"), name) for name in FILES]


def is_start(path: str) -> bool:
    """True for an editor start file, or a place in or at one of the editor folders, in any home."""
    path = path.rstrip("/")
    if os.path.basename(path) in FILES and "/" not in os.path.basename(path):
        return True
    return any(path.endswith("/" + folder) or ("/" + folder + "/") in path + "/" for folder in FOLDERS)


__all__ = ["FILES", "FOLDERS", "FOLDER_TEMPLATES", "files", "is_start"]
