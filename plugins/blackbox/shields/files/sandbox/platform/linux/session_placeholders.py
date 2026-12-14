"""Placeholders for the desktop session's start files (round 8 2c058e, the tester's drift test): each
holds what makes its program do exactly what it does when the file is ABSENT, so a missing one is
closed inside the sandbox without changing the person's session (standard library only).

A placeholder at a high-priority path hides every lower-priority fallback, not just the default, so
each form names the whole search order it stands in for (the program's own source, cited):

* ``~/.xinitrc`` — startx (xinit 1.4 ``startx.cpp``): the system xinitrc, else a lone xterm;
* ``~/.xsession`` (mode 0755: Debian runs a non-executable one with the person's ``$SHELL``) —
  Debian's ``50x11-common_determine-startup`` (``~/.Xsession``, then x-session-manager,
  x-window-manager, x-terminal-emulator) and Fedora's Xsession (``~/.Xclients``, the system Xclients,
  xsm); never ``exec /etc/X11/Xsession``, which would read this file again (a loop);
* i3 and sway configs — the first config each would have found (``get_config_path``), through its
  ``include`` (i3 4.20+, sway always), which skips a pattern that matches nothing;
* Openbox ``autostart`` — ``openbox-autostart`` runs ``autostart.sh`` only while ``autostart`` is
  missing, so this runs it;
* Hyprland ``hyprland.conf`` — 0.57+ never reads it (``hyprland.lua``); 0.54 and older write the
  shipped example there when it is missing, which this sources (0.55–0.56 read it instead of making
  the Lua default: the example's settings, also what they would have started from);
* dconf ``user`` — a valid EMPTY GVDB database (gvdb-format.h: the signature, version 0, the root
  pointing at an empty hash table): read as "no settings", replaced whole by dconf-service's first
  write outside the sandbox (an empty 0-byte file would be renamed aside as corrupt);
* ``user.conf`` (systemd's user manager) — an empty file sets nothing (it is a no-op file).

Live proof for each is the tester's (an X session started with each placeholder in place).
"""

from __future__ import annotations

import struct

#: The placeholders' contents, by path relative to the home.
FORMS: dict[str, str] = {
    ".xinitrc": "#!/bin/sh\n"
                "# Blackbox placeholder: does what startx does when there is no ~/.xinitrc.\n"
                "if [ -f /etc/X11/xinit/xinitrc ]; then\n"
                "  [ -x /etc/X11/xinit/xinitrc ] && exec /etc/X11/xinit/xinitrc \"$@\"\n"
                "  exec sh /etc/X11/xinit/xinitrc \"$@\"\n"
                "fi\n"
                "exec xterm -geometry +1+1 -n login\n",
    ".xsession": "#!/bin/sh\n"
                 "# Blackbox placeholder: does what Xsession does when there is no ~/.xsession. Never exec /etc/X11/Xsession (a loop).\n"
                 "if [ -d /etc/X11/Xsession.d ]; then\n"
                 "  if [ -e \"$HOME/.Xsession\" ]; then [ -x \"$HOME/.Xsession\" ] && exec \"$HOME/.Xsession\"; exec ${SHELL:-sh} \"$HOME/.Xsession\"; fi\n"
                 "  for p in x-session-manager x-window-manager x-terminal-emulator; do [ -x \"/usr/bin/$p\" ] && exec \"$p\"; done\n"
                 "  echo \"Xsession: no session manager, window manager or terminal found\" >&2; exit 1\n"
                 "fi\n"
                 "[ -x \"$HOME/.Xclients\" ] && exec \"$HOME/.Xclients\"\n"
                 "[ -x /etc/X11/xinit/Xclients ] && exec /etc/X11/xinit/Xclients\n"
                 "exec xsm\n",
    ".config/i3/config": "# i3 config file (v4)\n"
                         "# Blackbox placeholder: the config i3 would have found without this file.\n"
                         "include $(for f in $HOME/.i3/config ${XDG_CONFIG_DIRS:-/etc/xdg}/i3/config /etc/i3/config; do if test -e $f; then echo $f; break; fi; done)\n",
    ".config/sway/config": "# Blackbox placeholder: the config sway would have found without this file.\n"
                           "include $(for f in $HOME/.i3/config ${XDG_CONFIG_HOME:-$HOME/.config}/i3/config /etc/sway/config /etc/i3/config; do if test -e $f; then echo $f; break; fi; done)\n",
    ".config/openbox/autostart": "# Blackbox placeholder: openbox-autostart skips autostart.sh while this file exists, so run it here.\n"
                                 "f=\"${XDG_CONFIG_HOME:-$HOME/.config}/openbox/autostart.sh\"\n"
                                 "if test -f \"$f\"; then sh \"$f\"; fi\n",
    ".config/hypr/hyprland.conf": "# Blackbox placeholder: the shipped example Hyprland writes here when this file is missing.\n"
                                  "source = /usr/share/hypr/hyprland.conf\n",
    # gvdb: "GVariant", version 0, options 0, root (24, 32); an empty hash table (no bloom words, no buckets).
    ".config/dconf/user": (b"GVariant" + struct.pack("<IIIIII", 0, 0, 24, 32, 5 << 27, 0)).decode("latin-1"),
}
#: Modes other than the placeholders' default 0644.
MODES: dict[str, int] = {".xsession": 0o755}
#: Session start files whose empty form sets nothing.
NOOP: tuple[str, ...] = (".config/systemd/user.conf",)

__all__ = ["FORMS", "MODES", "NOOP"]
