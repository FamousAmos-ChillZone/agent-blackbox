"""Confirming a held change WITHOUT a paired companion app: the operating system asks for the user's
password.

The dashboard is a web page, and whoever holds its token can script that page. A "Confirm"
button inside it would prove nothing. What a program cannot do on its own is answer the
system's authentication prompt, which macOS (SecurityAgent) or polkit draws, asking for the
password. So the page's "Confirm" asks the core to show that prompt, naming the change. The
change is approved only when the person types the password.

* macOS: ``osascript -e 'do shell script "/usr/bin/true" with prompt "…" with administrator privileges'``
* Linux: ``pkexec /bin/true`` (the desktop's polkit agent asks)
* anywhere else: unavailable. The change then waits for a paired companion app.

Nothing privileged runs: the authenticated command is ``true``. One prompt at a time, and each
held request is asked at most once. Limits (UI automation through Accessibility) are those of
a companion app's native dialog.

A prompt the system could not SHOW is not an attempt (BB-025): on a server with no desktop,
``pkexec`` is installed but no polkit agent can draw its dialog. :func:`ask` then answers
:data:`NOT_SHOWN`, the caller gives the request's claim back, and :func:`available` is False
from then on in this process, so the page and ``blackbox approve`` offer the terminal instead.
A dismissed prompt or a wrong password is :data:`REFUSED` and still counts.

Pattern: **Strategy**. :data:`PROMPTERS` holds one per platform, and tests replace it.

Usage::

    if system_prompt.available() and system_prompt.ask(["Switch Blackbox to Audit mode"]) == system_prompt.CONFIRMED:
        store.approve_confirmed(held.id)
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import threading
from typing import Callable, Sequence

from ..kernel.display_safety import show_hidden

#: How long the person has to answer the prompt.
PROMPT_TIMEOUT_SECONDS = 120
#: At most this much of each reason is shown (a reason can quote a value from the request).
MAX_REASON_CHARS = 120
_UNSAFE = re.compile(r"[\x00-\x1f\x7f\"\\]")
_one_at_a_time = threading.Lock()

#: What :func:`ask` answers: the person passed the prompt; dismissed it or failed it; or no prompt
#: was shown (no prompter, one already open, or the system has nothing to draw it with).
CONFIRMED, REFUSED, NOT_SHOWN = "confirmed", "refused", "not-shown"
#: Set once the system said it can draw no prompt here (a server with no desktop): for good, in this process.
NO_PROMPT_SEEN = threading.Event()
#: What each system says when it has nothing to draw its prompt with.
_LINUX_NO_AGENT = b"no authentication agent"
_MAC_NO_INTERACTION = (b"(-1713)", b"no user interaction allowed")

Prompter = Callable[[str], str]


def prompt_text(reasons: Sequence[str]) -> str:
    """What the prompt says: a fixed header and each reason — anything hidden in it shown as its code
    (``display_safety.show_hidden``, as ``blackbox approve`` does), and no quotes or backslashes."""
    lines = [_UNSAFE.sub("", show_hidden(reason, MAX_REASON_CHARS)) for reason in list(reasons)[:6]]
    return "Blackbox: allow turning protection DOWN? " + "; ".join(lines) + ". Only if YOU asked for it."


def _mac(text: str) -> str:
    script = f'do shell script "/usr/bin/true" with prompt "{text}" with administrator privileges'
    done = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, timeout=PROMPT_TIMEOUT_SECONDS, check=False)
    return _outcome(done, _MAC_NO_INTERACTION)


def _linux(_text: str) -> str:
    done = subprocess.run(["pkexec", "/bin/true"], capture_output=True, timeout=PROMPT_TIMEOUT_SECONDS, check=False)
    return _outcome(done, (_LINUX_NO_AGENT,))


def _outcome(done: subprocess.CompletedProcess, no_prompt: tuple[bytes, ...]) -> str:
    if done.returncode == 0:
        return CONFIRMED
    said = (done.stderr or b"").lower()
    return NOT_SHOWN if any(words in said for words in no_prompt) else REFUSED


PROMPTERS: dict[str, Prompter] = {"Darwin": _mac, "Linux": _linux}


def _prompter() -> Prompter | None:
    system = platform.system()
    if system == "Darwin" and shutil.which("osascript"):
        return PROMPTERS["Darwin"]
    if system == "Linux" and shutil.which("pkexec"):
        return PROMPTERS["Linux"]
    return None


def available() -> bool:
    """True when this machine can show the password prompt (a prompter, and the system has not
    said it has nothing to draw it with)."""
    return _prompter() is not None and not NO_PROMPT_SEEN.is_set()


def ask(reasons: Sequence[str]) -> str:
    """Show the system's prompt naming *reasons*: :data:`CONFIRMED` only when the person passed it;
    :data:`REFUSED` when dismissed, failed or timed out; :data:`NOT_SHOWN` when no prompt appeared
    (none here, one already open, or the system has nothing to draw it — remembered, see
    :data:`NO_PROMPT_SEEN`)."""
    prompter = _prompter() if available() else None
    if prompter is None or not _one_at_a_time.acquire(blocking=False):
        return NOT_SHOWN
    try:
        outcome = prompter(prompt_text(reasons))
    except (OSError, subprocess.SubprocessError):
        return REFUSED
    finally:
        _one_at_a_time.release()
    if outcome == NOT_SHOWN:
        NO_PROMPT_SEEN.set()
    return outcome
