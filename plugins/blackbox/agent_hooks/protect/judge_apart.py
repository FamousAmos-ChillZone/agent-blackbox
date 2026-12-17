"""The runner's own judgement in a process of its own, stopped when the hook's time is up (standard library only;
copied beside ``runner.py``, ``agent_hooks.RUNNER_FILES``).

WHY a process and not a thread: most agents RUN a call whose hook did not answer in time. A thread can not be stopped,
and one that is inside a single long operation of the interpreter (one regular expression) keeps the whole process from
answering: measured, a 6.5 s budget answered after 29.7 s. Nothing inside a process of its own can hold the runner up:
at the deadline it is killed and the call is refused.

What each end means (:func:`judge_apart`): an answer is passed on; no answer by the deadline REFUSES a tool call
(``judge_here.NOT_CHECKED_IN_TIME``) and passes a prompt or an output; the process ending without an answer once the
plugin was up REFUSES a tool call too (this call ended it: it was not checked); a plugin that can not be loaded, or a
judgement that says it failed, is broken Blackbox and passes (fail-open). The process records the event itself after
its answer, letting go of the runner first, so recording never delays an answer.

Usage::

    judge_apart("pre_tool", body, deadline)     # -> judge_here.Verdict, by *deadline* (epoch seconds)
    python3 -I -S judge_apart.py < body.json    # the process itself: "ready", then one line of JSON
"""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import threading
import time

READY = b"ready"
#: The most of an answer read (an answer is a decision and a short message).
MAX_ANSWER_BYTES = 256 * 1024
#: What the agent is told when the judgement ended without an answer.
ENDED = "Blackbox could not finish checking this action, so it was refused. Try a simpler or shorter form of it."


def possible() -> bool:
    """True in the installed runner on a system with processes to kill by group (POSIX)."""
    return not __package__ and os.name == "posix" and bool(sys.executable)


def judge_apart(event: str, body: dict, deadline: float):
    """:func:`judge_here.judge_here` in a process of its own, answered by *deadline* whatever it does."""
    from judge_here import NOT_CHECKED_IN_TIME, Verdict
    child = subprocess.Popen([sys.executable, "-I", "-S", os.path.abspath(__file__)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,  # health: allow HX011 -- our own file, the running interpreter
                             stderr=subprocess.DEVNULL, start_new_session=True)
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8", "surrogatepass")
    threading.Thread(target=_feed, args=(child.stdin, raw), daemon=True).start()   # health: allow HX012 -- stdlib-only runner: no profile scope to carry
    lines, late = _lines(child.stdout.fileno(), deadline)
    answer = _answer(lines)
    if answer is not None:
        return Verdict(answer["answer"], unrecorded=not answer.get("recorded"))
    _stop(child)
    if not late and lines[:1] != [READY]:
        return Verdict({}, unrecorded=True)   # the plugin could not be loaded: broken Blackbox, fail open
    sys.stderr.write("Blackbox: the check did not finish in time on this computer.\n" if late else "Blackbox: the check ended without an answer.\n")
    if event != "pre_tool":
        return Verdict({}, late=late, unrecorded=True)
    return Verdict({"decision": "block", "message": NOT_CHECKED_IN_TIME if late else ENDED}, late=late, unrecorded=True)


def _feed(stdin, raw: bytes) -> None:
    try:
        stdin.write(raw)
        stdin.close()
    except (OSError, ValueError):
        pass   # it ended early: its missing answer says so


def _lines(out: int, deadline: float) -> tuple[list, bool]:
    """The whole lines written to *out* until two came, it was closed, or *deadline* (then True)."""
    data = b""
    while data.count(b"\n") < 2 and len(data) < MAX_ANSWER_BYTES:
        ready, _, _ = select.select([out], [], [], max(0.0, deadline - time.time()))
        if not ready:
            return data.split(b"\n")[:-1], True
        chunk = os.read(out, 65536)
        if not chunk:
            break
        data += chunk
    return data.split(b"\n")[:-1], False


def _answer(lines: list) -> dict | None:
    try:
        found = json.loads(lines[1]) if len(lines) > 1 else None
    except ValueError:
        return None
    return found if isinstance(found, dict) and isinstance(found.get("answer"), dict) else None


def _stop(child: subprocess.Popen) -> None:
    try:
        os.killpg(child.pid, signal.SIGKILL)   # windows-footgun: ok -- POSIX only (possible())
    except OSError:
        pass
    try:
        child.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        pass   # the system ends it: the answer does not wait


def judge_on_a_thread(event: str, body: dict, deadline: float):
    """The same where there is no process of its own (:func:`possible`): in this process, on a thread waited for until
    *deadline*. Not finished by then: a tool call is refused, a prompt or an output passes. Raised: broken, fail open."""
    judge_here = _judge_here_module()
    outcome: list = []

    def run() -> None:
        try:
            outcome.append(judge_here.judge_here(body))
        except BaseException as broken:   # health: allow BLE001 -- handed back below: fail open
            outcome.append(broken)

    worker = threading.Thread(target=run, name="blackbox-judge-here", daemon=True)   # health: allow HX012 -- stdlib-only runner, one process per hook: no profile scope to carry
    worker.start()
    worker.join(max(0.0, deadline - time.time()))
    if not outcome:
        sys.stderr.write("Blackbox: the check did not finish in time on this computer.\n")
        refusal = {"decision": "block", "message": judge_here.NOT_CHECKED_IN_TIME} if event == "pre_tool" else {}
        return judge_here.Verdict(refusal, late=True, unrecorded=True)
    if isinstance(outcome[0], BaseException):
        return judge_here.Verdict({}, unrecorded=True)   # fail open: genuine breakage never stops the agent
    answer, record = outcome[0]
    return judge_here.Verdict(answer, record, unrecorded=True)


def _judge_here_module():
    if __package__:
        from . import judge_here
    else:
        import judge_here
    return judge_here


def _main() -> None:
    """The process: load the plugin, say so, judge the event on stdin, answer in one line, let go of the runner, record."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import judge_here
    body = json.loads(sys.stdin.buffer.read().decode("utf-8", "surrogatepass"))
    out = os.dup(1)   # ours alone: what the plugin prints never mixes with the answer
    quiet = os.open(os.devnull, os.O_RDWR)
    os.dup2(quiet, 1)
    events = judge_here.load_events()
    if events is None:
        return
    os.write(out, READY + b"\n")
    try:
        answer, judged = events.judge(body)
    except Exception as broken:   # health: allow BLE001 -- said to the runner, which fails open as for any breakage
        os.write(out, json.dumps({"answer": {}, "broken": type(broken).__name__}).encode() + b"\n")
        return
    records = judged is not None and judge_here.records_here()
    with os.fdopen(out, "wb") as stream:   # closed with the answer: the runner waits for nothing more
        stream.write(json.dumps({"answer": answer, "recorded": records}, default=str).encode() + b"\n")
    for stream in (0, 2):
        os.dup2(quiet, stream)
    if records:
        signal.alarm(judge_here.RECORD_SECONDS)
        events.bookkeep(judged)


if __name__ == "__main__":
    _main()
