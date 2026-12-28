"""The runner's processes: an answer to a tool call that nothing in the call can keep back, and the judgement in a
process of its own (standard library only; copied beside ``runner.py``, ``agent_hooks.RUNNER_FILES``).

**The frame** (:func:`framed`, every tool call). WHY: most agents RUN a call whose hook said nothing, so a hook that
ends without a word is an allow nobody gave. The process the agent started never looks into the call: it holds the
bytes, has the refusal ready before anything else, and lets a fork of itself read and judge. Only a whole answer from
the fork replaces the refusal. The fork dying, running out of time or of memory, or never starting leaves the refusal.
A broken Blackbox still lets the agent work: the fork says so, after it failed on an empty call too (``runner.decide``).

**The judgement** (:func:`judge_apart`, when the dashboard does not answer) is a fresh interpreter with the plugin
loaded. It says ``ready`` or ``broken`` before it reads the call. A thread would not do: one inside a single long
operation of the interpreter keeps its whole process from answering (a 6.5 s budget answered after 29.7 s).

Every process here ends by itself (:func:`ends_by`) even when the agent stops the hook early. After its answer a
process lets go of the agent's pipes and records, so recording never delays an answer.

Usage::

    framed(sys.argv, started, decide, keep, refusal)   # answers and ends this process
    judge_apart("pre_tool", body, deadline)            # -> judge_here.Verdict, by *deadline* (epoch seconds)
    python3 -I -S judge_apart.py < body.json           # the judgement itself: "ready", then one line of JSON
"""

from __future__ import annotations

import json
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

READY, BROKEN = b"ready", b"broken"
#: How many fresh processes load the plugin before it is called broken (:func:`judge_apart`), and what is said then.
LOADS = 2
UNCHECKED = "Blackbox: its plugin could not be loaded, or does not work; this was not checked.\n"
#: The runner's last argument when it is run without the frame (by :func:`again`).
UNFRAMED = "--unframed"
#: How long past the budget the frame waits for its fork: the fork refuses in better words, and keeps more, by itself.
FRAME_GRACE_SECONDS = 0.7
#: How long past the budget a process of the runner may live before the system ends it.
ENDS_AFTER_SECONDS = 4
#: What the fork sends before its answer: exit code, length of stdout, length of stderr.
_HEAD = struct.Struct(">iII")
#: How each process here is started: isolated, and writing no Python cache where the runner found it may not (BB-226).
_PYTHON = (sys.executable, "-I", "-S", *(("-B",) if sys.dont_write_bytecode else ()))
#: The most of an answer read (an answer is a decision and a short message).
MAX_ANSWER_BYTES = 256 * 1024
#: What the agent is told when the judgement ended without an answer.
ENDED = "Blackbox could not finish checking this action, so it was refused. Try a simpler or shorter form of it."


def possible() -> bool:
    """True in the installed runner on a system with processes to kill by group (POSIX)."""
    return not __package__ and os.name == "posix" and bool(sys.executable)


def ends_by(deadline: float) -> None:
    """Let the system end this process a little after *deadline*, whatever it is doing then (the default action of the
    alarm needs no turn of the interpreter): the agent may have stopped the hook, with nobody left to end this one."""
    signal.signal(signal.SIGALRM, signal.SIG_DFL)   # windows-footgun: ok -- POSIX only (possible())
    signal.alarm(max(1, int(deadline - time.time()) + ENDS_AFTER_SECONDS))


def _let_go(seconds: int) -> None:
    """After the answer: no pipe of the agent's, a session of our own, and at most *seconds* to record."""
    quiet = os.open(os.devnull, os.O_RDWR)
    for stream in (0, 1, 2):
        os.dup2(quiet, stream)
    if os.getpid() != os.getsid(0):
        os.setsid()   # windows-footgun: ok -- POSIX only (possible())
    signal.alarm(seconds)


def framed(argv: list, started: float, decide, keep, refusal, rerun=None) -> None:
    """Answer the tool call on stdin and end this process. *decide*, *keep*: the runner's, run in a fork; *refusal*:
    a reason -> (exit code, stdout, stderr) in this agent's format, worked out here before the call is touched.
    *rerun* (:func:`again` by default): when the fork crashed before it said anything, the same call — then a plain
    one — judged in a fresh process, so a crash the system caused is never taken for one this call caused."""
    from judge_here import BUDGET_SECONDS, NOT_CHECKED_IN_TIME, Verdict, payload_limit_bytes
    said, late, answered, trouble = refusal(ENDED), refusal(NOT_CHECKED_IN_TIME), False, ""
    deadline = started + BUDGET_SECONDS + FRAME_GRACE_SECONDS
    try:
        raw = sys.stdin.buffer.read(payload_limit_bytes() + 1)
        reader, writer = os.pipe()
        fork = os.fork()   # windows-footgun: ok -- POSIX only (possible())
        if not fork:
            _worked(writer, argv, raw, started, decide, keep)   # never returns
        os.close(writer)
        found, timed_out = _whole_answer(reader, deadline)
        if found is None and not timed_out and _crashed(fork):
            found = (rerun or again)(argv, raw, deadline)
        if found is not None:
            said, answered = found, True
        else:
            said = late if timed_out else said
            os.kill(fork, signal.SIGKILL)   # windows-footgun: ok -- POSIX only (possible())
    except BaseException as exc:   # health: allow BLE001 -- no fork, no memory, no stdin: the refusal stands
        trouble = f"Blackbox: its hook could not check this ({type(exc).__name__}).\n"
    code, out, err = said
    send(1, out.encode("utf-8", "replace"))
    send(2, (trouble + err).encode("utf-8", "replace"))
    if not answered:
        try:   # on record without the call's text: the dashboard shows that a call was refused unchecked
            keep(Verdict({"decision": "block"}, late=True, unrecorded=True), {"agent": argv[1], "event": "pre_tool", "tool_name": "unread", "args": {}})
        except BaseException as exc:   # health: allow BLE001 -- the answer was given
            send(2, f"Blackbox: this refusal could not be recorded ({type(exc).__name__}).\n".encode())
    os._exit(code)


#: Signals a process gets when it crashes, rather than when it is ended.
_CRASHES = {getattr(signal, name) for name in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT", "SIGTRAP", "SIGSYS", "SIGFPE") if hasattr(signal, name)}


def _crashed(fork: int) -> bool:
    """Whether the fork, which closed its end without an answer, crashed."""
    try:
        _pid, status = os.waitpid(fork, 0)   # windows-footgun: ok -- POSIX only (possible())
    except ChildProcessError:
        return False
    return os.WIFSIGNALED(status) and os.WTERMSIG(status) in _CRASHES


#: How a rerun in a fresh interpreter ended without an answer (:func:`again`).
_CRASHED, _NOT_ANSWERED = "crashed", "not answered"
BROKEN_HERE = "its hook process crashes on this computer, also on an empty call"
#: The most the hook waits for the dashboard to take that news (the agent is still waiting for its answer).
TELL_SECONDS = 1.0


def again(argv: list, raw: bytes, deadline: float, tell=None) -> tuple[int, str, str] | None:
    """The call judged once more by the runner in a fresh interpreter; when that CRASHES too, a plain call: only when the
    plain call crashes as well (a crash signal, within the time) is Blackbox broken here — the agent works on, and the
    person is told: by *tell* (the runner's ``tell_broken``: the dashboard, over the hook's own connection) when it
    records the finding, else :func:`keep_broken`. Every other end (an answer to the plain call, no answer in time, no
    process) leaves the refusal standing (None): a slow rerun is never taken for a broken Blackbox."""
    def run(payload: bytes):
        left = deadline - time.time()
        if left <= 0.05:
            return _NOT_ANSWERED
        try:
            done = subprocess.run([*_PYTHON, os.path.abspath(argv[0]), *argv[1:4], UNFRAMED], input=payload,  # health: allow HX011 -- our own runner
                                  capture_output=True, timeout=left, check=False)
        except (OSError, subprocess.SubprocessError):   # TimeoutExpired among them
            return _NOT_ANSWERED
        if done.returncode < 0:
            return _CRASHED if -done.returncode in _CRASHES else _NOT_ANSWERED
        return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")
    answered = run(raw)
    if answered != _CRASHED:
        return answered if isinstance(answered, tuple) else None
    if run(b"{}") != _CRASHED:
        return None
    try:   # *tell* never raises (False when not told)
        if not (tell and tell(argv, BROKEN_HERE, min(deadline, time.time() + TELL_SECONDS))):
            keep_broken(str(argv[1]) if len(argv) > 1 else "", BROKEN_HERE)
    except Exception as exc:   # health: allow BLE001 -- the agent is told below either way
        send(2, f"Blackbox: this could not be recorded ({type(exc).__name__}).\n".encode())
    return 0, "", f"Blackbox: {BROKEN_HERE}; this was not checked.\n"


def keep_broken(agent: str, why: str) -> None:
    """Tell the person, after the agent has its answer, that the hook let a call pass because Blackbox did not work here
    (*why*): the HIGH broken-check finding (``guard.check_broken``) written straight into Blackbox's data folder when this
    process may write it; else — or when that fails — a journal mark (Linux) the replay reports. Never a spool note: a
    note the agent can write itself is no proof (the replay drops one), so this news travels only by the dashboard (the
    runner's ``tell_broken``, first), this write, or the journal. Never the call's text."""
    here = _judge_here_module()
    here.record_detached(lambda: _broken_noted(here, agent, why))


def _broken_noted(here, agent: str, why: str) -> None:
    home, _spool = here._homes()
    if home and here._may_write(home) and _told_directly(here, why):
        return
    here._journal_mark("", {"agent": agent, "event": "pre_tool", "tool_name": "unread", "args": {}}, False, broken=True)


def _told_directly(here, why: str) -> bool:
    """Write the broken-check finding with the installed plugin, in a process of its own (the plugin may be what crashes
    here); True when it ended cleanly."""
    if not hasattr(os, "fork"):
        return False
    try:
        child = os.fork()   # windows-footgun: ok -- guarded above
    except OSError:
        return False
    if not child:
        code = 1
        try:
            if __package__:
                from ... import guard
            else:   # the installed runner: the plugin its install names
                events = here.load_events()
                guard = getattr(events, "guard", None)
            if guard is not None:
                guard.check_broken("the agent's hook", why)
                code = 0
        finally:
            os._exit(code)
    _pid, status = os.waitpid(child, 0)   # windows-footgun: ok -- POSIX only (fork above)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


def send(stream: int, data: bytes) -> None:
    while data:
        try:
            data = data[os.write(stream, data):]
        except OSError:
            return   # nobody reads it any more


def _worked(writer: int, argv: list, raw: bytes, started: float, decide, keep) -> None:
    """The fork: the answer to the frame in one piece, then what is left to record."""
    try:
        from judge_here import BUDGET_SECONDS, RECORD_SECONDS
        ends_by(started + BUDGET_SECONDS)
        said = decide(argv, raw, started)
        out, err = said.out.encode("utf-8", "replace"), said.err.encode("utf-8", "replace")
        send(writer, _HEAD.pack(said.code, len(out), len(err)) + out + err)
        os.close(writer)
        _let_go(RECORD_SECONDS)
        if said.body:
            keep(said.verdict, said.body)
    finally:
        os._exit(0)


def _whole_answer(reader: int, deadline: float) -> tuple[tuple[int, str, str] | None, bool]:
    """The fork's answer (None when it sent none whole), and whether *deadline* came first."""
    data, wanted = b"", _HEAD.size
    while len(data) < wanted:
        ready, _, _ = select.select([reader], [], [], max(0.0, deadline - time.time()))
        if not ready:
            return None, True
        chunk = os.read(reader, 65536)
        if not chunk:
            return None, False
        data += chunk
        if len(data) >= _HEAD.size:
            wanted = _HEAD.size + sum(_HEAD.unpack(data[:_HEAD.size])[1:])
    code, out, _err = _HEAD.unpack(data[:_HEAD.size])
    text = data[_HEAD.size:wanted]
    return (code, text[:out].decode("utf-8", "replace"), text[out:].decode("utf-8", "replace")), False


def judge_apart(event: str, body: dict, deadline: float):
    """:func:`judge_here.judge_here` in a process of its own, answered by *deadline* whatever it does. Raises OSError
    when no process can be started (``runner.decide`` then refuses a tool call). WHY broken only when a second, fresh
    process says so too: an upgrade swaps the plugin's folder, and a load under way then is half old, half new."""
    from judge_here import NOT_CHECKED_IN_TIME, Verdict
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8", "surrogatepass")
    for _load in range(LOADS):
        lines, late = _one_judgement(raw, deadline)
        answer = _answer(lines)
        if lines[:1] != [BROKEN] and not (answer and answer.get("broken")):
            break
    else:
        sys.stderr.write(UNCHECKED)
        return Verdict({}, unrecorded=True)   # broken Blackbox: fail open
    if answer is not None:
        return Verdict(answer["answer"], unrecorded=not answer.get("recorded"))
    sys.stderr.write("Blackbox: the check did not finish in time on this computer.\n" if late else "Blackbox: the check ended without an answer.\n")
    if event != "pre_tool":
        return Verdict({}, late=late, unrecorded=True)
    return Verdict({"decision": "block", "message": NOT_CHECKED_IN_TIME if late else ENDED}, late=late, unrecorded=True)


def _one_judgement(raw: bytes, deadline: float) -> tuple[list, bool]:
    """What one fresh judgement process says of the event *raw* (:func:`_lines`); it is ended when that is no answer."""
    child = subprocess.Popen([*_PYTHON, os.path.abspath(__file__), str(deadline)], stdin=subprocess.PIPE,  # health: allow HX011 -- our own file, the running interpreter
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    threading.Thread(target=_feed, args=(child.stdin, raw), daemon=True).start()   # health: allow HX012 -- stdlib-only runner: no profile scope to carry
    lines, late = _lines(child.stdout.fileno(), deadline)
    if _answer(lines) is None:
        child.kill()
    return lines, late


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
    answer, record = ({}, None) if isinstance(outcome[0], BaseException) else outcome[0]
    if not answer:   # fail open: genuine breakage never stops the agent
        sys.stderr.write(UNCHECKED)
    return judge_here.Verdict(answer, record, unrecorded=True)


def plugin_folder() -> tuple | None:
    """Which folder the plugin's path names now (None: none); another one after an upgrade put the new version there."""
    try:
        found = os.stat(str(_judge_here_module()._where().get("plugin") or ""))
    except OSError:
        return None
    return found.st_dev, found.st_ino


def whole(answer: dict, folder: tuple | None) -> None:
    """Raise when *answer* lets the call go on and the plugin is no longer the *folder* its load began in. WHY: a check
    whose late import met the other version is skipped, not raised, so an "allow" from a mixed load proves nothing."""
    if answer.get("decision") != "block" and plugin_folder() != folder:
        raise ImportError("the plugin was replaced while it was in use")


def _judge_here_module():
    if __package__:
        from . import judge_here
    else:
        import judge_here
    return judge_here


def _main() -> None:
    """The judgement's process: load the plugin and say so, then read the event, judge it, answer in one line, record."""
    ends_by(float(sys.argv[1]) if len(sys.argv) > 1 else time.time())
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.dont_write_bytecode = not os.access(sys.path[0], os.W_OK)   # as in runner.py; the sandbox closes the plugin's folder with it
    import judge_here
    out = os.dup(1)   # ours alone: what the plugin prints never mixes with the answer
    os.dup2(os.open(os.devnull, os.O_RDWR), 1)
    folder = plugin_folder()
    try:
        events = judge_here.load_events()
    except Exception:   # health: allow BLE001 -- a plugin that does not load is broken, whatever the reason
        events = None
    os.write(out, (BROKEN if events is None else READY) + b"\n")
    if events is None:
        return
    body = json.loads(sys.stdin.buffer.read().decode("utf-8", "surrogatepass"))
    try:
        answer, record = judge_here.judged_with(events, body)
        whole(answer, folder)
    except Exception as broken:   # health: allow BLE001 -- a plain call fails too (events.judge), or a mixed load
        send(out, json.dumps({"answer": {}, "broken": type(broken).__name__}).encode() + b"\n")
        return
    records = record is not None and judge_here.records_here()
    send(out, json.dumps({"answer": answer, "recorded": records}, default=str).encode() + b"\n")
    os.close(out)
    _let_go(judge_here.RECORD_SECONDS)
    if records:
        record()


if __name__ == "__main__":
    _main()
