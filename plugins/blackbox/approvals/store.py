"""Pending approvals of changes that turn protection DOWN, and the paired companion app's key.

A change that weakens protection is not applied when it is asked for: it is HELD here and a
paired companion app asks the person in a native dialog. The app proves the answer with a
key only it holds — an HMAC-SHA256 over the answer, the request id, the route and the exact body
— so a program that can call the dashboard (an agent that got hold of its token) cannot approve
its own request. An approved request is applied when the same body is sent again to the same
route, once, within :data:`USE_WINDOW_SECONDS`, and means the same whole change (:func:`meaning_of`).

The key is paired once per dashboard run. The FIRST key is itself a change that turns protection
down (it can approve every later weakening), so it is held like one: :meth:`Approvals.hold_pair`
holds it and :meth:`Approvals.pair` accepts it only once the person confirmed that held request
with the system's password prompt or ``blackbox approve`` (root-written proof). WHY: the dashboard
token is handed to any loopback client, so an agent's own program holds it too; trust-on-first-use
let that program pair a key of its own and approve its own Block → Audit (scorecard M-A7). A later
key (the app relaunched with a fresh per-launch key) is accepted with a proof made with the key held
now — and the requests already waiting keep waiting for the new app to show them. The app keeps its
current key where only it can read it.

Pattern: **State** — each held request is ``pending`` → ``approved`` → used (gone), or denied /
expired (gone).

Usage::

    store = Approvals()
    caller = store.companion.caller(program, pid, started, started_of)   # the asking process (``.companion``)
    first = store.hold_pair(key_hex, caller=caller)       # the app, at launch: held for the person
    store.approve_confirmed(first.id)                     # the person's password (or blackbox approve)
    store.pair(key_hex, caller=caller)                    # now accepted (and its program pinned)
    held = store.hold("/api/settings", body, ["Switch from Block to Audit mode"])
    store.answer(held.id, approve=True, proof=sign(key, answer_message("approve", held)), caller=caller)
    store.consume("/api/settings", body)                  # True once: the change may be applied
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from ..kernel.canonical_json import canonical_json
from .companion import Caller, CompanionPin

#: How long a held request waits for the person's answer.
APPROVAL_TTL_SECONDS = 300
#: How long an approved request may take to be sent again and applied.
USE_WINDOW_SECONDS = 120
#: Held requests kept at once (an agent repeating a request cannot grow this).
MAX_HELD = 20
#: The companion app's key length, in bytes.
KEY_BYTES = 32
#: The route a first pairing is held under (the dashboard's pairing route), with its key as the body.
PAIRING_ROUTE = "/api/companion/approvals/pair"
#: What the person is asked to confirm for a first pairing.
PAIR_REASON = "Pair a companion app: it will be able to approve changes that turn protection down"
#: What the person is asked to confirm when the paired app comes back signed with another certificate (DEC-317).
REPIN_REASON = "A companion app signed with a different certificate asks to replace the paired one"
#: Hex digits of a key's fingerprint the person compares (64 bits: no key can be ground to match).
FINGERPRINT_HEX = 16
#: Where a held request is (:meth:`Approvals.state`).
WAITING, APPROVED, GONE = "waiting", "approved", "gone"


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign(key: bytes, message: str) -> str:
    """The proof the companion app sends: HMAC-SHA256 of *message* with its key, as hex."""
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


class PrivacyReason(str):
    """A reason that is a privacy choice (keeping prompt text, sharing reports), not a loosening of
    protection — so a companion app can word its dialog as one without matching the text (FIX-0607, KI-550).
    A plain ``str`` everywhere else."""


def meaning_of(reasons: Sequence[str], saved: object = None) -> str:
    """The digest of what a change means as judged now: every reason with ALL its values (``display_safety.Worded``), and *saved*,
    what the settings writer would store (paths resolved). Compared after the person's yes; only the
    digest is kept, because *saved* may hold a secret."""
    whole = [getattr(reason, "whole", str(reason)) for reason in reasons]
    return hashlib.sha256(canonical_json([whole, saved]).encode("utf-8")).hexdigest()


#: What a held change is: a loosening of protection, or a privacy choice the person makes.
PROTECTION, PRIVACY = "protection", "privacy"


def kind_of(reasons: tuple[str, ...] | list[str]) -> str:
    """:data:`PRIVACY` when every one of *reasons* is a :class:`PrivacyReason`, else
    :data:`PROTECTION` (a mixed change is worded the stricter way)."""
    return PRIVACY if reasons and all(isinstance(reason, PrivacyReason) for reason in reasons) else PROTECTION


def privacy(judge):
    """*judge* (a section judge) with every reason it gives marked a :class:`PrivacyReason`."""
    def judged(value):
        return [PrivacyReason(reason) for reason in judge(value)]
    return judged


@dataclass
class Held:
    """One change waiting for the person: what it is (``reasons``, shown in the dialog) and the
    exact request it was (route + body digest), so only THAT change can be applied with it."""

    id: str
    route: str
    body_sha256: str
    reasons: tuple[str, ...]
    created: float
    approved_at: Optional[float] = None
    #: :data:`PROTECTION` or :data:`PRIVACY` (:func:`kind_of` its reasons when it was held).
    kind: str = PROTECTION
    #: :func:`meaning_of` the change when it was held ("" when the caller compares route and body only).
    meaning: str = ""

    def as_json(self) -> dict[str, object]:
        return {"id": self.id, "route": self.route, "body_sha256": self.body_sha256, "kind": self.kind,
                "reasons": [str(reason) for reason in self.reasons], "created": self.created,
                "approved": self.approved_at is not None}


def answer_message(verb: str, held: Held) -> str:
    """What the app signs to answer *held*: ``<approve|deny>:<id>:<route>:<body sha256>``."""
    return f"{verb}:{held.id}:{held.route}:{held.body_sha256}"


def pair_message(new_key_hex: str) -> str:
    return f"pair:{new_key_hex}"


def fingerprint(key: bytes) -> str:
    """A key's short fingerprint as the person reads it (``ab12-cd34-ef56-7890``): the first
    :data:`FINGERPRINT_HEX` hex digits of its SHA-256. The companion app shows the same one, so the
    person confirms the pairing of THEIR app's key."""
    digits = hashlib.sha256(key).hexdigest()[:FINGERPRINT_HEX]
    return "-".join(digits[index:index + 4] for index in range(0, FINGERPRINT_HEX, 4))


def _key(key_hex: str) -> Optional[bytes]:
    """*key_hex* decoded, or None when it is not a :data:`KEY_BYTES`-byte key in hex."""
    try:
        key = bytes.fromhex(key_hex)
    except (TypeError, ValueError):
        return None
    return key if len(key) == KEY_BYTES else None


class Approvals:
    """The held requests and the paired key, for one dashboard run (memory only, thread-safe)."""

    def __init__(self, clock: Callable[[], float] = time.time, companion: Optional[CompanionPin] = None) -> None:
        self._clock = clock
        #: The program a pairing or an answer must come from (:mod:`.companion`, Strategy).
        self.companion = companion or CompanionPin()
        self._lock = threading.Lock()
        self._key: Optional[bytes] = None
        self._held: OrderedDict[str, Held] = OrderedDict()
        self._prompted: set[str] = set()   # requests that already raised the system prompt
        self._terminal_claims: set[str] = set()   # requests whose one claim was a terminal challenge
        self._challenges: dict[str, str] = {}   # request id -> its terminal challenge (``challenge``)
        self._denied: OrderedDict[str, None] = OrderedDict()   # the newest requests the person refused (``denied``)

    # ------------------------------------------------------------------ pairing

    def paired(self) -> bool:
        return self._key is not None

    def pair(self, key_hex: str, proof: str = "", *, caller: Caller) -> bool:
        """Accept *key_hex* as the app's key: the first one once the person confirmed it
        (:meth:`hold_pair`, then a confirmation; used once), or a new one signed with the current
        key (``sign(current, pair_message(key_hex))``). Held requests KEEP waiting across a new key:
        the app relaunched (a fresh per-launch key, proven by the old one) shows them again and its
        answers are checked against the new key. WHY: dropping them (until 2026-11-21) silently
        cancelled a weakening request the person had not yet answered whenever the app restarted
        while the dashboard kept running — the requester was never told. An APPROVED request also
        stays usable within its window: the person's answer was already given.

        Where apps are pinned (``caller.enforced``, :mod:`.companion`) a key the person confirmed pins *caller*'s program;
        else only that program pairs (after a restart unasked, DEC-316). Another is refused and raised (``companion.alarm``)."""
        key = _key(key_hex)
        if key is None:
            return False
        refused, body = "", key.hex().encode()
        with self._lock:
            self._expire()
            if self._key is not None and not hmac.compare_digest(str(proof), sign(self._key, pair_message(key_hex))):
                return False
            confirmed = self._approved(PAIRING_ROUTE, body, caller.held_as) is not None   # held for THIS app (AO2)
            if not caller.enforced:
                if self._key is None and not self._take_approved(PAIRING_ROUTE, body):
                    return False
            elif confirmed and caller.identity is not None:
                self.companion.save(caller.identity)   # the person confirmed this key from this program
                self._take_approved(PAIRING_ROUTE, body, caller.held_as)
            elif caller.holds is not True:
                if self._key is None and self._approved(PAIRING_ROUTE, body, None) is None:
                    return False   # not the pinned app, and nothing confirmed: the route holds it for the person
                refused = "a pairing from a program that is not the pinned companion app"
            if not refused:
                self._key = key
                self._prompted.clear()   # the new app may raise each request's prompt again
        if refused:
            self.companion.alarm(caller.program, refused)
            return False
        return True

    def hold_pair(self, key_hex: str, proof: str = "", *, caller: Caller) -> Optional[Held]:
        """Hold a pairing of *key_hex* for the person: a FIRST one (no *proof*), or once a key is paired a new key it
        proves from a program that is not the pinned app (a re-signed build, DEC-317). Where apps are pinned it is bound
        to *caller*'s identity, never held for one that could not be read (AO2). None: not a key, or the proof does
        not fit. Keyed on the decoded key, so two spellings of one key are one request (LES-105)."""
        key, current = _key(key_hex), self._key
        if key is None or (caller.enforced and caller.identity is None):
            return None
        if current is None:
            if proof:
                return None
            reason = PAIR_REASON
        elif not hmac.compare_digest(str(proof), sign(current, pair_message(key_hex))):
            return None
        else:
            reason = REPIN_REASON
        return self.hold(PAIRING_ROUTE, key.hex().encode(), [f"{reason} (key {fingerprint(key)}{caller.shown})"],
                         meaning=caller.held_as)

    def contested(self, request_id: str) -> bool:
        """True when *request_id* is a pairing and ANOTHER key's or another app's waits beside it. WHY none is
        confirmed then: one password prompt can not tell the person's app from a program's key held next to it
        (review of FIX-0853); the person closes the app they do not know and the other's request expires."""
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            return held is not None and held.route == PAIRING_ROUTE and any(
                other.route == PAIRING_ROUTE and (other.body_sha256, other.meaning) != (held.body_sha256, held.meaning)
                for other in self._held.values())

    # ------------------------------------------------------------------ requests

    def hold(self, route: str, body: bytes, reasons: list[str], meaning: str = "") -> Held:
        """Hold the change. The same route, body and *meaning* (:func:`meaning_of`) already waiting is the
        same request; a body that means something else now is a request of its own."""
        digest = body_digest(body)
        with self._lock:
            self._expire()
            for held in self._held.values():
                if held.route == route and held.body_sha256 == digest and held.approved_at is None and held.meaning == meaning:
                    return held
            held = Held(secrets.token_hex(12), route, digest, tuple(reasons), self._clock(), kind=kind_of(reasons), meaning=meaning)
            self._held[held.id] = held
            while len(self._held) > MAX_HELD:
                self._held.popitem(last=False)
            return held

    def waiting(self) -> list[Held]:
        """The requests still waiting for an answer, oldest first."""
        with self._lock:
            self._expire()
            return [held for held in self._held.values() if held.approved_at is None]

    def state(self, request_id: str) -> str:
        """Where *request_id* is: :data:`WAITING` for the person, :data:`APPROVED` (send the same
        change again to apply it, within :data:`USE_WINDOW_SECONDS`) or :data:`GONE` (refused,
        expired, already used or never held). A page that held a change polls this and sends it
        again once approved, so the person does not have to press twice (owner decision 7)."""
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None:
                return GONE
            return APPROVED if held.approved_at is not None else WAITING

    def answer(self, request_id: str, approve: bool, proof: str, *, caller: Caller) -> bool:
        """The person's answer, as signed by the app. False for an unknown, expired or
        already-answered request, an unpaired store, or a proof that does not match — and, where apps
        are pinned, for an answer from any program but the pinned one (raised through ``companion.alarm``)."""
        if caller.enforced and caller.holds is not True:
            self.companion.alarm(caller.program, "an answer from a program that is not the pinned companion app")
            return False
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None or self._key is None:
                return False
            expected = sign(self._key, answer_message("approve" if approve else "deny", held))
            if not hmac.compare_digest(str(proof), expected):
                return False
            if approve:
                held.approved_at = self._clock()
            else:
                del self._held[held.id]
                self._denied[held.id] = None
                while len(self._denied) > MAX_HELD:
                    self._denied.popitem(last=False)
            return True

    def get(self, request_id: str) -> Optional[Held]:
        """The change *request_id* while it is held (waiting or approved), else None."""
        with self._lock:
            self._expire()
            return self._held.get(str(request_id))

    def denied(self, request_id: str) -> bool:
        """True when the person refused *request_id* (the newest :data:`MAX_HELD` refusals are remembered), so a
        caller can tell "they said no" from "it expired" — both are :data:`GONE` to :meth:`state`."""
        with self._lock:
            return str(request_id) in self._denied

    def approve_confirmed(self, request_id: str) -> bool:
        """Approve *request_id* after the system's password prompt was passed (:mod:`.system_prompt`;
        claim the prompt first with :meth:`mark_prompted`). False for an unknown, expired or
        already-approved request."""
        if self.contested(request_id):
            return False
        with self._lock:
            self._expire()
            held = self._held.get(str(request_id))
            if held is None or held.approved_at is not None:
                return False
            held.approved_at = self._clock()
            return True

    def challenge(self, request_id: str) -> Optional[str]:
        """A one-time challenge for confirming *request_id* from the person's own terminal
        (:mod:`.terminal`): claims its one prompt, like :meth:`mark_prompted`. None when it was
        already asked, or is unknown."""
        with self._lock:
            # A retry at the person's terminal after a wrong sudo password (FIX-0608, KI-709): the earlier
            # challenge was never proved, and a new one still needs root to write it — so it is
            # issued again instead of locking the person out until the request expires. The ONE
            # prompt rule stays for the system's password dialog (mark_prompted from elsewhere).
            again = str(request_id) in self._terminal_claims and str(request_id) in self._held
        if not again and not self.mark_prompted(request_id):
            return None
        with self._lock:
            self._expire()
            if str(request_id) not in self._held or self._held[str(request_id)].approved_at is not None:
                return None
            nonce = secrets.token_hex(16)
            self._challenges[str(request_id)] = nonce
            self._terminal_claims.add(str(request_id))
            return nonce

    def confirm_from_terminal(self, request_id: str, proved: Callable[[str, str], bool]) -> bool:
        """Approve *request_id* when *proved(request_id, its challenge)* — root wrote the challenge."""
        with self._lock:
            nonce = self._challenges.pop(str(request_id), "")
        return bool(nonce) and proved(str(request_id), nonce) and self.approve_confirmed(request_id)

    def mark_prompted(self, request_id: str) -> bool:
        """Claim the one system prompt *request_id* may raise (False: already asked, or unknown)."""
        with self._lock:
            self._expire()
            if str(request_id) not in self._held or str(request_id) in self._prompted:
                return False
            self._prompted.add(str(request_id))
            return True

    def release_prompt(self, request_id: str) -> None:
        """Give back *request_id*'s claim when its system prompt could not be shown (BB-025): no
        attempt was made, so the terminal (or a later prompt) may still confirm it."""
        with self._lock:
            self._prompted.discard(str(request_id))

    def consume(self, route: str, body: bytes, meaning: str = "") -> bool:
        """True ONCE for an approved request with this route, exact body and *meaning* (then it is
        gone): an approval covers the whole change as it was judged when the person was asked."""
        with self._lock:
            self._expire()
            return self._take_approved(route, body, meaning)

    def _approved(self, route: str, body: bytes, meaning: Optional[str] = "") -> Optional[Held]:
        """The approved request for *route* + *body* + *meaning* (None: any) waiting to be used, or None (hold the lock)."""
        digest = body_digest(body)
        return next((held for held in self._held.values() if held.approved_at is not None and held.route == route
                     and held.body_sha256 == digest and meaning in (None, held.meaning)), None)

    def _take_approved(self, route: str, body: bytes, meaning: str = "") -> bool:
        """Remove and report the approved request for *route* + *body* (hold the lock)."""
        held = self._approved(route, body, meaning)
        if held is not None:
            del self._held[held.id]
        return held is not None

    def _expire(self) -> None:
        now = self._clock()
        for held in list(self._held.values()):
            limit = held.approved_at + USE_WINDOW_SECONDS if held.approved_at is not None else held.created + APPROVAL_TTL_SECONDS
            if now > limit:
                del self._held[held.id]
        self._prompted &= set(self._held)
        self._terminal_claims &= set(self._held)
