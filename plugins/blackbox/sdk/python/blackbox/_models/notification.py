"""The engine SDK's notification screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/notification_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class NotificationPolicy(_Record):
    """The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person."""

    enabled: bool = True  #: Whether Blackbox shows notifications at all; false turns every notice off.
    security: bool = True  #: Whether security notices are shown: refusals, flags, root use, unprotected agents and shield alerts.
    lifecycle: bool = False  #: Whether a notice is shown when an agent or sub-agent starts, ends or waits for the person.
    digest: bool = False  #: Whether a one-line summary of what a session did is shown when it ends.
    watched: bool = True  #: Whether a notice is shown when a new file arrives in a folder File Shield watches.
    details: bool = False  #: Whether notices show their detail (for a finding, its title and evidence); false keeps lock-screen-safe text only.
    quiet_hours: str = ''  #: Quiet hours as "HH:MM-HH:MM" in local time, when only critical security notices show; "" for none.
    per_minute: int = 6  #: The most notices shown in one minute from each source (1 to 60); the rest are summed into one.
    muted_agents: tuple[str, ...] = ()  #: The ids of the agents whose notices are never shown.
    digest_minutes: int = 0  #: Minutes between session summaries while a session runs (0 to 720); 0 means only at its end.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationPolicyChange(_Record):
    """A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720."""

    enabled: Optional[bool] = None  #: Turn all notices on or off; null leaves it, and off waits for the person.
    security: Optional[bool] = None  #: Turn security notices on or off; null leaves it, and off waits for the person.
    lifecycle: Optional[bool] = None  #: Turn agent start, end and waiting notices on or off; null leaves it as it is.
    digest: Optional[bool] = None  #: Turn session summaries on or off; null leaves it as it is.
    watched: Optional[bool] = None  #: Turn notices of new files in watched folders on or off; null leaves it as it is.
    details: Optional[bool] = None  #: Show each notice's detail (for a finding, its title and evidence) or not; null leaves it as it is.
    quiet_hours: Optional[str] = None  #: Quiet hours as "HH:MM-HH:MM" in local time, "" for none; null leaves them as they are.
    per_minute: Optional[int] = None  #: The most notices a minute from each source, 1 to 60; null leaves it as it is.
    muted_agents: Optional[tuple[str, ...]] = None  #: The whole list of agent ids never shown; null leaves it, and muting an agent waits for the person.
    digest_minutes: Optional[int] = None  #: Minutes between session summaries while it runs, 0 to 720; null leaves it as it is.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Notice(_Record):
    """One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it)."""

    id: str = ""  #: A stable id for the thing the notice reports; a second sighting of the same thing is not added again.
    seq: int = 0  #: The notice's place in the feed, counting up from 1.
    at: float = 0.0  #: When it happened, in seconds since 1970.
    category: str = ''  #: The notice's category: security, lifecycle, digest or watched.
    kind: str = ''  #: What happened in one word, such as flagged, stopped or running-as-root.
    level: str = ''  #: How serious it is: info, warning or critical.
    title: str = ''  #: The notice's lock-screen-safe title; it never holds a path, command, prompt or address.
    body: str = ''  #: The notice's lock-screen-safe text; it never holds a path, command, prompt or address.
    detail: str = ''  #: For a finding, its title and evidence joined by a dash; otherwise a shield alert's detail, an unprotected run's reason or a hooks-off problem.
    agent: str = ''  #: The id of the agent involved, such as claude-code; "" when no agent is involved.
    agent_name: str = ''  #: The agent's name on the screen; "" when no agent is involved.
    instance: str = ''  #: The key of the agent instance a click on the notice opens; "" when none.
    project: str = ''  #: The name of the project folder the agent worked in; "" when none.
    deliver: bool = True  #: Whether the policy lets the notice reach the screen; false when it is held back but kept in the history.
    held: str = ''  #: Why it is held back: quiet-hours, muted or rate; "" when it is shown.
    delivery: str = ''  #: What the engine's own notifier made of it: delivered, fallback or not-shown; "" when it did not take it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationFeed(_Record):
    """The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers)."""

    _NESTED: ClassVar[dict[str, type]] = {"notices": Notice}

    top: int = 0  #: The newest notice's seq; 0 when the feed is empty.
    delivered: int = 0  #: The seq up to which a deliverer has shown the feed.
    holder: str = ''  #: Who holds the delivery lease; "" when the engine's own notifier delivers.
    notices: tuple[Notice, ...] = ()  #: The notices after the cursor asked for, oldest first.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LeaseRequest(_Record):
    """*holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile."""

    holder: str = ""  #: The name of the app that will show the notifications, at most 40 characters.
    seconds: float = 0.0  #: How long it will show them, at most 120 seconds; 0 gives the lease up.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationLease(_Record):
    """The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing."""

    holder: str = ''  #: Who holds the lease now; "" when it was given up.
    seconds: float = 0.0  #: The seconds granted.
    until: Optional[float] = None  #: When the lease runs out, in seconds since 1970; null when it was given up.
    delivered: int = 0  #: The feed's delivered cursor, the seq after which the holder starts showing.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class DeliveredMark(_Record):
    """The feed is shown up to *seq*."""

    seq: int = 0  #: The seq of the last notice shown.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class DeliveredCursor(_Record):
    """Where the delivered cursor is now: it moves forward only, and never past the feed's top."""

    delivered: int = 0  #: The seq up to which the feed is shown now; it only moves forward and never past the feed's top.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotifierState(_Record):
    """The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre."""

    kind: str = 'none'  #: The engine's own notifier: app (Blackbox's notifier app), fallback (the system's script notifier) or none.
    available: bool = False  #: Whether a notice from this notifier reaches the screen.
    permission: str = 'unknown'  #: The system's notification permission: authorized, denied, not-determined or unknown.
    detail: str = ''  #: One plain sentence about the notifier for the person.
    settings: str = ''  #: A link that opens the system's notification settings for Blackbox; "" when there is nothing to change.
    settings_label: str = ''  #: The words for the button that opens that link; "" when there is no link.
    can_ask: bool = False  #: Whether the system has not asked the person yet and Blackbox may ask now, from the person's click.
    screen_hidden: bool = False  #: Whether the screen is shared or mirrored, so a notification waits in the notification centre.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationDelivery(_Record):
    """What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence."""

    outcome: str = 'not-shown'  #: What became of it: delivered (the notification centre took it), fallback (the script notifier) or not-shown.
    detail: str = ''  #: One plain sentence saying what became of it.
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NotificationTest(_Record):
    """One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after."""

    _NESTED: ClassVar[dict[str, type]] = {"delivery": NotificationDelivery, "notifier": NotifierState}

    sent: bool = False  #: Whether the system took the test notification.
    delivery: NotificationDelivery = field(default_factory=NotificationDelivery)  #: What became of the test notification.
    notifier: NotifierState = field(default_factory=NotifierState)  #: The engine's own notifier's state after the test.
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["DeliveredCursor", "DeliveredMark", "LeaseRequest", "Notice", "NotificationDelivery", "NotificationFeed", "NotificationLease", "NotificationPolicy", "NotificationPolicyChange", "NotificationTest", "NotifierState"]
