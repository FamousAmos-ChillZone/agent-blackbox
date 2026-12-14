"""Linux: the place the Linux Engineer fills — when the dashboard's systemd unit is active and this process is
not the unit's own (no ``INVOCATION_ID``), restart it through systemd and answer ``HANDED``. Until then it says
so (LES-160)."""

from __future__ import annotations


def start_through_service(port: int) -> str:
    return "run-here: the systemd hand-over is not written yet"


__all__ = ["start_through_service"]
