"""The SDK the install bundles accepts the engine the same install runs (Lina's live proof of U2, HIGH): a bundled
SDK whose minimum is above its own tree's engine version refuses that engine — every OpenClaw call refused, every
CLI command through the SDK failing — so the minimum is never above it. Both clients name the same minimum. The
release bump (Rhea's) raises both together; this guard keeps them in step.
"""

from __future__ import annotations

import re
from pathlib import Path

from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def test_the_bundled_sdks_minimum_is_never_above_its_own_engine():
    engine_version = load_blackbox("kernel.constants").__version__
    python_minimum = load_blackbox("kernel.bundled_sdk").client().MIN_ENGINE_VERSION
    ts = (REPO / "plugins/blackbox/sdk/typescript/src/client.ts").read_text(encoding="utf-8")
    ts_minimum = re.search(r'MIN_ENGINE_VERSION = "([^"]+)"', ts).group(1)
    assert python_minimum == ts_minimum, (python_minimum, ts_minimum)
    assert _version(python_minimum) <= _version(engine_version), (python_minimum, engine_version)
