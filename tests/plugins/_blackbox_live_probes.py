"""pytest plugin: hand ``BLACKBOX_LIVE_PROBES=1`` to a test process whose environment the runner wiped.

``scripts/run_tests.sh`` starts every test with a clean environment and forwards only its own list of names, so the
switch never arrived and live tests skipped inside a run that read as green. The runner does forward pytest arguments:
``plugins/blackbox/devtools/run_targeted.py`` adds ``-p tests.plugins._blackbox_live_probes`` when the person set the
switch. pytest imports a ``-p`` plugin before it collects a test file, so a ``skipif`` read at import sees it too.

Never load this from a conftest: the live tests act on the machine they run on (test VMs only).
"""
import os

os.environ["BLACKBOX_LIVE_PROBES"] = "1"
