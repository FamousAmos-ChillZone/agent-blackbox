"""A mainnet node takes no curator root from an environment variable.

Security finding (LOOP-002 cycle 15, map N8: graph sync and ruleset integrity, trust on first use).
A curator root signs the key manifest; the manifest's curator keys sign revocations, and a
revocation withdraws a verified rule on every refresh path (``ruleset.curator_tier``: it reduces
enforcement, so it always applies). ``kernel.constants.CURATOR_ROOT_KEYS`` says only "unlisted
(sandbox) networks" accept roots from ``BLACKBOX_CURATOR_ROOT_KEYS``. But that table is empty until
the root ceremony, and ``kernel.signing.trust_anchors.RootPins.for_environment`` takes the variable
for ANY network it does not list: today, mainnet too, where every real install runs
(``scripts/blackbox-install.sh``: ``mainnet-base`` by default; the node reports its network id).
So whoever sets that variable in a process that refreshes the ruleset chooses who may revoke
Umanitek's verified rules. The hooks refuse the plain spellings, but a Python one-liner that builds
the name in pieces and starts ``hermes blackbox sync`` passes them (cycle 15 probe). The trust anchor
should not hang on a process's environment at all on a production network.

Contract: for a mainnet network id (by the node's chain id or the installer's name), a well-formed
key in the variable is not a trusted root, with or without pins. A test network still takes it.
Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel.signing import trust_anchors

ROOT = "ab" * 32
ENV = {"BLACKBOX_CURATOR_ROOT_KEYS": ROOT}
#: Mainnet ids as a node reports them (chain ids) and as the installer names them.
MAINNETS = ("base:8453", "gnosis:100", "otp:2043", "mainnet-base", "mainnet-gnosis")


@pytest.mark.parametrize("network", MAINNETS)
def test_a_mainnet_takes_no_root_from_the_environment(network):
    assert ROOT not in trust_anchors.RootPins.for_environment(network, ENV).keys, \
        f"{network}: a root from BLACKBOX_CURATOR_ROOT_KEYS is trusted on a production network"
    assert ROOT not in trust_anchors.trusted_roots(network, ENV)


def test_a_test_network_still_takes_the_variable():
    assert ROOT in trust_anchors.RootPins.for_environment("base:84532", ENV).keys


@pytest.mark.parametrize("network", MAINNETS + ("Mainnet-Base ", "mainnet-otp"))
def test_curation_on_a_mainnet_is_never_a_sandbox(network):
    """The same rule decides curate's sandbox mode (a locally held root key, the sandbox consent
    path): an unpinned mainnet is production, not a development setup."""
    from plugins.blackbox.curate.context import is_sandbox
    from plugins.blackbox.kernel.signing.authority import Authority
    from types import SimpleNamespace
    assert not trust_anchors.environment_roots_allowed(network)
    assert not is_sandbox(Authority.VERIFIED, SimpleNamespace(context_graph_id="g"), network)


@pytest.mark.parametrize("network", ("base:84532", "testnet", "sandbox-network", "otp:20430"))
def test_a_development_network_is_still_a_sandbox(network):
    from plugins.blackbox.curate.context import is_sandbox
    from plugins.blackbox.kernel.signing.authority import Authority
    from types import SimpleNamespace
    assert trust_anchors.environment_roots_allowed(network)
    assert is_sandbox(Authority.VERIFIED, SimpleNamespace(context_graph_id="g"), network)
