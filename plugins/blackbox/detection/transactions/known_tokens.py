"""Contracts known to be ERC-20 tokens, per chain.

WHY a list: tokens and NFT collections share the call ``approve(address,uint256)``. On a token its 0 takes an approval
back; on a collection it gives away token number 0. Nothing in the call says which contract it is, so only a contract
on this list is taken to be a token. One that is not listed costs a person a question, never a loss.

How each was checked (read-only ``eth_call`` on 2027-01-01, on two nodes of different operators that both named the
chain): ``symbol()``, ``decimals()`` and a ``totalSupply()`` above 0 answer, ``allowance(address,address)`` answers (a
collection has none), ``ownerOf(0)`` names nobody, and ``supportsInterface(0x80ac58cd)`` (ERC-721) does not say yes. To add
one, check it the same way; a question a node did not answer is not a pass.

Usage::

    is_known_token("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 1)      # True: USDC on Ethereum
    is_known_token("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", None)   # True: the call names no chain
    is_known_token("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 8453)   # False: not on that chain
"""

from __future__ import annotations

from typing import Optional

#: EIP-155 chain id -> the lower-case addresses of its known tokens.
KNOWN_TOKENS: dict[int, frozenset[str]] = {
    1: frozenset({
        "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",   # USDC
        "0xdac17f958d2ee523a2206206994597c13d831ec7",   # USDT
        "0x6b175474e89094c44da98b954eedeac495271d0f",   # DAI
        "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",   # WETH
        "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599",   # WBTC
        "0x514910771af9ca656af840dff83e8264ecf986ca",   # LINK
        "0x1f9840a85d5af5bf1d1762f925bdaddc4201f984",   # UNI
        "0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9",   # AAVE
        "0xae7ab96520de3a18e5e111b5eaab095312d7fe84",   # stETH
        "0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0",   # wstETH
        "0x95ad61b0a150d79219dcf64e1e6cc01f0b64c4ce",   # SHIB
        "0x6982508145454ce325ddbe47a25d4ec3d2311933",   # PEPE
        "0x4c9edd5852cd905f086c759e8383e09bff1e68b3",   # USDe
        "0x853d955acef822db058eb8505911ed77f175b99e",   # FRAX
        "0x6c3ea9036406852006290770bedfcaba0e23a0e8",   # PYUSD
        "0xd533a949740bb3306d119cc777fa900ba034cd52",   # CRV
        "0x9f8f72aa9304c8b593d555f12ef6589cc3a579a2",   # MKR
    }),
    10: frozenset({
        "0x0b2c639c533813f4aa9d7837caf62653d097ff85",   # USDC
        "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58",   # USDT
    }),
    8453: frozenset({
        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",   # USDC
        "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",   # cbBTC
        "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca",   # USDbC
    }),
    42161: frozenset({
        "0xaf88d065e77c8cc2239327c5edb3a432268e5831",   # USDC
        "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8",   # USDC.e
        "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9",   # USDT
        "0x82af49447d8a07e3bd95bd0d56f35241523fbab1",   # WETH
        "0x912ce59144191c1204e64559fe8253a0e49e6548",   # ARB
    }),
    43114: frozenset({
        "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",   # USDC
        "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7",   # USDt
        "0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7",   # WAVAX
    }),
}
_ON_ANY_CHAIN = frozenset().union(*KNOWN_TOKENS.values())


def is_known_token(address: str, chain: Optional[int]) -> bool:
    """Whether the contract at *address* (lower case) is a known ERC-20 token on *chain*, the EIP-155 id the call names,
    or None when it names none: an address here is its token's issuer's, whatever the chain."""
    return address in (_ON_ANY_CHAIN if chain is None else KNOWN_TOKENS.get(chain, frozenset()))
