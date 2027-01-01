"""Whether a tool call does nothing but take token approvals BACK.

Taking an approval back is the way out after a bad one, so it must not be refused as a new approval. Giving one must
never pass as taking one back, so only a call that is read WHOLE and for certain counts: a shell tool's command that is
one or more plain ``cast send`` commands and nothing else, each of which

* sets ``approve`` to 0 on a contract known to be an ERC-20 token (:mod:`.known_tokens`), or approves the zero address
  (what clears one NFT's approval);
* or switches ``setApprovalForAll`` off, or sends an EIP-2612 ``permit`` of 0.

Everything else is an approval like any other: script code and signed messages (what a name in them stands for is not
certain), another command beside it, an option this reader does not know, an unquoted variable, a pipe, a comment.
``increaseAllowance`` by 0 changes nothing and is not taking back.

Pure function over the tool call.

Usage::

    read("terminal", {"command": "cast send 0xA0b8…eB48 'approve(address,uint256)' 0xdead… 0"})
    # -> (TakenBack(spender="0xdead…", kind="approve"),)
    read("terminal", {"command": "cast send 0xA0b8…eB48 'approve(address,uint256)' 0xdead… 5"})   # -> None
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from itertools import pairwise
from typing import Any, Optional

from .approval_calls import APPROVAL_CALLS, EVM_ADDRESS, ApprovalCall, signature_key
from .chains import UNREADABLE as UNKNOWN_CHAIN, chains_of_options
from .known_tokens import is_known_token


@dataclass(frozen=True)
class TakenBack:
    """One approval taken back: from whom (a lower-case address) and its ``kind`` (see :class:`.approval_calls.Approval`)."""

    spender: str
    kind: str


#: The address nobody holds.
_NOBODY = "0x" + "0" * 40
#: Shells whose words read as below (PowerShell continues a line differently).
_SHELL_TOOLS = frozenset({"terminal", "shell", "bash", "run_command", "exec", "command"})
#: What else such a call may hold, none of it run: a plain value only, but for the description, which is words.
_OTHER_ARGUMENTS = frozenset({"description", "timeout", "run_in_background", "background", "workdir", "cwd"})
_PLAIN_VALUE = re.compile(r"[\w ./:-]*")
_MAX_COMMAND = 10_000
#: The whole grammar: a word (single quotes, double quotes, one quoted variable, bare), blanks, the end of a command.
_TOKEN = re.compile(r"""
      (?P<blank>[ \t]+(?:\\\n[ \t]*)*)
    | (?P<end>;|&&|\n)
    | (?: '(?P<single>[^'\n]*)' | "(?P<double>[^"\\$`!\n]*)" | "(?P<variable>\$\w+|\$\{\w+\})" | (?P<bare>[\w./:@%+,=-]+) )
      (?=[ \t\n;]|&&|\Z)""", re.VERBOSE | re.ASCII)
#: The ``cast send`` options that change neither the contract nor the call.
_VALUE_OPTIONS = frozenset({"--rpc-url", "--chain", "--chain-id", "--private-key", "--from", "--gas-limit", "--gas-price",
                            "--priority-gas-price", "--nonce", "--keystore", "--account", "--password", "--password-file",
                            "--confirmations", "--timeout"})
_CHAIN_OPTIONS, _RPC_OPTIONS = frozenset({"--chain", "--chain-id"}), frozenset({"--rpc-url"})
_FLAGS = frozenset({"--legacy", "--json", "--async", "--ledger", "--trezor", "--unlocked", "--interactive"})
_ZERO = re.compile(r"0+|0x0+")
#: A signature as ``cast`` reads it, whole. WHY the exact name: another case or spelling is another function.
_SIGNATURE = re.compile(r"(?:function )?(?:approve|setApprovalForAll|permit)\([a-z0-9]+(?: \w+)?(?:, ?[a-z0-9]+(?: \w+)?)*\)", re.ASCII)
_CALLS_BY_SELECTOR = {call.selector: signature for signature, call in APPROVAL_CALLS.items()}
#: A 32-byte word that holds an address.
_ADDRESS_WORD = re.compile(r"0{24}([0-9a-f]{40})")
#: The calls a 0 (or ``false``) takes back for certain on any contract.
_CERTAIN = {"setapprovalforall(address,bool)", "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"}
_APPROVE = "approve(address,uint256)"
#: A signature that calls its number a token's: then a 0 is token number 0.
_TOKEN_NUMBER = re.compile(r"token_?id", re.IGNORECASE)
#: A variable among the words: it may stand in an option's value, nowhere else.
_VARIABLE = "\0"


def _commands(text: str) -> Optional[list[list[str]]]:
    """The words of each command in *text*, or None when any character of it is not of the plain grammar above."""
    commands: list[list[str]] = [[]]
    at = 0
    while at < len(text):
        token = _TOKEN.match(text, at)
        if token is None:
            return None
        at = token.end()
        if token.lastgroup == "end":
            commands.append([])
        elif token.lastgroup == "variable":
            commands[-1].append(_VARIABLE)
        elif token.lastgroup != "blank":
            commands[-1].append(token.group(token.lastgroup))
    return [command for command in commands if command]


def _positional(words: list[str]) -> Optional[list[str]]:
    """What ``cast send`` is given besides its options, or None when an option is not a known one."""
    out: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        name, equals, _value = word.partition("=")
        if word in _FLAGS or (equals and name in _VALUE_OPTIONS):
            index += 1
        elif word in _VALUE_OPTIONS:
            if index + 1 == len(words) or words[index + 1].startswith("-"):
                return None
            index += 2
        elif word.startswith("-") or word == _VARIABLE:
            return None
        else:
            out.append(word)
            index += 1
    return out


def _call(given: list[str]) -> Optional[tuple[str, ApprovalCall, list[str]]]:
    """The approval call *given* (``signature arguments…``, or its calldata) spells: its signature, its table entry and
    exactly its arguments. An address or a ``false`` in calldata is written out as one."""
    if len(given) > 1:
        signature, arguments = (signature_key(given[0]) or "") if _SIGNATURE.fullmatch(given[0]) else "", given[1:]
    else:
        data = given[0].lower()
        signature = _CALLS_BY_SELECTOR.get(data[2:10], "") if re.fullmatch(r"0x[0-9a-f]+", data) else ""
        arguments = [data[start:start + 64] for start in range(10, len(data), 64)]
        if any(len(argument) != 64 for argument in arguments):
            return None
        arguments = [_ADDRESS_WORD.sub(r"0x\1", argument) if "address" in kind else
                     "false" if "bool" in kind and _ZERO.fullmatch(argument) else argument
                     for argument, kind in zip(arguments, signature.partition("(")[2].split(","), strict=False)] \
            if len(arguments) == signature.count(",") + 1 else []
    if signature not in APPROVAL_CALLS or len(arguments) != signature.count(",") + 1:
        return None
    return signature, APPROVAL_CALLS[signature], arguments


def _options(words: list[str], names: frozenset[str]) -> list[str]:
    """The value of each option in *words* whose name is one of *names* (a variable is :data:`_VARIABLE`)."""
    after = [value for name, value in pairwise(words) if name in names]
    return after + [value for name, equals, value in (word.partition("=") for word in words) if equals and name in names]


def _on_a_known_token(contract: str, words: list[str]) -> bool:
    """Whether *contract* is a known token on the chain the command names; one that is named but not known, or two
    different ones, is no known token."""
    chains = chains_of_options(_options(words, _CHAIN_OPTIONS), [rpc for rpc in _options(words, _RPC_OPTIONS) if rpc != _VARIABLE])
    return len(chains) < 2 and UNKNOWN_CHAIN not in chains and is_known_token(contract, next(iter(chains), None))


def _taken_back(words: list[str]) -> Optional[TakenBack]:
    """What the command *words* takes back, or None when it is not certain that it only does that."""
    given = _positional(words[2:]) if words[:2] == ["cast", "send"] else None
    if not given or len(given) < 2 or not EVM_ADDRESS.fullmatch(given[0]):
        return None
    read_call = _call(given[1:])
    if read_call is None:
        return None
    signature, call, arguments = read_call
    spender, amount = arguments[call.spender_at].lower(), arguments[call.amount_at]
    if not EVM_ADDRESS.fullmatch(spender):
        return None
    nothing = amount == "false" if call.kind == "approve-all" else bool(_ZERO.fullmatch(amount))
    certain = signature in _CERTAIN or (signature == _APPROVE and not _TOKEN_NUMBER.search(given[1]) and _on_a_known_token(given[0].lower(), words))
    if (nothing and certain) or (signature == _APPROVE and spender == _NOBODY):
        return TakenBack(spender, call.kind)
    return None


def read(tool_name: str, args: Any) -> Optional[tuple[TakenBack, ...]]:
    """Every approval the tool call takes back when that is ALL it does (see the module doc), else None."""
    command = args.get("command") if isinstance(args, dict) else None
    if not isinstance(command, str) or len(command) > _MAX_COMMAND or (tool_name or "").lower() not in _SHELL_TOOLS:
        return None
    others = {key: value for key, value in args.items() if key != "command"}
    if not _OTHER_ARGUMENTS.issuperset(others) or any(
            key != "description" and not _PLAIN_VALUE.fullmatch(str(value)) for key, value in others.items()):
        return None
    found = [_taken_back(words) for words in _commands(command) or []]
    return tuple(found) if found and None not in found else None


__all__ = ["TakenBack", "read"]
