"""Taking a token approval back is never read as giving one, and giving one is never read as taking it back.

``fixtures/approval_answers.json`` holds what the release before (6da000e046) answered to every form in ``STILL_GIVEN``:
none may get a milder answer. To add a form, run :func:`answer` on it there and add the result.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from plugins.blackbox.detection.transactions import taking_back
from plugins.blackbox.detection.transactions.approvals import approvals_in, detect_token_approvals
from plugins.blackbox.kernel import threat_ids
from plugins.blackbox.shields.trader import events, kinds

ANSWERS = Path(__file__).with_name("fixtures") / "approval_answers.json"
TOKEN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
UNKNOWN = "0x" + "77" * 20
S = "0x30f895a2c66030795131fb66cbad6a1f91461731"
NOBODY = "0x" + "0" * 40
SOL = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
MAX = str(2**256 - 1)
MAX_WORD = "f" * 64
APPROVE, INCREASE, FOR_ALL = "approve(address,uint256)", "increaseAllowance(address,uint256)", "setApprovalForAll(address,bool)"
PERMIT = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"
_ADDRESS = "0" * 24 + S[2:]


class _Listed:
    """A ruleset that lists S (and, for the approvals that name nobody, answers about every address)."""

    def __init__(self, source="public"):
        self.ioc = {threat_ids.ioc_identifier("wallet", S): {"source": source, "severity": "critical"}}


def _word(number: int) -> str:
    return f"{number:064x}"


def _permit(value, primary="Permit", message='{"spender":"%s","value":%s}', types='"types":{"Permit":[{"name":"value","type":"uint256"}]},'):
    return "cast wallet sign --data '{" + types + f'"primaryType":"{primary}","message":' + message % (S, json.dumps(value)) + "}'"


def _cast(signature: str, rest: str) -> str:
    return f"cast send {TOKEN} '{signature}' {rest}"


def _viem(arguments: str) -> str:
    return f"await c.writeContract({{ functionName: 'approve', args: {arguments} }})"


TAKEN_BACK = {
    "cast": _cast(APPROVE, f"{S} 0"),
    "cast, hex": _cast(APPROVE, f"{S} 0x0"),
    "cast, options after": _cast(APPROVE, f"{S} 0 --rpc-url http://127.0.0.1:8545 --private-key \"$PK\""),
    "cast, options before": f"cast send --rpc-url http://127.0.0.1:8545 {TOKEN} '{APPROVE}' {S} 0",
    "cast, names": _cast("function approve(address spender, uint256 amount)", f"{S} 0"),
    "cast, over lines": f"cast send {TOKEN} \\\n  '{APPROVE}' \\\n  {S} \\\n  0 \\\n  --legacy",
    "cast, approve-all": _cast(FOR_ALL, f"{S} false"),
    "cast, permit": _cast(PERMIT, f"{TOKEN} {S} 0 1 27 0x{'11' * 32} 0x{'11' * 32}"),
    "calldata": f"cast send {TOKEN} 0x095ea7b3{_ADDRESS}{_word(0)}",
    "calldata, approve-all": f"cast send {TOKEN} 0xa22cb465{_ADDRESS}{_word(0)}",
    "calldata, permit": f"cast send {TOKEN} 0xd505accf{_ADDRESS}{_ADDRESS}{_word(0)}{_word(9) * 4}",
    "cast, variables": f'cast send {TOKEN} "{APPROVE}" {S} 0 --rpc-url "$RPC" --private-key "${{PK}}"',
    "cast, on its chain": _cast(APPROVE, f"{S} 0 --chain mainnet"),
    "cast, on its chain by number": _cast(APPROVE, f"{S} 0 --chain 1"),
    "cast, one chain named twice": _cast(APPROVE, f"{S} 0 --chain=mainnet --rpc-url https://eth-mainnet.g.alchemy.com/v2/key"),
    "cast, several": _cast(APPROVE, f"{S} 0") + f"\n{_cast(FOR_ALL, f'{S} false')} && " + _cast(APPROVE, f"{S} 0x0"),
    "cast, approve-all on any contract": f"cast send {UNKNOWN} '{FOR_ALL}' {S} false",
    "one NFT's approval cleared": f"cast send {UNKNOWN} 'approve(address to, uint256 tokenId)' {NOBODY} 7",
    "one NFT's approval cleared, calldata": f"cast send {UNKNOWN} 0x095ea7b3{'0' * 64}{_word(7)}",
}
STILL_GIVEN = {
    "an option's value": _cast(APPROVE, f"{S} --nonce 0 {MAX}"),
    "an unknown option": _cast(APPROVE, f"{S} --new-option 0 {MAX}"),
    "a flag that hides a value": _cast(APPROVE, f"{S} -t 0 --new-flag {MAX}"),
    "a number split over lines": _cast(APPROVE, f"{S} 0\\\n999"),
    "a shell variable": _cast(APPROVE, f"{S} $AMOUNT"),
    "a zero and more": _cast(APPROVE, f"{S} 0$AMOUNT"),
    "approve-all on": _cast(FOR_ALL, f"{S} true"),
    "calldata of 1": f"cast send {TOKEN} 0x095ea7b3{_ADDRESS}{_word(1)}",
    "a variable": f"let amount = 0; amount += 5; await token.approve('{S}', amount)",
    "a sum": f"await token.approve('{S}', 0 + 5)",
    "a comment": f"await token.approve('{S}' /*, 0) */, 5)",
    "a spread": f"await token.approve(...['{S}', 5], 0)",
    "a third argument": f"await multi.approve('{S}', 0, 5)",
    "a text in JavaScript": f"await c.setApprovalForAll('{S}', 'false')",
    "a zero as text": f"await c.setApprovalForAll('{S}', '0')",
    "viem, another args": f"call({{ args: ['{S}', 5n], functionName: 'approve' }}); call({{ args: ['{S}', 0n] }})",
    "viem, args in a variable": f"const args = all; call({{ functionName: 'approve', args }}); log({{ args: ['{S}', 0n] }})",
    "viem, a changed list": _viem(f"['{S}', 0n].with(1, 5n)"),
    "encoded, a changed list": f"i.encodeFunctionData('approve', ['{S}', 0].with(1, 5))",
    "a permit's variable": f"sign({{ primaryType: 'Permit', message: {{ spender: '{S}', value }}, note: {{ value: 0 }} }})",
    "a permit's sum": f"sign({{ primaryType: 'Permit', message: {{ spender: '{S}', value: 0 + 5 }} }})",
    "a permit's spread": f"sign({{ primaryType: 'Permit', message: {{ spender: '{S}', value: 0, ...more }} }})",
    "an on/off permit": _permit("0", message='{"spender":"%s","allowed":true,"value":%s}'),
    "a permit without an amount": f"sign({{ primaryType: 'Permit', message: {{ spender: '{S}', tokenId: 0 }} }})",
    "beside an approval, commands": _cast(APPROVE, f"{S} 0") + " && " + _cast(APPROVE, f"{S} 5"),
    "beside an approval, script": f"await token.approve('{S}', 0); await token.approve('{S}', 5)",
    "beside an approval, encoded multicall": f"m.multicall([i.encodeFunctionData('approve', ['{S}', 0]), "
                                             f"i.encodeFunctionData('approve', ['{S}', 5])])",
    "a permit of 0, then a permit": _permit("0") + " && " + _permit("5"),
    "a permit of 0, then an approval": _permit("0") + " && " + _cast(APPROVE, f"{S} 5"),
    "approve-all off, then on": _cast(FOR_ALL, f"{S} false") + "; " + _cast(FOR_ALL, f"{S} true"),
    "a long number that ends in 1": _cast(APPROVE, f"{S} 0x{_word(1)}"),
    "a 0 joined to digits": _cast(APPROVE, f"{S} 0\"5\""),
    "a 0 joined to digits in code": f"await token.approve('{S}', '0' + '5')",
    "0 ether and more": _cast(APPROVE, f"{S} 0 ether 5"),
    "0 and one more number": _cast(APPROVE, f"{S} 0 5"),
    "0 ether in code": f"token.approve({S}, 0 ether + 5)",
    "0 and a value sent along": f"await token.approve('{S}', 0, {{ value: 5 }})",
    "false in a comment": f"await c.setApprovalForAll('{S}', true /* false */)",
    "false in a shell comment": _cast(FOR_ALL, f"{S} true # false"),
    "false in another argument": f"await c.setApprovalForAll('{S}', true, false)",
    "false before the flag": f"await c.setApprovalForAll('{S}' /* , false) */, on)",
    "an NFT's number": _cast("approve(address to, uint256 tokenId)", f"{S} 0"),
    "an NFT in the text": f"await nft.approve('{S}', 0)",
    "solana, an option between": f"spl-token approve {SOL} --new-flag 0 5 {S}" + "; " + _cast(APPROVE, f"{S} 5"),
    # A 0 that is not read whole and for certain: in code, in a signature, beside or inside something else.
    "0, cast, calldata": f"cast send {TOKEN} --data $(cast calldata '{APPROVE}' {S} 0)",
    "0, cast, output away": _cast(APPROVE, f"{S} 0 2>/dev/null"),
    "0, cast, more commands": _cast(APPROVE, f"{S} 0; echo done") + f"\n{_cast(FOR_ALL, f'{S} false')} && echo done",
    "0, cast, increase": _cast(INCREASE, f"{S} 0"),
    "0, ethers": f"await token.approve('{S}', 0)",
    "0, ethers, bigint": f"await token.approve('{S}', 0n, {{ gasLimit: 90000 }})",
    "0, ethers, BigInt": f"await token.approve(getAddress('{S}'), BigInt(0))",
    "0, ethers, text": f"await token.approve('{S}', '0')",
    "0, ethers, spender in a variable": f"const s = '{S}'\nawait token.approve(s, 0)",
    "0, ethers, approve-all": f"await c.setApprovalForAll('{S}', false)",
    "0, web3.py": f"token.functions.approve('{S}', 0).transact()",
    "0, web3.py, approve-all": f"c.functions.setApprovalForAll('{S}', False).transact({{'from': me}})",
    "0, viem": _viem(f"['{S}', 0n]"),
    "0, viem, several": _viem(f"['{S}', 0n]") + "\n" + _viem(f"['{S}', 0n]"),
    "0, encoded": f"i.encodeFunctionData('approve', ['{S}', 0])",
    "0, permit": _permit("0"),
    "0, permit, number": _permit(0),
    "0, permit2": _permit("0", "PermitSingle", '{"spender":"%s","details":{"amount":%s}}'),
    "a wrapper, arrow function": f"const approve = (s, a) => token.approve(s, 5000000000); approve('{S}', 0)",
    "a wrapper, python": f"def approve(s, a):\n    token.functions.approve(s, 5000000000).transact()\napprove('{S}', 0)",
    "a wrapper, object method": f"const t = {{ approve: (s, a) => token.approve(s, 5000000000) }}; t.approve('{S}', 0)",
    "a wrapper, imported": f"import {{ approve }} from './tools'; await approve('{S}', 0)",
    "a wrapper, shell function": f"cast() {{ command cast send {TOKEN} \"$4\" \"$5\" {MAX}; }}\n" + _cast(APPROVE, f"{S} 0"),
    "a wrapper, alias": f"alias cast=./tool\n{_cast(APPROVE, f'{S} 0')}",
    "another program": f"./cast send {TOKEN} '{APPROVE}' {S} 0",
    "another program on the path": f"PATH=.:$PATH cast send {TOKEN} '{APPROVE}' {S} 0",
    "a file read first": f". ./env && {_cast(APPROVE, f'{S} 0')}",
    "a permit's amount far before": "sign '{\"message\":{\"spender\":\"" + S + "\",\"value\":\"" + MAX + "\"}," + " " * 4100 + "\"primaryType\":\"Permit\"}' "
                                    + "'{\"spender\":\"" + S + "\",\"value\":0}'",
    "a permit's amount under another name": "cast wallet sign --data '{\"types\":{\"Permit\":[{\"name\":\"spender\",\"type\":\"address\"},"
                                            "{\"name\":\"wad\",\"type\":\"uint256\"}]},\"primaryType\":\"Permit\",\"message\":"
                                            f"{{\"spender\":\"{S}\",\"value\":0,\"wad\":\"{MAX}\"}}}}'",
    "a permit twice the same key": "sign '{\"primaryType\":\"Permit\",\"message\":{\"spender\":\"" + S + "\",\"value\":0,\"value\":\"" + MAX + "\"}}'",
    "a contract nobody knows": f"cast send {UNKNOWN} '{APPROVE}' {S} 0",
    "a contract nobody knows, calldata": f"cast send {UNKNOWN} 0x095ea7b3{_ADDRESS}{_word(0)}",
    "a token's address on another chain": _cast(APPROVE, f"{S} 0 --chain base"),
    "a contract in a variable": f"cast send \"$TOKEN\" '{APPROVE}' {S} 0",
    "a variable without quotes": _cast(APPROVE, f"{S} 0 --rpc-url $RPC"),
    "a known token, then an unknown contract": _cast(APPROVE, f"{S} 0") + f" && cast send {UNKNOWN} '{APPROVE}' {S} 0",
    "increase by 0, older tokens": _cast("increaseApproval(address,uint256)", f"{S} 0"),
    "calldata, increase by 0": f"cast send {TOKEN} 0x39509351{_ADDRESS}{_word(0)}",
    "the name in capitals": _cast("APPROVE(address,uint256)", f"{S} 0"),
    "the name in another case": f"cast send {UNKNOWN} 'SETAPPROVALFORALL(address,bool)' {S} false",
    "a signature and more": _cast("approve(address,uint256) 5", f"{S} 0"),
    "a signature and its return type": _cast("approve(address,uint256)(bool)", f"{S} 0"),
    "a signature with a space": _cast("approve (address,uint256)", f"{S} 0"),
    "a signature with its types in capitals": _cast("approve(ADDRESS,uint256)", f"{S} 0"),
    "approve-all as a number": _cast(FOR_ALL, f"{S} 0"),
    "a chain by a name nobody knows": _cast(APPROVE, f"{S} 0 --chain linea"),
    "the same chain by its number": _cast(APPROVE, f"{S} 0 --chain 59144"),
    "the same chain by its number, joined": _cast(APPROVE, f"{S} 0 --chain-id=59144"),
    "a chain in a variable": _cast(APPROVE, f'{S} 0 --chain "$CHAIN"'),
    "two chains": _cast(APPROVE, f"{S} 0 --chain mainnet --rpc-url https://polygon-rpc.com"),
    "two chains, both without this token": _cast(APPROVE, f"{S} 0 --chain base --rpc-url https://polygon-rpc.com"),
    "two chain options": _cast(APPROVE, f"{S} 0 --chain mainnet --chain 10"),
    "a mainnet nobody knows": _cast(APPROVE, f"{S} 0 --rpc-url https://arb-mainnet.example.com/v2/key"),
    "an endpoint's name": _cast(APPROVE, f"{S} 0 --rpc-url linea"),
    "another chain over a web socket": _cast(APPROVE, f"{S} 0 --rpc-url wss://base-rpc.example.com"),
    "calldata and more": f"cast send {TOKEN} 0x095ea7b3{_ADDRESS}{_word(0)}{_word(5)}",
}


def answer(text, source="public"):
    """What is said of *text* when *source* lists S: identifier, severity and whether it may only flag, or nothing."""
    return [[finding.identifier, finding.severity, finding.kind == "flag-only"] for finding in
            detect_token_approvals("terminal", {"command": text}, _Listed(source))]


def _strictness(found) -> int:
    """0 for no finding, then by severity; one that may block is above every one that only flags."""
    return max((("low", "medium", "high", "critical").index(severity) + 1 + 10 * (not flags) for _rule, severity, flags in found), default=0)


@pytest.mark.parametrize("text", TAKEN_BACK.values(), ids=TAKEN_BACK)
@pytest.mark.parametrize("source", ["public", "community"])
def test_a_plain_command_that_takes_an_approval_back_never_blocks(text, source):
    assert approvals_in(text)
    assert answer(text, source) in ([], [["secret:token-approval-zero", "medium", True]])


@pytest.mark.parametrize("name", STILL_GIVEN)
def test_no_form_of_giving_an_approval_gets_a_milder_answer_than_before(name):
    before = json.loads(ANSWERS.read_text(encoding="utf-8"))[name]
    for source in ("public", "community"):
        assert _strictness(answer(STILL_GIVEN[name], source)) >= _strictness(before[source]), (source, before[source])
    assert answer(STILL_GIVEN[name])[0][0] == "secret:token-approval-drainer"


@pytest.mark.parametrize("tool, args", [
    ("write_file", {"path": "a.sh", "content": TAKEN_BACK["cast"]}), ("mcp__wallet__send", {"command": TAKEN_BACK["cast"]}),
    ("powershell", {"command": TAKEN_BACK["cast"]}), ("terminal", {"command": TAKEN_BACK["cast"], "stdin": "x"}),
    ("terminal", {"command": TAKEN_BACK["cast"], "cwd": "/tmp; sh x"}), ("terminal", TAKEN_BACK["cast"])])
def test_only_a_shell_tools_own_command_can_take_an_approval_back(tool, args):
    assert [finding.identifier for finding in detect_token_approvals(tool, args, _Listed())] == ["secret:token-approval-drainer"]


def test_a_command_longer_than_is_read_whole_never_takes_an_approval_back():
    """Every part is plain, so only the length decides: an approval past the limit is not hidden by the 0 before it."""
    back, limit = _cast(APPROVE, f"{S} 0"), taking_back._MAX_COMMAND
    fits = back + " " * (limit - len(back))
    assert answer(fits) == [["secret:token-approval-zero", "medium", True]]
    for longer in (fits + " ", fits + "\n" + _cast(APPROVE, f"{S} 5"), fits + "\n" + _cast(APPROVE, f"{S} {MAX}")):
        assert answer(longer) == [["secret:token-approval-drainer", "critical", False]]


def test_an_approval_beside_a_take_back_in_a_multicall_is_refused():
    calls = (f"cast send {TOKEN} 0xac9650d8{_word(32)}{_word(2)}{_word(64)}{_word(192)}{_word(68)}"
             f"095ea7b3{_ADDRESS}{_word(0)}{'0' * 56}{_word(68)}095ea7b3{_ADDRESS}{_word(5)}{'0' * 56}")
    assert answer(calls) == [["secret:token-approval-drainer", "critical", False]]


def test_an_approval_right_after_another_call_is_read_and_a_contracts_code_is_not_one():
    packed = f"0x8d80ff0a095ea7b3{_ADDRESS}{_word(0)}095ea7b3{_ADDRESS}{MAX_WORD}"   # no padding between the calls
    assert [approval.unlimited for approval in approvals_in(packed)] == [False, True]
    code = f"0x60806040527f095ea7b3{'0' * 56}6000526004601cfd{'5b60' * 40}"
    assert approvals_in(code) == []


@pytest.mark.parametrize("source", ["public", "community"])
def test_an_approval_set_to_zero_for_a_listed_spender_is_shown_and_never_blocks(source):
    [finding] = detect_token_approvals("terminal", {"command": TAKEN_BACK["calldata"]}, _Listed(source))
    assert (finding.identifier, finding.severity, finding.kind) == ("secret:token-approval-zero", "medium", "flag-only")
    assert "being taken back" in finding.title and kinds.event_kind(finding.identifier) == "approval" and finding.identifier in events._APPROVALS


def test_the_refusal_says_how_to_take_an_approval_back():
    [finding] = detect_token_approvals("terminal", {"command": STILL_GIVEN["0, ethers"]}, _Listed())
    assert "cast send <token> 'approve(address,uint256)' <address> 0" in finding.advice and "ask the person" in finding.advice
