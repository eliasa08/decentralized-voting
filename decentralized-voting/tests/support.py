"""Shared helpers for compiling, deploying and interacting with the contracts."""

from __future__ import annotations

import ast
from collections.abc import Callable
from enum import IntEnum
from pathlib import Path
from typing import Any

import solcx
from eth_tester import EthereumTester
from web3 import Web3
from web3.contract import Contract
from web3.contract.contract import ContractFunction
from web3.providers.eth_tester import EthereumTesterProvider
from web3.types import TxReceipt

ROOT = Path(__file__).resolve().parents[1]
VOTING_SOURCE = ROOT / "contracts" / "DecentralizedVoting.sol"
ATTACKER_SOURCE = ROOT / "tests" / "contracts" / "ReentrantVoter.sol"
SOLC_VERSION = "0.8.39"

COMMIT_DURATION = 3_600
REVEAL_DURATION = 3_600

Artifact = tuple[list[dict[str, Any]], str]
ExpectError = Callable[[str, Callable[[], Any]], None]
DeployVoting = Callable[..., Contract]
DeployAttacker = Callable[[str, str], Contract]


class Phase(IntEnum):
    COMMIT = 0
    REVEAL = 1
    ENDED = 2


def compile_artifacts() -> dict[str, Artifact]:
    installed = {str(version) for version in solcx.get_installed_solc_versions()}
    if SOLC_VERSION not in installed:
        solcx.install_solc(SOLC_VERSION)

    artifacts: dict[str, Artifact] = {}
    for source_path, contract_name in (
        (VOTING_SOURCE, "DecentralizedVoting"),
        (ATTACKER_SOURCE, "ReentrantVoter"),
    ):
        compiled = solcx.compile_source(
            source_path.read_text(encoding="utf-8"),
            output_values=["abi", "bin"],
            solc_version=SOLC_VERSION,
            optimize=True,
        )
        contract = compiled[f"<stdin>:{contract_name}"]
        artifacts[contract_name] = (contract["abi"], contract["bin"])
    return artifacts


def deploy_contract(w3: Web3, artifact: Artifact, deployer: str, *args: Any) -> Contract:
    abi, bytecode = artifact
    factory = w3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = factory.constructor(*args).transact({"from": deployer})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt.status == 1, "contract deployment failed"
    assert receipt.contractAddress is not None
    return w3.eth.contract(address=receipt.contractAddress, abi=abi)


def send(w3: Web3, function_call: ContractFunction, sender: str) -> TxReceipt:
    tx_hash = function_call.transact({"from": sender})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    assert receipt.status == 1, "transaction reverted"
    return receipt


def add_candidates(voting: Contract, owner: str, *names: str) -> None:
    for name in names:
        voting.functions.addCandidate(name).transact({"from": owner})


def authorize_voters(voting: Contract, owner: str, *voters: str) -> None:
    for voter in voters:
        voting.functions.authorizeVoter(voter).transact({"from": owner})


def make_secret(label: str) -> bytes:
    return bytes(Web3.keccak(text=label))


def commitment_for(voting: Contract, voter: str, candidate_id: int, secret: bytes) -> bytes:
    return bytes(voting.functions.computeCommitment(voter, candidate_id, secret).call())


def commit_vote(voting: Contract, voter: str, candidate_id: int, secret: bytes) -> bytes:
    commitment = commitment_for(voting, voter, candidate_id, secret)
    voting.functions.commitVote(commitment).transact({"from": voter})
    return commitment


def _tester(w3: Web3) -> EthereumTester:
    provider = w3.provider
    assert isinstance(provider, EthereumTesterProvider)
    return provider.ethereum_tester


def set_next_block_time(w3: Web3, timestamp: int) -> None:
    """Make the next mined block use `timestamp`.

    `eth_call` keeps reading the previous block until a block is mined; use
    `advance_to` when the new timestamp must be visible to view calls.
    """
    _tester(w3).time_travel(timestamp)


def advance_to(w3: Web3, timestamp: int) -> None:
    """Move the chain to `timestamp` and mine a block so view calls observe it."""
    tester = _tester(w3)
    tester.time_travel(timestamp)
    tester.mine_block()


def enter_reveal_phase(w3: Web3, voting: Contract) -> None:
    advance_to(w3, voting.functions.commitDeadline().call())


def enter_ended_phase(w3: Web3, voting: Contract) -> None:
    advance_to(w3, voting.functions.revealDeadline().call())


def error_selectors(abi: list[dict[str, Any]]) -> dict[str, bytes]:
    selectors: dict[str, bytes] = {}
    for entry in abi:
        if entry.get("type") != "error":
            continue
        argument_types = ",".join(item["type"] for item in entry["inputs"])
        signature = f"{entry['name']}({argument_types})"
        selectors[entry["name"]] = bytes(Web3.keccak(text=signature)[:4])
    return selectors


def revert_data(exc: BaseException) -> bytes:
    """Extract raw revert data from an eth-tester TransactionFailed exception."""
    payload = exc.args[0] if exc.args else b""
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str) and payload.startswith("execution reverted: "):
        try:
            parsed = ast.literal_eval(payload.removeprefix("execution reverted: "))
        except (SyntaxError, ValueError):
            return b""
        if isinstance(parsed, (bytes, bytearray)):
            return bytes(parsed)
    return b""
