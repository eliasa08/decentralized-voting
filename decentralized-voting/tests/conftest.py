from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from eth_tester.exceptions import TransactionFailed
from web3 import Web3
from web3.contract import Contract
from web3.providers.eth_tester import EthereumTesterProvider

from tests.support import (
    COMMIT_DURATION,
    REVEAL_DURATION,
    Artifact,
    DeployAttacker,
    DeployVoting,
    ExpectError,
    compile_artifacts,
    deploy_contract,
    error_selectors,
    revert_data,
)


@pytest.fixture(scope="session")
def artifacts() -> dict[str, Artifact]:
    return compile_artifacts()


@pytest.fixture()
def w3() -> Iterator[Web3]:
    yield Web3(EthereumTesterProvider())


@pytest.fixture()
def accounts(w3: Web3) -> list[str]:
    return list(w3.eth.accounts)


@pytest.fixture()
def owner(accounts: list[str]) -> str:
    return accounts[0]


@pytest.fixture()
def deploy_voting(w3: Web3, artifacts: dict[str, Artifact]) -> DeployVoting:
    def _deploy(
        deployer: str,
        commit_duration: int = COMMIT_DURATION,
        reveal_duration: int = REVEAL_DURATION,
    ) -> Contract:
        return deploy_contract(
            w3,
            artifacts["DecentralizedVoting"],
            deployer,
            commit_duration,
            reveal_duration,
        )

    return _deploy


@pytest.fixture()
def voting(deploy_voting: DeployVoting, owner: str) -> Contract:
    return deploy_voting(owner)


@pytest.fixture()
def deploy_attacker(w3: Web3, artifacts: dict[str, Artifact]) -> DeployAttacker:
    def _deploy(deployer: str, voting_address: str) -> Contract:
        return deploy_contract(w3, artifacts["ReentrantVoter"], deployer, voting_address)

    return _deploy


@pytest.fixture()
def selectors(artifacts: dict[str, Artifact]) -> dict[str, bytes]:
    return error_selectors(artifacts["DecentralizedVoting"][0])


@pytest.fixture()
def expect_error(selectors: dict[str, bytes]) -> ExpectError:
    def _expect(error_name: str, action: Callable[[], Any]) -> None:
        with pytest.raises(TransactionFailed) as excinfo:
            action()
        data = revert_data(excinfo.value)
        expected = selectors[error_name]
        assert data[:4] == expected, (
            f"expected {error_name} (0x{expected.hex()}), "
            f"got revert data 0x{data.hex()} ({excinfo.value})"
        )

    return _expect
