"""Attack simulations verifying the voting contract's security properties.

Each test maps to a concrete threat: authorisation spoofing, Sybil voting,
double voting, front-running / copied commitments and reveals, re-entrant
contract voters, cross-deployment replay and owner abuse.
"""

from __future__ import annotations

from web3 import Web3
from web3.contract import Contract

from tests.support import (
    DeployAttacker,
    DeployVoting,
    ExpectError,
    add_candidates,
    advance_to,
    authorize_voters,
    commitment_for,
    commit_vote,
    enter_ended_phase,
    enter_reveal_phase,
    make_secret,
    send,
)


def test_non_owner_cannot_add_candidates_or_manage_voters(
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    attacker, victim = accounts[1], accounts[2]

    expect_error(
        "NotOwner",
        lambda: voting.functions.addCandidate("Rogue").transact({"from": attacker}),
    )
    expect_error(
        "NotOwner",
        lambda: voting.functions.authorizeVoter(attacker).transact({"from": attacker}),
    )

    add_candidates(voting, owner, "Alice")

    expect_error(
        "NotOwner",
        lambda: voting.functions.authorizeVoter(victim).transact({"from": attacker}),
    )
    expect_error(
        "NotOwner",
        lambda: voting.functions.revokeVoter(victim).transact({"from": attacker}),
    )

    # An authorised voter still has no admin rights: it cannot authorise an accomplice.
    authorize_voters(voting, owner, victim)
    expect_error(
        "NotOwner",
        lambda: voting.functions.authorizeVoter(attacker).transact({"from": victim}),
    )

    assert voting.functions.candidateCount().call() == 1
    is_authorized, _ = voting.functions.voters(attacker).call()
    assert is_authorized is False


def test_unauthorized_and_sybil_accounts_cannot_commit(
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, accounts[1])

    # Fresh accounts are not on the allow-list, so creating many of them (Sybil
    # attack) does not grant voting power: one person still has one vote.
    for sybil in accounts[4:9]:
        commitment = commitment_for(voting, sybil, 1, make_secret(f"sybil-{sybil}"))

        def attempt_commit(account: str = sybil, payload: bytes = commitment) -> None:
            expect_error(
                "NotAuthorized",
                lambda: voting.functions.commitVote(payload).transact({"from": account}),
            )

        attempt_commit()
        assert voting.functions.hasCommitted(sybil).call() is False


def test_copied_commitment_and_reveal_cannot_be_used_by_another_account(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    victim, attacker, accomplice = accounts[1], accounts[2], accounts[3]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, victim, accomplice)
    secret = make_secret("victim-secret")

    victim_commitment = commit_vote(voting, victim, 1, secret)

    # 1. An unauthorised attacker copies the commitment seen on-chain: blocked by the allow-list.
    expect_error(
        "NotAuthorized",
        lambda: voting.functions.commitVote(victim_commitment).transact({"from": attacker}),
    )

    # 2. Even an authorised accomplice cannot commit the copied hash and then
    #    front-run the victim's reveal: the commitment is bound to the voter address.
    send(w3, voting.functions.commitVote(victim_commitment), accomplice)
    enter_reveal_phase(w3, voting)
    expect_error(
        "InvalidReveal",
        lambda: voting.functions.revealVote(1, secret).transact({"from": accomplice}),
    )

    # The victim's own reveal still succeeds and is counted exactly once.
    send(w3, voting.functions.revealVote(1, secret), victim)

    assert voting.functions.hasVoted(victim).call() is True
    assert voting.functions.hasVoted(accomplice).call() is False
    assert voting.functions.hasVoted(attacker).call() is False
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert voting.functions.totalVotes().call() == 1


def test_commitment_cannot_be_replayed_on_another_deployment(
    w3: Web3,
    accounts: list[str],
    owner: str,
    deploy_voting: DeployVoting,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    first = deploy_voting(owner)
    second = deploy_voting(owner)

    for contract in (first, second):
        add_candidates(contract, owner, "Alice")
        authorize_voters(contract, owner, voter)

    secret = make_secret("replay-secret")
    first_commitment = commitment_for(first, voter, 1, secret)
    assert commitment_for(second, voter, 1, secret) != first_commitment

    # The voter submits the commitment created for the first deployment to both contracts.
    send(w3, first.functions.commitVote(first_commitment), voter)
    send(w3, second.functions.commitVote(first_commitment), voter)

    reveal_start = max(
        first.functions.commitDeadline().call(),
        second.functions.commitDeadline().call(),
    )
    advance_to(w3, reveal_start)

    expect_error(
        "InvalidReveal",
        lambda: second.functions.revealVote(1, secret).transact({"from": voter}),
    )
    send(w3, first.functions.revealVote(1, secret), voter)

    assert first.functions.hasVoted(voter).call() is True
    assert second.functions.hasVoted(voter).call() is False


def test_reentrant_contract_voter_cannot_commit_or_reveal_twice(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    deploy_attacker: DeployAttacker,
    selectors: dict[str, bytes],
) -> None:
    executor = accounts[1]
    add_candidates(voting, owner, "Alice", "Bob")

    attacker = deploy_attacker(executor, voting.address)
    authorize_voters(voting, owner, attacker.address)
    secret = make_secret("attacker-secret")

    # Same-transaction double commit attempt.
    send(w3, attacker.functions.attackCommit(1, secret), executor)

    assert attacker.functions.firstCommitSucceeded().call() is True
    assert attacker.functions.secondCommitSucceeded().call() is False
    assert bytes(attacker.functions.secondCommitError().call())[:4] == selectors["AlreadyCommitted"]
    assert voting.functions.hasCommitted(attacker.address).call() is True

    # Same-transaction repeated reveal attempt.
    enter_reveal_phase(w3, voting)
    send(w3, attacker.functions.attackReveal(1, secret), executor)

    assert attacker.functions.firstRevealSucceeded().call() is True
    assert attacker.functions.secondRevealSucceeded().call() is False
    assert bytes(attacker.functions.secondRevealError().call())[:4] == selectors["AlreadyVoted"]
    assert voting.functions.hasVoted(attacker.address).call() is True
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert voting.functions.totalVotes().call() == 1

    # Replaying the attack in a new transaction is rejected as well.
    send(w3, attacker.functions.attackReveal(1, secret), executor)

    assert attacker.functions.firstRevealSucceeded().call() is False
    assert attacker.functions.secondRevealSucceeded().call() is False
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert voting.functions.totalVotes().call() == 1


def test_double_vote_with_different_choice_and_secret_is_impossible(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice", "Bob")
    authorize_voters(voting, owner, voter)
    secret_a, secret_b = make_secret("choice-a"), make_secret("choice-b")

    commit_vote(voting, voter, 1, secret_a)

    # Second commitment for a different candidate: blocked by hasCommitted.
    expect_error(
        "AlreadyCommitted",
        lambda: voting.functions.commitVote(
            commitment_for(voting, voter, 2, secret_b)
        ).transact({"from": voter}),
    )

    enter_reveal_phase(w3, voting)

    # The second choice cannot be revealed: the stored commitment is for Alice only.
    expect_error(
        "InvalidReveal",
        lambda: voting.functions.revealVote(2, secret_b).transact({"from": voter}),
    )

    send(w3, voting.functions.revealVote(1, secret_a), voter)

    # hasVoted blocks every further reveal attempt.
    expect_error(
        "AlreadyVoted",
        lambda: voting.functions.revealVote(2, secret_b).transact({"from": voter}),
    )
    expect_error(
        "AlreadyVoted",
        lambda: voting.functions.revealVote(1, secret_a).transact({"from": voter}),
    )

    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert tuple(voting.functions.getCandidate(2).call()) == (2, "Bob", 0)
    assert voting.functions.totalVotes().call() == 1


def test_early_or_late_reveal_attempts_are_rejected(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    early_voter, late_voter = accounts[1], accounts[2]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, early_voter, late_voter)
    early_secret, late_secret = make_secret("early-attack"), make_secret("late-attack")
    commit_vote(voting, early_voter, 1, early_secret)
    commit_vote(voting, late_voter, 1, late_secret)

    # Revealing during the commit phase is rejected even with the correct preimage.
    expect_error(
        "WrongPhase",
        lambda: voting.functions.revealVote(1, early_secret).transact({"from": early_voter}),
    )
    assert voting.functions.hasVoted(early_voter).call() is False

    # The early attempt did not burn the vote: it can still be revealed in time.
    enter_reveal_phase(w3, voting)
    send(w3, voting.functions.revealVote(1, early_secret), early_voter)
    assert voting.functions.hasVoted(early_voter).call() is True

    # A committed voter who waits until voting has ended can no longer reveal.
    enter_ended_phase(w3, voting)
    expect_error(
        "WrongPhase",
        lambda: voting.functions.revealVote(1, late_secret).transact({"from": late_voter}),
    )
    assert voting.functions.hasVoted(late_voter).call() is False
    assert voting.functions.totalVotes().call() == 1


def test_owner_cannot_revoke_a_voter_after_commitment(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, voter)
    secret = make_secret("censorship-resistant")
    commit_vote(voting, voter, 1, secret)

    # Once a voter has committed, the owner can no longer remove them.
    expect_error(
        "AlreadyCommitted",
        lambda: voting.functions.revokeVoter(voter).transact({"from": owner}),
    )

    enter_reveal_phase(w3, voting)
    send(w3, voting.functions.revealVote(1, secret), voter)
    assert voting.functions.totalVotes().call() == 1


def test_owner_cannot_change_ballot_or_voters_after_commit_phase(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter, outsider = accounts[1], accounts[2]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, voter)

    enter_reveal_phase(w3, voting)
    expect_error(
        "WrongPhase",
        lambda: voting.functions.addCandidate("Late candidate").transact({"from": owner}),
    )
    expect_error(
        "WrongPhase",
        lambda: voting.functions.authorizeVoter(outsider).transact({"from": owner}),
    )
    expect_error(
        "WrongPhase",
        lambda: voting.functions.revokeVoter(voter).transact({"from": owner}),
    )

    enter_ended_phase(w3, voting)
    expect_error(
        "WrongPhase",
        lambda: voting.functions.addCandidate("Late candidate").transact({"from": owner}),
    )
    expect_error(
        "WrongPhase",
        lambda: voting.functions.authorizeVoter(outsider).transact({"from": owner}),
    )

    assert voting.functions.candidateCount().call() == 1
    outsider_authorized, _ = voting.functions.voters(outsider).call()
    assert outsider_authorized is False
    voter_authorized, _ = voting.functions.voters(voter).call()
    assert voter_authorized is True
