"""Functional tests for the commit-reveal voting lifecycle."""

from __future__ import annotations

from web3 import Web3
from web3.contract import Contract

from tests.support import (
    COMMIT_DURATION,
    REVEAL_DURATION,
    DeployVoting,
    ExpectError,
    Phase,
    add_candidates,
    advance_to,
    authorize_voters,
    commitment_for,
    commit_vote,
    enter_ended_phase,
    enter_reveal_phase,
    make_secret,
    send,
    set_next_block_time,
)


def test_deployment_sets_owner_deadlines_and_commit_phase(
    w3: Web3,
    owner: str,
    deploy_voting: DeployVoting,
) -> None:
    voting = deploy_voting(owner, COMMIT_DURATION, REVEAL_DURATION)
    deployed_at = w3.eth.get_block("latest").timestamp

    assert voting.functions.owner().call() == owner
    assert voting.functions.commitDeadline().call() == deployed_at + COMMIT_DURATION
    assert (
        voting.functions.revealDeadline().call()
        == deployed_at + COMMIT_DURATION + REVEAL_DURATION
    )
    assert voting.functions.currentPhase().call() == Phase.COMMIT
    assert voting.functions.candidateCount().call() == 0
    assert voting.functions.totalVotes().call() == 0


def test_zero_durations_are_rejected(
    owner: str,
    deploy_voting: DeployVoting,
    expect_error: ExpectError,
) -> None:
    expect_error("InvalidDuration", lambda: deploy_voting(owner, 0, REVEAL_DURATION))
    expect_error("InvalidDuration", lambda: deploy_voting(owner, COMMIT_DURATION, 0))


def test_add_candidate_registers_candidates_and_emits_events(
    w3: Web3,
    voting: Contract,
    owner: str,
) -> None:
    receipt = send(w3, voting.functions.addCandidate("Alice"), owner)
    events = voting.events.CandidateAdded().process_receipt(receipt)
    assert [(event["args"]["candidateId"], event["args"]["name"]) for event in events] == [
        (1, "Alice")
    ]

    send(w3, voting.functions.addCandidate("Bob"), owner)

    assert voting.functions.candidateCount().call() == 2
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 0)
    assert tuple(voting.functions.getCandidate(2).call()) == (2, "Bob", 0)


def test_add_candidate_rejects_empty_name(
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    expect_error("EmptyName", lambda: voting.functions.addCandidate("").transact({"from": owner}))
    assert voting.functions.candidateCount().call() == 0


def test_authorize_and_revoke_voter(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
) -> None:
    voter = accounts[1]

    receipt = send(w3, voting.functions.authorizeVoter(voter), owner)
    events = voting.events.VoterAuthorized().process_receipt(receipt)
    assert [event["args"]["voter"] for event in events] == [voter]
    is_authorized, commitment = voting.functions.voters(voter).call()
    assert is_authorized is True
    assert bytes(commitment) == b"\x00" * 32

    receipt = send(w3, voting.functions.revokeVoter(voter), owner)
    events = voting.events.VoterRevoked().process_receipt(receipt)
    assert [event["args"]["voter"] for event in events] == [voter]
    is_authorized, _ = voting.functions.voters(voter).call()
    assert is_authorized is False


def test_authorize_rejects_duplicates_and_zero_address(
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    authorize_voters(voting, owner, voter)

    expect_error(
        "AlreadyAuthorized",
        lambda: voting.functions.authorizeVoter(voter).transact({"from": owner}),
    )
    expect_error(
        "ZeroAddress",
        lambda: voting.functions.authorizeVoter("0x" + "00" * 20).transact({"from": owner}),
    )
    expect_error(
        "NotAuthorized",
        lambda: voting.functions.revokeVoter(accounts[2]).transact({"from": owner}),
    )


def test_compute_commitment_is_deterministic_and_context_bound(
    accounts: list[str],
    voting: Contract,
) -> None:
    voter, other_voter = accounts[1], accounts[2]
    secret = make_secret("secret-1")
    commitment = commitment_for(voting, voter, 1, secret)

    assert len(commitment) == 32
    assert commitment_for(voting, voter, 1, secret) == commitment
    assert commitment_for(voting, other_voter, 1, secret) != commitment
    assert commitment_for(voting, voter, 2, secret) != commitment
    assert commitment_for(voting, voter, 1, make_secret("secret-2")) != commitment


def test_full_commit_reveal_flow_counts_only_valid_reveals(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    alice, bob, carol, dave = accounts[1:5]
    add_candidates(voting, owner, "Alice", "Bob", "Carol")
    authorize_voters(voting, owner, alice, bob, carol, dave)

    choices = {alice: 1, bob: 1, carol: 2, dave: 1}
    secrets = {voter: make_secret(f"full-flow-{voter}") for voter in choices}

    for voter, candidate_id in choices.items():
        commitment = commitment_for(voting, voter, candidate_id, secrets[voter])
        receipt = send(w3, voting.functions.commitVote(commitment), voter)
        events = voting.events.VoteCommitted().process_receipt(receipt)
        assert [event["args"]["voter"] for event in events] == [voter]

        assert voting.functions.hasCommitted(voter).call() is True
        assert voting.functions.hasVoted(voter).call() is False
        is_authorized, stored_commitment = voting.functions.voters(voter).call()
        assert is_authorized is True
        assert bytes(stored_commitment) == commitment

    assert voting.functions.totalVotes().call() == 0

    enter_reveal_phase(w3, voting)
    assert voting.functions.currentPhase().call() == Phase.REVEAL

    # Dave never reveals, so his commitment must not be counted.
    for voter in (alice, bob, carol):
        candidate_id = choices[voter]
        receipt = send(w3, voting.functions.revealVote(candidate_id, secrets[voter]), voter)
        events = voting.events.VoteRevealed().process_receipt(receipt)
        assert [
            (event["args"]["voter"], event["args"]["candidateId"]) for event in events
        ] == [(voter, candidate_id)]
        assert voting.functions.hasVoted(voter).call() is True

    assert voting.functions.hasVoted(dave).call() is False
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 2)
    assert tuple(voting.functions.getCandidate(2).call()) == (2, "Bob", 1)
    assert tuple(voting.functions.getCandidate(3).call()) == (3, "Carol", 0)
    assert voting.functions.totalVotes().call() == 3

    expect_error("WrongPhase", lambda: voting.functions.getWinner().call())

    enter_ended_phase(w3, voting)
    assert voting.functions.currentPhase().call() == Phase.ENDED
    assert tuple(voting.functions.getWinner().call()) == (1, "Alice", 2)


def test_commit_reverts_without_candidates_and_for_zero_commitment(
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    authorize_voters(voting, owner, voter)
    valid_commitment = commitment_for(voting, voter, 1, make_secret("valid"))

    expect_error(
        "NoCandidates",
        lambda: voting.functions.commitVote(valid_commitment).transact({"from": voter}),
    )

    add_candidates(voting, owner, "Alice")

    expect_error(
        "InvalidCommitment",
        lambda: voting.functions.commitVote(b"\x00" * 32).transact({"from": voter}),
    )
    assert voting.functions.hasCommitted(voter).call() is False


def test_voter_can_only_commit_once(
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice", "Bob")
    authorize_voters(voting, owner, voter)

    first_commitment = commit_vote(voting, voter, 1, make_secret("first"))
    second_commitment = commitment_for(voting, voter, 2, make_secret("second"))

    expect_error(
        "AlreadyCommitted",
        lambda: voting.functions.commitVote(second_commitment).transact({"from": voter}),
    )
    _, stored_commitment = voting.functions.voters(voter).call()
    assert bytes(stored_commitment) == first_commitment


def test_reveal_requires_a_commitment(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, voter)
    enter_reveal_phase(w3, voting)

    expect_error(
        "NoCommitment",
        lambda: voting.functions.revealVote(1, make_secret("never-committed")).transact(
            {"from": voter}
        ),
    )
    assert voting.functions.hasVoted(voter).call() is False
    assert voting.functions.totalVotes().call() == 0


def test_invalid_reveal_attempts_do_not_burn_the_vote(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice", "Bob")
    authorize_voters(voting, owner, voter)
    secret = make_secret("valid-secret")
    commit_vote(voting, voter, 1, secret)
    enter_reveal_phase(w3, voting)

    expect_error(
        "InvalidReveal",
        lambda: voting.functions.revealVote(1, make_secret("wrong-secret")).transact(
            {"from": voter}
        ),
    )
    expect_error(
        "InvalidReveal",
        lambda: voting.functions.revealVote(2, secret).transact({"from": voter}),
    )
    expect_error(
        "CandidateNotFound",
        lambda: voting.functions.revealVote(0, secret).transact({"from": voter}),
    )
    expect_error(
        "CandidateNotFound",
        lambda: voting.functions.revealVote(3, secret).transact({"from": voter}),
    )

    assert voting.functions.hasVoted(voter).call() is False
    assert voting.functions.totalVotes().call() == 0

    send(w3, voting.functions.revealVote(1, secret), voter)

    assert voting.functions.hasVoted(voter).call() is True
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert voting.functions.totalVotes().call() == 1


def test_double_reveal_is_blocked(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter = accounts[1]
    add_candidates(voting, owner, "Alice", "Bob")
    authorize_voters(voting, owner, voter)
    secret = make_secret("double-reveal")
    commit_vote(voting, voter, 1, secret)
    enter_reveal_phase(w3, voting)

    send(w3, voting.functions.revealVote(1, secret), voter)
    expect_error(
        "AlreadyVoted",
        lambda: voting.functions.revealVote(1, secret).transact({"from": voter}),
    )
    expect_error(
        "AlreadyVoted",
        lambda: voting.functions.revealVote(2, secret).transact({"from": voter}),
    )

    assert voting.functions.hasVoted(voter).call() is True
    assert tuple(voting.functions.getCandidate(1).call()) == (1, "Alice", 1)
    assert tuple(voting.functions.getCandidate(2).call()) == (2, "Bob", 0)
    assert voting.functions.totalVotes().call() == 1


def test_commit_phase_boundary_is_enforced(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    voter, late_voter = accounts[1], accounts[2]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, voter, late_voter)
    commit_deadline = voting.functions.commitDeadline().call()
    secret = make_secret("boundary-commit")

    # The last second of the commit phase is still part of the commit phase.
    set_next_block_time(w3, commit_deadline - 1)
    commit_vote(voting, voter, 1, secret)
    assert w3.eth.get_block("latest").timestamp == commit_deadline - 1
    assert voting.functions.currentPhase().call() == Phase.COMMIT

    # The next block lands exactly on commitDeadline, which belongs to the reveal phase.
    late_commitment = commitment_for(voting, late_voter, 1, make_secret("late"))
    expect_error(
        "WrongPhase",
        lambda: voting.functions.commitVote(late_commitment).transact({"from": late_voter}),
    )
    assert voting.functions.hasCommitted(late_voter).call() is False

    send(w3, voting.functions.revealVote(1, secret), voter)
    assert w3.eth.get_block("latest").timestamp == commit_deadline
    assert voting.functions.currentPhase().call() == Phase.REVEAL
    assert voting.functions.hasVoted(voter).call() is True


def test_reveal_phase_boundaries_are_enforced(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    early, on_time, too_late = accounts[1], accounts[2], accounts[3]
    add_candidates(voting, owner, "Alice")
    authorize_voters(voting, owner, early, on_time, too_late)
    secrets = {
        early: make_secret("early"),
        on_time: make_secret("on-time"),
        too_late: make_secret("too-late"),
    }
    for voter in (early, on_time, too_late):
        commit_vote(voting, voter, 1, secrets[voter])

    commit_deadline = voting.functions.commitDeadline().call()
    reveal_deadline = voting.functions.revealDeadline().call()

    # One second before the reveal phase: even a correct reveal is rejected.
    set_next_block_time(w3, commit_deadline - 1)
    expect_error(
        "WrongPhase",
        lambda: voting.functions.revealVote(1, secrets[early]).transact({"from": early}),
    )
    assert voting.functions.hasVoted(early).call() is False

    # First second of the reveal phase (timestamp == commitDeadline): accepted.
    set_next_block_time(w3, commit_deadline)
    send(w3, voting.functions.revealVote(1, secrets[on_time]), on_time)
    assert w3.eth.get_block("latest").timestamp == commit_deadline

    # Last second of the reveal phase (timestamp == revealDeadline - 1): accepted.
    set_next_block_time(w3, reveal_deadline - 1)
    send(w3, voting.functions.revealVote(1, secrets[early]), early)
    assert w3.eth.get_block("latest").timestamp == reveal_deadline - 1
    assert voting.functions.currentPhase().call() == Phase.REVEAL

    # Timestamp == revealDeadline belongs to the ended phase: rejected.
    expect_error(
        "WrongPhase",
        lambda: voting.functions.revealVote(1, secrets[too_late]).transact({"from": too_late}),
    )
    assert voting.functions.hasVoted(too_late).call() is False
    assert voting.functions.totalVotes().call() == 2

    advance_to(w3, reveal_deadline)
    assert voting.functions.currentPhase().call() == Phase.ENDED
    assert tuple(voting.functions.getWinner().call()) == (1, "Alice", 2)


def test_get_candidate_rejects_unknown_ids(
    voting: Contract,
    expect_error: ExpectError,
) -> None:
    expect_error("CandidateNotFound", lambda: voting.functions.getCandidate(0).call())
    expect_error("CandidateNotFound", lambda: voting.functions.getCandidate(1).call())


def test_get_winner_requires_ended_phase(
    w3: Web3,
    voting: Contract,
    owner: str,
    expect_error: ExpectError,
) -> None:
    add_candidates(voting, owner, "Alice")

    expect_error("WrongPhase", lambda: voting.functions.getWinner().call())
    enter_reveal_phase(w3, voting)
    expect_error("WrongPhase", lambda: voting.functions.getWinner().call())

    enter_ended_phase(w3, voting)
    assert tuple(voting.functions.getWinner().call()) == (1, "Alice", 0)


def test_get_winner_reverts_when_there_are_no_candidates(
    w3: Web3,
    voting: Contract,
    expect_error: ExpectError,
) -> None:
    enter_ended_phase(w3, voting)
    expect_error("NoCandidates", lambda: voting.functions.getWinner().call())


def test_winner_tie_goes_to_first_registered_candidate(
    w3: Web3,
    accounts: list[str],
    voting: Contract,
    owner: str,
) -> None:
    alice_voter, bob_voter = accounts[1], accounts[2]
    add_candidates(voting, owner, "Alice", "Bob", "Carol")
    authorize_voters(voting, owner, alice_voter, bob_voter)

    secret_a, secret_b = make_secret("tie-a"), make_secret("tie-b")
    commit_vote(voting, alice_voter, 2, secret_a)
    commit_vote(voting, bob_voter, 1, secret_b)
    enter_reveal_phase(w3, voting)
    send(w3, voting.functions.revealVote(2, secret_a), alice_voter)
    send(w3, voting.functions.revealVote(1, secret_b), bob_voter)
    enter_ended_phase(w3, voting)

    assert tuple(voting.functions.getWinner().call()) == (1, "Alice", 1)
