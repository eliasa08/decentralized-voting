// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

interface IVoting {
    function computeCommitment(address voter, uint256 candidateId, bytes32 secret) external view returns (bytes32);

    function commitVote(bytes32 commitment) external;

    function revealVote(uint256 candidateId, bytes32 secret) external;
}

/// @dev Test-only attacker contract. It is authorised as a voter and tries to
///      commit and reveal more than once within the same transaction, mimicking
///      a re-entrant or duplicated call. The outcome of every call is recorded
///      so tests can verify that the voting contract rejects the repeats.
contract ReentrantVoter {
    IVoting public immutable voting;

    bool public firstCommitSucceeded;
    bool public secondCommitSucceeded;
    bytes public secondCommitError;

    bool public firstRevealSucceeded;
    bool public secondRevealSucceeded;
    bytes public secondRevealError;

    constructor(address votingAddress) {
        voting = IVoting(votingAddress);
    }

    function attackCommit(uint256 candidateId, bytes32 secret) external {
        bytes32 commitment = voting.computeCommitment(address(this), candidateId, secret);

        try voting.commitVote(commitment) {
            firstCommitSucceeded = true;
        } catch (bytes memory) {
            firstCommitSucceeded = false;
        }

        try voting.commitVote(commitment) {
            secondCommitSucceeded = true;
        } catch (bytes memory reason) {
            secondCommitSucceeded = false;
            secondCommitError = reason;
        }
    }

    function attackReveal(uint256 candidateId, bytes32 secret) external {
        try voting.revealVote(candidateId, secret) {
            firstRevealSucceeded = true;
        } catch (bytes memory) {
            firstRevealSucceeded = false;
        }

        try voting.revealVote(candidateId, secret) {
            secondRevealSucceeded = true;
        } catch (bytes memory reason) {
            secondRevealSucceeded = false;
            secondRevealError = reason;
        }
    }
}
