// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title DecentralizedVoting
/// @notice Privacy-preserving, allow-listed voting based on a commit-reveal scheme.
/// @dev Voting is split into two fixed time windows set at deployment:
///      1. Commit: authorised voters submit a hash of their vote and a secret.
///      2. Reveal: voters publish their vote and secret; valid reveals are counted.
///      After `revealDeadline` the tally is final and the phase is Ended.
contract DecentralizedVoting {
    enum Phase {
        Commit,
        Reveal,
        Ended
    }

    struct Candidate {
        uint256 id;
        string name;
        uint256 voteCount;
    }

    struct Voter {
        bool isAuthorized;
        bytes32 commitment;
    }

    address public immutable owner;
    uint256 public immutable commitDeadline;
    uint256 public immutable revealDeadline;

    uint256 public candidateCount;
    uint256 public totalVotes;

    mapping(uint256 => Candidate) private _candidates;
    mapping(address => Voter) public voters;

    /// @notice Voters that already submitted a commitment (blocks a second commitment).
    mapping(address => bool) public hasCommitted;

    /// @notice Voters whose vote was counted (blocks double voting).
    mapping(address => bool) public hasVoted;

    event CandidateAdded(uint256 indexed candidateId, string name);
    event VoterAuthorized(address indexed voter);
    event VoterRevoked(address indexed voter);
    event VoteCommitted(address indexed voter);
    event VoteRevealed(address indexed voter, uint256 indexed candidateId);

    error NotOwner();
    error InvalidDuration();
    error WrongPhase(Phase current, Phase required);
    error ZeroAddress();
    error EmptyName();
    error NoCandidates();
    error CandidateNotFound(uint256 candidateId);
    error AlreadyAuthorized(address voter);
    error NotAuthorized(address voter);
    error AlreadyCommitted(address voter);
    error AlreadyVoted(address voter);
    error NoCommitment(address voter);
    error InvalidCommitment();
    error InvalidReveal();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(uint256 commitDuration, uint256 revealDuration) {
        if (commitDuration == 0 || revealDuration == 0) revert InvalidDuration();
        owner = msg.sender;
        commitDeadline = block.timestamp + commitDuration;
        revealDeadline = commitDeadline + revealDuration;
    }

    /// @notice Returns the phase that corresponds to the current block timestamp.
    /// @dev Time-based phases are intentional: no privileged account can stall or
    ///      shorten a phase. Deadlines are hours apart, so minor miner timestamp
    ///      drift cannot practically move a vote across phases.
    function currentPhase() public view returns (Phase) {
        if (block.timestamp < commitDeadline) return Phase.Commit;
        if (block.timestamp < revealDeadline) return Phase.Reveal;
        return Phase.Ended;
    }

    /// @notice Registers a new candidate. Only available to the owner during the commit phase.
    function addCandidate(string calldata name) external onlyOwner {
        _requirePhase(Phase.Commit);
        if (bytes(name).length == 0) revert EmptyName();

        uint256 candidateId = ++candidateCount;
        _candidates[candidateId] = Candidate({id: candidateId, name: name, voteCount: 0});
        emit CandidateAdded(candidateId, name);
    }

    /// @notice Adds a voter to the allow-list. Only available to the owner during the commit phase.
    function authorizeVoter(address voter) external onlyOwner {
        _requirePhase(Phase.Commit);
        if (voter == address(0)) revert ZeroAddress();
        if (voters[voter].isAuthorized) revert AlreadyAuthorized(voter);

        voters[voter].isAuthorized = true;
        emit VoterAuthorized(voter);
    }

    /// @notice Removes a voter from the allow-list before they commit.
    /// @dev A voter that has already committed cannot be revoked, so the owner
    ///      cannot silence a vote that was already cast.
    function revokeVoter(address voter) external onlyOwner {
        _requirePhase(Phase.Commit);
        if (!voters[voter].isAuthorized) revert NotAuthorized(voter);
        if (hasCommitted[voter]) revert AlreadyCommitted(voter);

        voters[voter].isAuthorized = false;
        emit VoterRevoked(voter);
    }

    /// @notice Computes the commitment a voter must submit with {commitVote}.
    /// @dev Binding the contract address, chain id and voter address prevents
    ///      replaying a commitment or a reveal from another account or deployment.
    function computeCommitment(address voter, uint256 candidateId, bytes32 secret) public view returns (bytes32) {
        return keccak256(abi.encode(address(this), block.chainid, voter, candidateId, secret));
    }

    /// @notice Submits a commitment for the caller's vote during the commit phase.
    function commitVote(bytes32 commitment) external {
        _requirePhase(Phase.Commit);
        if (!voters[msg.sender].isAuthorized) revert NotAuthorized(msg.sender);
        if (candidateCount == 0) revert NoCandidates();
        if (hasCommitted[msg.sender]) revert AlreadyCommitted(msg.sender);
        if (commitment == bytes32(0)) revert InvalidCommitment();

        hasCommitted[msg.sender] = true;
        voters[msg.sender].commitment = commitment;
        emit VoteCommitted(msg.sender);
    }

    /// @notice Reveals and counts the caller's vote during the reveal phase.
    function revealVote(uint256 candidateId, bytes32 secret) external {
        _requirePhase(Phase.Reveal);
        if (!voters[msg.sender].isAuthorized) revert NotAuthorized(msg.sender);
        if (!hasCommitted[msg.sender]) revert NoCommitment(msg.sender);
        if (hasVoted[msg.sender]) revert AlreadyVoted(msg.sender);
        if (candidateId == 0 || candidateId > candidateCount) revert CandidateNotFound(candidateId);
        if (computeCommitment(msg.sender, candidateId, secret) != voters[msg.sender].commitment) {
            revert InvalidReveal();
        }

        hasVoted[msg.sender] = true;
        _candidates[candidateId].voteCount += 1;
        totalVotes += 1;
        emit VoteRevealed(msg.sender, candidateId);
    }

    /// @notice Returns a candidate by its 1-based id.
    function getCandidate(uint256 candidateId) external view returns (Candidate memory) {
        if (candidateId == 0 || candidateId > candidateCount) revert CandidateNotFound(candidateId);
        return _candidates[candidateId];
    }

    /// @notice Returns the candidate with the most revealed votes once voting has ended.
    /// @dev Ties are resolved in favour of the candidate registered first.
    function getWinner() external view returns (Candidate memory winner) {
        _requirePhase(Phase.Ended);
        if (candidateCount == 0) revert NoCandidates();

        winner = _candidates[1];
        for (uint256 i = 2; i <= candidateCount; i++) {
            if (_candidates[i].voteCount > winner.voteCount) {
                winner = _candidates[i];
            }
        }
    }

    function _requirePhase(Phase required) private view {
        Phase current = currentPhase();
        if (current != required) revert WrongPhase(current, required);
    }
}
