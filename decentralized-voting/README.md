# Decentralized Voting System (Commit–Reveal)

Implementation of the **first option**: a voting smart contract in **Solidity** with an allow-list of
authorised voters, a **commit–reveal** mechanism, and a focus on resilience against attacks.
Verification is done with **Python tests** (pytest + web3.py + eth-tester/py-evm) and static
analysis with **Slither** and **Mythril**.

## Project layout

```
decentralized-voting/
├── contracts/
│   └── DecentralizedVoting.sol        # the voting contract (Solidity 0.8.39)
├── tests/
│   ├── conftest.py                    # fixtures (w3, compilation, deploy, error decoding)
│   ├── support.py                     # helpers (time, commitments, events, errors)
│   ├── test_voting.py                 # 19 functional tests
│   ├── test_security.py               # 9 attack-simulation tests
│   └── contracts/ReentrantVoter.sol   # test-only attacker contract (reentrancy/double call)
├── reports/
│   ├── slither-report.txt / .json     # Slither results
│   └── mythril-report.json / -run.log # Mythril results + run parameters
├── requirements.txt
├── pytest.ini
└── README.md
```

## How the contract works

`DecentralizedVoting` is initialised with two durations (`commitDuration`, `revealDuration`) and the
phases are determined **purely by time** (no admin intervention possible):

| Phase | Time window | Allowed actions |
|---|---|---|
| `Commit` | `block.timestamp < commitDeadline` | `addCandidate`, `authorizeVoter`, `revokeVoter` (owner), `commitVote` (authorised voters) |
| `Reveal` | `commitDeadline ≤ t < revealDeadline` | `revealVote` (voters who have committed) |
| `Ended` | `t ≥ revealDeadline` | `getWinner` (final results) |

### Commit–reveal

1. **Commit:** the voter computes (off-chain or with the view helper `computeCommitment`)

   ```
   commitment = keccak256(abi.encode(address(this), block.chainid, voter, candidateId, secret))
   ```

   and calls `commitVote(commitment)`. The `secret` is 32 random bytes kept private.
   The commitment is stored in `voters[voter].commitment`.
2. **Reveal:** during the `Reveal` phase the voter calls `revealVote(candidateId, secret)`. The
   contract recomputes the hash using `msg.sender` and, if it matches, records the vote.
3. **Result:** after `revealDeadline`, `getWinner()` returns the candidate with the most valid
   reveals. Ties are won by the candidate registered first.

### Public API

| Function | Access | Description |
|---|---|---|
| `addCandidate(string name)` | owner, Commit phase only | adds a candidate (1-based id) |
| `authorizeVoter(address voter)` | owner, Commit phase only | adds a voter to the allow-list |
| `revokeVoter(address voter)` | owner, Commit phase only | removes a voter **only before they commit** |
| `commitVote(bytes32 commitment)` | authorised voter, Commit phase only | submits a commitment (once) |
| `revealVote(uint256 candidateId, bytes32 secret)` | authorised voter, Reveal phase only | reveals and counts the vote (once) |
| `computeCommitment(address voter, uint256 candidateId, bytes32 secret)` | view | computes the commitment for clients/tests |
| `getCandidate(uint256 id)` | view | candidate details |
| `getWinner()` | view, Ended phase only | winner (id, name, voteCount) |
| `currentPhase()` | view | current phase |

Structs: `Candidate { id, name, voteCount }` and `Voter { isAuthorized, commitment }`.

**Mappings preventing double voting:**

- `mapping(address => bool) public hasCommitted` – prevents a second commit.
- `mapping(address => bool) public hasVoted` – prevents a second count/reveal
  (the "one vote per voter" requirement itself).

## Security model

| Threat | Defence |
|---|---|
| Double voting | `hasCommitted` + `hasVoted` mappings, checks before any state change |
| Authorisation spoofing | `onlyOwner` on `addCandidate`/`authorizeVoter`/`revokeVoter`; a regular voter cannot authorise others; allow-list against Sybil |
| Front-running / commitment copying | the commitment is bound to `msg.sender`, `address(this)` and `block.chainid`; a copy from another account fails at reveal |
| Early or late reveal | strict time-based phase checks |
| Reentrancy | no external calls / ETH transfers; checks-effects-interactions and `hasVoted` updated before tallying; plus a test with a contract voter |
| Malicious owner | cannot change deadlines, remove a voter after they commit, add candidates/voters after the Commit phase, or tamper with tallies directly |
| Vote privacy before reveal | until reveal only a hash is visible on-chain; the `secret` (32 random bytes) keeps the choice hidden |
| Replay on another deployment/fork | `address(this)` and `block.chainid` inside the commitment |

**Assumptions / limitations:**

- The allow-list is the identity anchor ("one person, one vote"). Correct identity registration
  happens off-chain (trusted registrar / KYC / multisig owner).
- The `secret` must be cryptographically random; if a voter loses the `secret`, the vote cannot be
  revealed (and is not counted).
- Deadlines are fixed per deployment (hours, not seconds) so minor miner timestamp drift cannot
  practically affect the outcome.
- `getWinner()` returns the first candidate in case of a tie or when all candidates have 0 votes.

## Attack simulations (`tests/test_security.py`)

| Attack simulation | Test | Result |
|---|---|---|
| Authorization spoofing (non-owner / voter tries to grant rights) | `test_non_owner_cannot_add_candidates_or_manage_voters` | `NotOwner`, state unchanged |
| Sybil attack with fresh accounts | `test_unauthorized_and_sybil_accounts_cannot_commit` | `NotAuthorized` |
| Copied commitment/reveal (front-running) | `test_copied_commitment_and_reveal_cannot_be_used_by_another_account` | `NotAuthorized` / `InvalidReveal`, the victim's vote counts once |
| Replay on a second deployment | `test_commitment_cannot_be_replayed_on_another_deployment` | `InvalidReveal` on the second contract |
| Reentrancy / double call in one transaction from a contract voter | `test_reentrant_contract_voter_cannot_commit_or_reveal_twice` | the 1st succeeds, the 2nd is rejected (`AlreadyCommitted` / `AlreadyVoted`), `totalVotes == 1` |
| Double vote with a different candidate/secret | `test_double_vote_with_different_choice_and_secret_is_impossible` | `AlreadyCommitted` → `InvalidReveal` → `AlreadyVoted` |
| Early/late reveal | `test_early_or_late_reveal_attempts_are_rejected` | `WrongPhase` (both cases) |
| Admin censorship (revocation after commit) | `test_owner_cannot_revoke_a_voter_after_commitment` | `AlreadyCommitted` |
| Admin changing the ballot/allow-list after Commit | `test_owner_cannot_change_ballot_or_voters_after_commit_phase` | `WrongPhase` |

The functional tests (`tests/test_voting.py`) additionally cover: the full commit→reveal→winner
flow, exact phase boundaries (last second / first second), invalid reveals being rejected without
"burning" the vote, ties, an empty ballot, and events.

## Static analysis

### Slither 0.11.6

```powershell
Remove-Item reports\slither-report.json -ErrorAction SilentlyContinue  # Slither does not overwrite
.venv\Scripts\slither.exe contracts\DecentralizedVoting.sol `
  --solc "$env:USERPROFILE\.solcx\solc-v0.8.39\solc.exe" `
  --compile-force-framework solc --json reports\slither-report.json
```

Result: **1 finding** (102 detectors) — [`timestamp`](https://github.com/crytic/slither/wiki/Detector-Documentation#block-timestamp),
Low/Medium: use of `block.timestamp` in phase computation (`currentPhase()`).

- **Assessment:** accepted/expected finding. Phases must change based on time without admin
  intervention. The windows are hours long (`3600s` in tests/examples), no funds are moved, and a
  miner can only shift the timestamp by a small margin; even if a last-second vote "slips" into the
  neighbouring phase, it is simply rejected — the `hasCommitted`/`hasVoted` checks are not bypassed.
- No findings for reentrancy, access control, uninitialized state, arbitrary send, etc.
  Full output: `reports/slither-report.txt` and `reports/slither-report.json`.

### Mythril 0.24.8

```powershell
.venv-mythril\Scripts\myth.exe analyze contracts\DecentralizedVoting.sol `
  --solv 0.8.39 -o json --execution-timeout 300 --max-depth 96 --no-onchain-data
```

Result (`reports/mythril-report.json`):

```json
{"error": null, "issues": [], "success": true}
```

Symbolic execution completed in ~44 seconds (the timeout was not hit) with no findings.
To confirm the tool works correctly in the same environment, it was run as a sanity check on known
vulnerable samples and correctly detected `SWC-115` (tx.origin) and `SWC-104` (unchecked return
value).

> **Windows note:** `mythril` requires older package versions (`py-evm==0.7.0a1`, `pyethash`,
> `MarkupSafe<2.1`, `coverage<7`). `pyethash` is distributed only as C source and needs MSVC. On
> this machine (no compiler) `.venv-mythril` (Python 3.12) was set up with a local placeholder
> `pyethash` (never used by the symbolic EVM — if called, it raises `NotImplementedError`) and
> overrides `MarkupSafe>=2.1.5`, `coverage>=7.6.0`, `setuptools<81` (for `pkg_resources`). On
> Linux/macOS/Docker a regular `pip install mythril` is enough. Also, on Windows invoke Mythril with
> a **relative** path (a `C:` absolute path confuses Mythril's `file:Contract` parsing).

## Running

Python 3.12 or 3.13 is required (the code was tested on 3.13; Python 3.15 did not have ready wheels
for some eth-tester/py-evm dependencies).

```powershell
cd decentralized-voting
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt

# Tests (28 tests: 19 functional + 9 security)
.venv\Scripts\python -m pytest -q
```

`solc 0.8.39` is installed automatically by `py-solc-x` on the first compile (cache `~/.solcx`).
The same applies to Mythril, if used in an environment where it is installed normally.

Contact the author : eliasadam12@outlook.com
