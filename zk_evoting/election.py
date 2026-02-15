"""
Election: the end-to-end coordinator.

An Election manages the full lifecycle:
1. Setup – define candidates / question and open registration.
2. Registration – voters register and receive credentials.
3. Voting – voters cast ballots with ZK proofs.
4. Tallying – homomorphic summation of commitments + brute-force DL
   to recover the final count (feasible because counts are small).
5. Verification – anyone can independently verify every ballot and the
   tally using only public data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto

from zk_evoting.crypto import ECPoint, Scalar, G, H
from zk_evoting.commitments import PedersenCommitment
from zk_evoting.ballot import Ballot
from zk_evoting.voter import Voter, VoterRegistry


class ElectionPhase(Enum):
    REGISTRATION = auto()
    VOTING = auto()
    TALLYING = auto()
    FINISHED = auto()


@dataclass
class TallyResult:
    """Public tally result with verification data."""

    question: str
    yes_votes: int
    no_votes: int
    total_votes: int
    sum_commitment: ECPoint       # homomorphic sum of all ballot commitments
    sum_blinding: Scalar          # sum of all blinding factors (for audit)
    all_ballots_valid: bool       # whether every ballot proof verified


class Election:
    """End-to-end election manager."""

    def __init__(self, question: str) -> None:
        self.question = question
        self.registry = VoterRegistry()
        self.phase = ElectionPhase.REGISTRATION
        self._ballots: list[Ballot] = []
        self._openings: dict[str, PedersenCommitment] = {}  # voter_id -> opening (held by authority)
        self._result: TallyResult | None = None

    # -----------------------------------------------------------------
    # Phase 1: Registration
    # -----------------------------------------------------------------
    def register_voter(self, voter: Voter) -> None:
        """Register a voter during the registration phase."""
        if self.phase != ElectionPhase.REGISTRATION:
            raise RuntimeError("Registration is closed")
        self.registry.register(voter)

    def open_voting(self) -> None:
        """Close registration and open the voting phase."""
        if self.phase != ElectionPhase.REGISTRATION:
            raise RuntimeError("Cannot open voting from current phase")
        if self.registry.registered_count == 0:
            raise RuntimeError("No voters registered")
        self.phase = ElectionPhase.VOTING

    # -----------------------------------------------------------------
    # Phase 2: Voting
    # -----------------------------------------------------------------
    def cast_ballot(self, voter: Voter, vote: int) -> Ballot:
        """Cast a vote on behalf of a voter.

        Parameters
        ----------
        voter : the voter (must be registered)
        vote  : 0 for "No", 1 for "Yes"

        Returns
        -------
        The public Ballot object.
        """
        if self.phase != ElectionPhase.VOTING:
            raise RuntimeError("Voting is not open")
        if not self.registry.is_registered(voter.voter_id):
            raise ValueError(f"Voter '{voter.voter_id}' is not registered")
        if self.registry.has_voted(voter.voter_id):
            raise ValueError(f"Voter '{voter.voter_id}' has already voted")

        # Verify the voter's public key matches the registry
        registered_pk = self.registry.get_public_key(voter.voter_id)
        if registered_pk != voter.public_key:
            raise ValueError("Public key mismatch – credential is invalid")

        ballot, opening = Ballot.cast(
            voter_id=voter.voter_id,
            vote=vote,
            voter_secret_key=voter.secret_key,
            voter_public_key=voter.public_key,
        )

        # Verify the ballot proofs before accepting
        if not ballot.verify():
            raise ValueError("Ballot proof verification failed")

        self.registry.mark_voted(voter.voter_id)
        self._ballots.append(ballot)
        self._openings[voter.voter_id] = opening
        return ballot

    def close_voting(self) -> None:
        """Close the voting phase and move to tallying."""
        if self.phase != ElectionPhase.VOTING:
            raise RuntimeError("Voting is not open")
        self.phase = ElectionPhase.TALLYING

    # -----------------------------------------------------------------
    # Phase 3: Tallying
    # -----------------------------------------------------------------
    def tally(self) -> TallyResult:
        """Compute the election result.

        The tally is computed in two ways for cross-verification:
        1. Direct count from openings (authority has these).
        2. Homomorphic summation of commitments + brute-force discrete
           log to recover the count from the summed commitment.

        Both methods must agree.
        """
        if self.phase != ElectionPhase.TALLYING:
            raise RuntimeError("Cannot tally in current phase")
        if not self._ballots:
            raise RuntimeError("No ballots were cast")

        # --- Method 1: Direct count from openings -----------------------
        direct_yes = sum(
            1 for o in self._openings.values() if o.value.value == 1
        )
        direct_no = len(self._openings) - direct_yes

        # --- Method 2: Homomorphic sum + DL brute-force -----------------
        # Sum all commitments: C_total = Σ C_i
        total_commitment = ECPoint.infinity()
        total_blinding = Scalar(0)
        for ballot in self._ballots:
            total_commitment = total_commitment + ballot.commitment
        for opening in self._openings.values():
            total_blinding = total_blinding + opening.blinding

        # The summed commitment is:  total_yes * G + total_blinding * H
        # We know total_blinding, so we can compute:
        #   total_yes * G = total_commitment - total_blinding * H
        # Then brute-force the small discrete log.
        target = total_commitment - total_blinding * H
        homo_yes = self._brute_force_dlog(target, len(self._ballots))

        if homo_yes is None:
            raise RuntimeError(
                "Homomorphic tally failed – discrete log not found. "
                "This indicates a bug or data corruption."
            )

        if homo_yes != direct_yes:
            raise RuntimeError(
                f"Tally mismatch: direct count={direct_yes}, "
                f"homomorphic count={homo_yes}"
            )

        # --- Verify all ballot proofs -----------------------------------
        all_valid = all(b.verify() for b in self._ballots)

        result = TallyResult(
            question=self.question,
            yes_votes=direct_yes,
            no_votes=direct_no,
            total_votes=len(self._ballots),
            sum_commitment=total_commitment,
            sum_blinding=total_blinding,
            all_ballots_valid=all_valid,
        )
        self._result = result
        self.phase = ElectionPhase.FINISHED
        return result

    # -----------------------------------------------------------------
    # Phase 4: Public verification
    # -----------------------------------------------------------------
    def verify_result(self) -> bool:
        """Independently verify the published result.

        Anyone with the public data (ballots, sum_commitment, sum_blinding,
        claimed yes/no counts) can run this.
        """
        if self._result is None:
            raise RuntimeError("No result to verify")

        r = self._result

        # 1. Verify every ballot proof
        for ballot in self._ballots:
            if not ballot.verify():
                return False

        # 2. Recompute the homomorphic sum
        recomputed = ECPoint.infinity()
        for ballot in self._ballots:
            recomputed = recomputed + ballot.commitment

        if recomputed != r.sum_commitment:
            return False

        # 3. Verify the claimed tally against the commitment
        #    yes_votes * G + sum_blinding * H  should equal  sum_commitment
        expected = Scalar(r.yes_votes) * G + r.sum_blinding * H
        if expected != r.sum_commitment:
            return False

        # 4. Verify counts are consistent
        if r.yes_votes + r.no_votes != r.total_votes:
            return False

        return True

    # -----------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------
    @property
    def ballots(self) -> list[Ballot]:
        return list(self._ballots)

    @property
    def result(self) -> TallyResult | None:
        return self._result

    @staticmethod
    def _brute_force_dlog(target: ECPoint, max_value: int) -> int | None:
        """Find v such that v*G == target, for v in [0, max_value].

        This is feasible because the number of voters is small.
        """
        current = ECPoint.infinity()
        for v in range(max_value + 1):
            if current == target:
                return v
            current = current + G
        return None
