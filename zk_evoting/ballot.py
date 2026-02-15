"""
Ballot: an encrypted, ZK-proven vote.

Each ballot contains:
- A Pedersen commitment to the vote (0 = "No" / against, 1 = "Yes" / for).
- A disjunctive ZK proof that the committed value is in {0, 1}.
- A Schnorr proof of knowledge linking the ballot to the voter's credential.

The commitment is additively homomorphic, so the election authority can sum
all commitments to obtain a commitment to the total tally *without* decrypting
any individual vote.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from zk_evoting.crypto import ECPoint, Scalar, G, H, fiat_shamir_challenge
from zk_evoting.commitments import PedersenCommitment
from zk_evoting.proofs import DisjunctiveProof


@dataclass(frozen=True)
class BallotProof:
    """Proof that a ballot is well-formed and cast by an eligible voter."""

    validity_proof: DisjunctiveProof  # vote ∈ {0, 1}
    voter_public_key: ECPoint         # voter's public credential
    signature_R: ECPoint              # Schnorr-like signature component
    signature_s: Scalar               # Schnorr-like signature response


@dataclass(frozen=True)
class Ballot:
    """A single cast ballot in an election."""

    voter_id: str                    # public voter identifier
    commitment: ECPoint              # Pedersen commitment to the vote
    proof: BallotProof               # ZK proofs (validity + eligibility)

    @classmethod
    def cast(
        cls,
        voter_id: str,
        vote: int,
        voter_secret_key: Scalar,
        voter_public_key: ECPoint,
    ) -> tuple[Ballot, PedersenCommitment]:
        """Create a ballot with all necessary ZK proofs.

        Parameters
        ----------
        voter_id : public identifier for the voter
        vote : 0 ("No") or 1 ("Yes")
        voter_secret_key : voter's secret credential scalar
        voter_public_key : voter's public credential point (sk * G)

        Returns
        -------
        (ballot, pedersen_commitment)
            The ballot (public) and the full commitment opening (private,
            needed only for auditing / tallying by the voter themselves).
        """
        if vote not in (0, 1):
            raise ValueError("Vote must be 0 or 1")

        # 1. Commit to the vote
        pc = PedersenCommitment.create(vote)

        # 2. ZK proof that the committed value is 0 or 1
        validity_proof = DisjunctiveProof.create(pc.commitment, vote, pc.blinding)

        # 3. Schnorr-like signature binding the ballot to the voter's key
        #    This proves "I know sk such that pk = sk*G and I authorise
        #    this specific ballot commitment."
        k = Scalar.random()
        R = k * G
        challenge = fiat_shamir_challenge(
            voter_public_key.to_bytes(),
            pc.commitment.to_bytes(),
            R.to_bytes(),
        )
        s = k - challenge * voter_secret_key

        proof = BallotProof(
            validity_proof=validity_proof,
            voter_public_key=voter_public_key,
            signature_R=R,
            signature_s=s,
        )

        ballot = cls(voter_id=voter_id, commitment=pc.commitment, proof=proof)
        return ballot, pc

    def verify(self) -> bool:
        """Verify all proofs attached to this ballot.

        Returns True iff:
        1. The vote validity proof is correct (vote ∈ {0,1}).
        2. The voter's Schnorr signature on the commitment is valid.
        """
        # 1. Verify the disjunctive proof (vote is 0 or 1)
        if not self.proof.validity_proof.verify(self.commitment):
            return False

        # 2. Verify the voter's Schnorr signature
        challenge = fiat_shamir_challenge(
            self.proof.voter_public_key.to_bytes(),
            self.commitment.to_bytes(),
            self.proof.signature_R.to_bytes(),
        )
        lhs = self.proof.signature_s * G + challenge * self.proof.voter_public_key
        if lhs != self.proof.signature_R:
            return False

        return True
