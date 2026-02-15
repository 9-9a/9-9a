"""
Pedersen commitments over secp256k1.

A Pedersen commitment to value *v* with blinding factor *r* is:

    C = v*G + r*H

Properties:
- **Perfectly hiding**: the commitment reveals nothing about *v*.
- **Computationally binding**: the committer cannot open to a different value
  (under the discrete-log assumption).
- **Additively homomorphic**: C(v1,r1) + C(v2,r2) = C(v1+v2, r1+r2).
  This lets us tally encrypted votes without decrypting individual ballots.
"""

from __future__ import annotations

from dataclasses import dataclass

from zk_evoting.crypto import ECPoint, Scalar, G, H


@dataclass(frozen=True)
class PedersenCommitment:
    """A Pedersen commitment together with its opening (value + blinding)."""

    commitment: ECPoint  # C = v*G + r*H
    value: Scalar        # the committed value v
    blinding: Scalar     # the blinding factor r

    @classmethod
    def create(cls, value: int | Scalar, blinding: Scalar | None = None) -> PedersenCommitment:
        """Create a new commitment.

        Parameters
        ----------
        value:
            The value to commit to (typically 0 or 1 for a vote).
        blinding:
            Random blinding factor.  Generated automatically if *None*.
        """
        if isinstance(value, int):
            value = Scalar(value)
        if blinding is None:
            blinding = Scalar.random()

        point = value * G + blinding * H
        return cls(commitment=point, value=value, blinding=blinding)

    def verify_opening(self) -> bool:
        """Verify that the opening matches the commitment point."""
        expected = self.value * G + self.blinding * H
        return expected == self.commitment

    # --- homomorphic addition -----------------------------------------------
    def __add__(self, other: PedersenCommitment) -> PedersenCommitment:
        return PedersenCommitment(
            commitment=self.commitment + other.commitment,
            value=self.value + other.value,
            blinding=self.blinding + other.blinding,
        )
