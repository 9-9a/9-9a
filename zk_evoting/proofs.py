"""
Zero-knowledge proof constructions.

1. **Schnorr proof of knowledge** – proves knowledge of the discrete log
   of a public key without revealing it.

2. **Disjunctive (OR) proof** – proves that a Pedersen commitment opens to
   *either* 0 *or* 1, without revealing which.  This is the key building
   block guaranteeing ballot validity in the e-voting scheme.

Both proofs are made non-interactive via the Fiat-Shamir heuristic
(hash-based challenge derivation).
"""

from __future__ import annotations

from dataclasses import dataclass

from zk_evoting.crypto import ECPoint, Scalar, G, H, CURVE_ORDER, fiat_shamir_challenge


# ===================================================================
# 1. Schnorr proof of knowledge of discrete log
# ===================================================================
#   Public input : Y = x*G
#   Witness      : x
#   Proof        : (R, s) where R = k*G, c = H(G,Y,R), s = k - c*x

@dataclass(frozen=True)
class SchnorrProof:
    """Non-interactive Schnorr proof: knowledge of x s.t. Y = x*G."""

    public_key: ECPoint  # Y
    commitment: ECPoint  # R = k*G
    response: Scalar     # s = k - c*x

    @classmethod
    def create(cls, secret: Scalar, public_key: ECPoint | None = None) -> SchnorrProof:
        if public_key is None:
            public_key = secret * G

        k = Scalar.random()
        R = k * G

        c = fiat_shamir_challenge(
            G.to_bytes(), public_key.to_bytes(), R.to_bytes()
        )

        s = k - c * secret
        return cls(public_key=public_key, commitment=R, response=s)

    def verify(self) -> bool:
        c = fiat_shamir_challenge(
            G.to_bytes(), self.public_key.to_bytes(), self.commitment.to_bytes()
        )
        # Check: s*G + c*Y == R
        lhs = self.response * G + c * self.public_key
        return lhs == self.commitment


# ===================================================================
# 2. Disjunctive (OR) ZK proof: committed value is 0 or 1
# ===================================================================
#
# Given C = v*G + r*H, prove v ∈ {0, 1} without revealing v.
#
# The idea (Cramer-Damgård-Schoenmakers '94):
#   - The prover knows the witness for exactly one of two statements.
#   - For the *known* branch the prover runs an honest Sigma protocol.
#   - For the *unknown* branch the prover *simulates* (forges) a transcript.
#   - A single Fiat-Shamir challenge ties both branches together so the
#     verifier cannot tell which branch was simulated.
#
# Branch 0: C        = 0*G + r*H  ⟺  C     = r*H  (value is 0)
# Branch 1: C - 1*G  = 0*G + r*H  ⟺  C - G = r*H  (value is 1)
#
# For the real branch we prove knowledge of r such that the relevant
# point equals r*H. For the other branch we simulate.

@dataclass(frozen=True)
class DisjunctiveProof:
    """ZK proof that a Pedersen commitment opens to 0 or 1."""

    # Branch 0 transcript
    R0: ECPoint
    c0: Scalar
    s0: Scalar

    # Branch 1 transcript
    R1: ECPoint
    c1: Scalar
    s1: Scalar

    @classmethod
    def create(cls, commitment_point: ECPoint, value: int, blinding: Scalar) -> DisjunctiveProof:
        """Build the proof.

        Parameters
        ----------
        commitment_point : C = v*G + r*H
        value            : the actual vote (0 or 1)
        blinding         : the blinding factor r
        """
        if value not in (0, 1):
            raise ValueError("Vote must be 0 or 1")

        # The two target points we work with:
        #   T0 = C        (if value=0 then T0 = r*H)
        #   T1 = C - G    (if value=1 then T1 = r*H)
        T0 = commitment_point
        T1 = commitment_point - G

        if value == 0:
            # --- real branch 0, simulated branch 1 -------------------------
            k0 = Scalar.random()
            R0 = k0 * H  # honest first message

            # Simulate branch 1
            c1 = Scalar.random()
            s1 = Scalar.random()
            R1 = s1 * H + c1 * T1  # simulated transcript

            # Fiat-Shamir overall challenge
            c = fiat_shamir_challenge(
                commitment_point.to_bytes(),
                R0.to_bytes(),
                R1.to_bytes(),
            )

            c0 = c - c1  # ensure c0 + c1 = c
            s0 = k0 - c0 * blinding

            return cls(R0=R0, c0=c0, s0=s0, R1=R1, c1=c1, s1=s1)
        else:
            # --- simulated branch 0, real branch 1 -------------------------
            k1 = Scalar.random()
            R1 = k1 * H  # honest first message

            # Simulate branch 0
            c0 = Scalar.random()
            s0 = Scalar.random()
            R0 = s0 * H + c0 * T0  # simulated transcript

            # Fiat-Shamir overall challenge
            c = fiat_shamir_challenge(
                commitment_point.to_bytes(),
                R0.to_bytes(),
                R1.to_bytes(),
            )

            c1 = c - c0
            s1 = k1 - c1 * blinding

            return cls(R0=R0, c0=c0, s0=s0, R1=R1, c1=c1, s1=s1)

    def verify(self, commitment_point: ECPoint) -> bool:
        """Verify the disjunctive proof against commitment C."""
        T0 = commitment_point
        T1 = commitment_point - G

        # Recompute overall challenge
        c = fiat_shamir_challenge(
            commitment_point.to_bytes(),
            self.R0.to_bytes(),
            self.R1.to_bytes(),
        )

        # Check: c0 + c1 == c  (mod curve order)
        if (self.c0 + self.c1) != c:
            return False

        # Check branch 0: s0*H + c0*T0 == R0
        if self.s0 * H + self.c0 * T0 != self.R0:
            return False

        # Check branch 1: s1*H + c1*T1 == R1
        if self.s1 * H + self.c1 * T1 != self.R1:
            return False

        return True
