"""
Zero-Knowledge E-Voting System
===============================

A privacy-preserving electronic voting system using zero-knowledge proofs.

Properties:
- Vote privacy: No one can determine how a voter voted.
- Eligibility: Only registered voters can cast ballots.
- Uniqueness: Each voter can vote at most once.
- Verifiability: Anyone can verify the election result is correct.
- Receipt-freeness: Voters cannot prove to a third party how they voted.

Cryptographic building blocks:
- Elliptic curve (secp256k1) discrete-log based Pedersen commitments
- Schnorr zero-knowledge proofs of knowledge
- Disjunctive (OR) ZK proofs for ballot validity (vote is 0 or 1)
- Homomorphic tallying over Pedersen commitments
"""

from zk_evoting.crypto import ECPoint, Scalar, CURVE_ORDER, G, H
from zk_evoting.commitments import PedersenCommitment
from zk_evoting.proofs import SchnorrProof, DisjunctiveProof
from zk_evoting.ballot import Ballot, BallotProof
from zk_evoting.voter import Voter, VoterRegistry
from zk_evoting.election import Election

__all__ = [
    "ECPoint",
    "Scalar",
    "CURVE_ORDER",
    "G",
    "H",
    "PedersenCommitment",
    "SchnorrProof",
    "DisjunctiveProof",
    "Ballot",
    "BallotProof",
    "Voter",
    "VoterRegistry",
    "Election",
]
