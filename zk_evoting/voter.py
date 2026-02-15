"""
Voter registration and credential management.

Each voter receives a key pair (secret_key, public_key) where:
    public_key = secret_key * G

The voter registry maintains the list of eligible voters and their public
keys. It enforces:
- Only registered voters can participate.
- Each voter can vote at most once.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from zk_evoting.crypto import ECPoint, Scalar, G


@dataclass
class Voter:
    """A registered voter with a cryptographic credential."""

    voter_id: str
    secret_key: Scalar
    public_key: ECPoint

    @classmethod
    def generate(cls, voter_id: str) -> Voter:
        """Generate a new voter with a fresh key pair."""
        sk = Scalar.random()
        pk = sk * G
        return cls(voter_id=voter_id, secret_key=sk, public_key=pk)


class VoterRegistry:
    """Registry of eligible voters.

    Tracks who is registered and whether they have already voted.
    """

    def __init__(self) -> None:
        self._voters: dict[str, ECPoint] = {}   # voter_id -> public_key
        self._has_voted: set[str] = set()

    def register(self, voter: Voter) -> None:
        """Register a voter. Raises if the voter_id is already taken."""
        if voter.voter_id in self._voters:
            raise ValueError(f"Voter '{voter.voter_id}' is already registered")
        self._voters[voter.voter_id] = voter.public_key

    def is_registered(self, voter_id: str) -> bool:
        return voter_id in self._voters

    def has_voted(self, voter_id: str) -> bool:
        return voter_id in self._has_voted

    def mark_voted(self, voter_id: str) -> None:
        """Mark a voter as having cast their ballot."""
        if voter_id not in self._voters:
            raise ValueError(f"Voter '{voter_id}' is not registered")
        if voter_id in self._has_voted:
            raise ValueError(f"Voter '{voter_id}' has already voted")
        self._has_voted.add(voter_id)

    def get_public_key(self, voter_id: str) -> ECPoint:
        if voter_id not in self._voters:
            raise KeyError(f"Voter '{voter_id}' not found in registry")
        return self._voters[voter_id]

    @property
    def registered_count(self) -> int:
        return len(self._voters)

    @property
    def voted_count(self) -> int:
        return len(self._has_voted)

    @property
    def voter_ids(self) -> list[str]:
        return list(self._voters.keys())
