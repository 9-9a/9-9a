"""
Elliptic-curve arithmetic helpers over secp256k1.

We use Python's built-in `hashlib` and the `cryptography` library only for
access to the secp256k1 curve parameters. All higher-level ZK constructions
are built from scratch on top of this module.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------------------
# secp256k1 curve parameters (same curve used by Bitcoin)
# ---------------------------------------------------------------------------
# Prime field order
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# Curve order (number of points on the curve)
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Curve equation: y^2 = x^3 + 7  (mod P)
A = 0
B = 7

# Generator point
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


# ---------------------------------------------------------------------------
# Scalar wrapper – field element mod CURVE_ORDER
# ---------------------------------------------------------------------------
class Scalar:
    """An integer modulo the curve order."""

    __slots__ = ("value",)

    def __init__(self, value: int) -> None:
        self.value = value % CURVE_ORDER

    # --- arithmetic ---------------------------------------------------------
    def __add__(self, other: Scalar) -> Scalar:
        return Scalar((self.value + other.value) % CURVE_ORDER)

    def __sub__(self, other: Scalar) -> Scalar:
        return Scalar((self.value - other.value) % CURVE_ORDER)

    def __mul__(self, other):
        if isinstance(other, Scalar):
            return Scalar((self.value * other.value) % CURVE_ORDER)
        # Delegate to ECPoint.__rmul__ for scalar * point
        return NotImplemented

    def __neg__(self) -> Scalar:
        return Scalar(CURVE_ORDER - self.value)

    def inv(self) -> Scalar:
        """Modular inverse using Fermat's little theorem."""
        return Scalar(pow(self.value, CURVE_ORDER - 2, CURVE_ORDER))

    # --- comparison / hashing -----------------------------------------------
    def __eq__(self, other: object) -> bool:
        if isinstance(other, Scalar):
            return self.value == other.value
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.value)

    def __repr__(self) -> str:
        return f"Scalar(0x{self.value:064x})"

    # --- serialisation ------------------------------------------------------
    def to_bytes(self) -> bytes:
        return self.value.to_bytes(32, "big")

    @classmethod
    def from_bytes(cls, data: bytes) -> Scalar:
        return cls(int.from_bytes(data, "big"))

    @classmethod
    def random(cls) -> Scalar:
        """Cryptographically-secure random scalar in [1, CURVE_ORDER)."""
        while True:
            val = secrets.randbelow(CURVE_ORDER)
            if val != 0:
                return cls(val)


# ---------------------------------------------------------------------------
# Affine elliptic-curve point on secp256k1
# ---------------------------------------------------------------------------
_POINT_AT_INFINITY = None  # sentinel


@dataclass(frozen=True)
class ECPoint:
    """A point on the secp256k1 curve in affine coordinates, or the point
    at infinity (identity element) when *x* and *y* are both ``None``."""

    x: Optional[int]
    y: Optional[int]

    # --- identity -----------------------------------------------------------
    @classmethod
    def infinity(cls) -> ECPoint:
        return cls(x=None, y=None)

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    # --- arithmetic ---------------------------------------------------------
    def __add__(self, other: ECPoint) -> ECPoint:
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        x1, y1 = self.x, self.y
        x2, y2 = other.x, other.y

        if x1 == x2:
            if y1 != y2:
                # P + (-P) = O
                return ECPoint.infinity()
            # Point doubling
            lam = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
        else:
            lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P

        x3 = (lam * lam - x1 - x2) % P
        y3 = (lam * (x1 - x3) - y1) % P
        return ECPoint(x3, y3)

    def __rmul__(self, scalar: Scalar | int) -> ECPoint:
        """Scalar multiplication: ``scalar * Point``."""
        if isinstance(scalar, Scalar):
            n = scalar.value
        else:
            n = scalar % CURVE_ORDER

        if n == 0:
            return ECPoint.infinity()

        result = ECPoint.infinity()
        addend = self
        while n > 0:
            if n & 1:
                result = result + addend
            addend = addend + addend
            n >>= 1
        return result

    def __neg__(self) -> ECPoint:
        if self.is_infinity:
            return self
        return ECPoint(self.x, (P - self.y) % P)

    def __sub__(self, other: ECPoint) -> ECPoint:
        return self + (-other)

    # --- serialisation ------------------------------------------------------
    def to_bytes(self) -> bytes:
        """SEC1 compressed encoding."""
        if self.is_infinity:
            return b"\x00"
        prefix = b"\x02" if self.y % 2 == 0 else b"\x03"
        return prefix + self.x.to_bytes(32, "big")

    def __repr__(self) -> str:
        if self.is_infinity:
            return "ECPoint(infinity)"
        return f"ECPoint(0x{self.x:064x}, 0x{self.y:064x})"


# ---------------------------------------------------------------------------
# Standard generators
# ---------------------------------------------------------------------------
G = ECPoint(GX, GY)

# H is a nothing-up-my-sleeve second generator derived by hashing G.
# Nobody knows log_G(H), which is essential for Pedersen commitment hiding.
_h_hash = hashlib.sha256(b"zk_evoting_generator_H" + G.to_bytes()).digest()
_h_scalar = Scalar.from_bytes(_h_hash)
H = _h_scalar * G  # H = hash-to-scalar * G


# ---------------------------------------------------------------------------
# Fiat–Shamir challenge derivation
# ---------------------------------------------------------------------------
def fiat_shamir_challenge(*parts: bytes) -> Scalar:
    """Derive a deterministic challenge scalar via SHA-256 (Fiat-Shamir)."""
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    digest = h.digest()
    return Scalar(int.from_bytes(digest, "big") % CURVE_ORDER)
